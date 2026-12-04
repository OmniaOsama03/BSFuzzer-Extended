"""Observe synchronous OpenAI HTTP requests without changing their payloads.

Development-only. No headers, URL parameters, request/response bodies or keys
are persisted. Counts are an independent *transport observation*, not a bill.
Streaming/unread responses, network errors and unrecognized endpoints prevent
an assertion of complete token accounting. A request limit counts retries too.
"""
from contextlib import contextmanager
from collections import Counter
from unittest.mock import patch


class UsageBudgetExceeded(RuntimeError):
    pass


def nonnegative_int(value):
    return value if type(value) is int and value >= 0 else None


def endpoint(request):
    path = request.url.path.rstrip('/')
    if request.url.scheme != 'https' or request.url.host != 'api.openai.com':
        return None
    return {'/v1/chat/completions':'generation', '/v1/embeddings':'embedding',
            '/v1/responses':'generation'}.get(path)


class TransportAudit:
    def __init__(self, max_requests):
        if type(max_requests) is not int or not 1 <= max_requests <= 100:
            raise ValueError('pilot request budget must be 1..100')
        self.limit = max_requests
        self.events = []
        self.blocked = 0

    @contextmanager
    def observe(self):
        import httpx
        original = httpx.Client.send
        audit = self

        def send(client, request, *args, **kwargs):
            kind = endpoint(request)
            if kind is None or len(audit.events) >= audit.limit:
                audit.blocked += 1
                raise UsageBudgetExceeded('pilot transport endpoint or request budget blocked')
            event = {'kind':kind, 'status_code':None, 'model':None,
                     'input_tokens':None, 'output_tokens':None, 'total_tokens':None,
                     'usage_status':'not_observed'}
            audit.events.append(event)
            try:
                response = original(client, request, *args, **kwargs)
                event['status_code'] = response.status_code
                if response.status_code < 200 or response.status_code >= 300:
                    event['usage_status'] = 'non_success_response'
                else:
                    # Do not consume a streaming response or change SDK behavior.
                    try:
                        body = response.json()
                        if not isinstance(body,dict):
                            raise ValueError('non-object response')
                        u = body.get('usage')
                        model = body.get('model')
                        event['model'] = model if isinstance(model,str) else None
                        if not isinstance(u,dict):
                            event['usage_status'] = 'usage_missing'
                        else:
                            i = nonnegative_int(u.get('prompt_tokens',u.get('input_tokens')))
                            o = 0 if kind=='embedding' else nonnegative_int(u.get('completion_tokens',u.get('output_tokens')))
                            total = nonnegative_int(u.get('total_tokens'))
                            event.update(input_tokens=i,output_tokens=o,total_tokens=total)
                            event['usage_status'] = ('reported' if i is not None and o is not None and
                                total is not None and i+o==total and event['model'] else 'incomplete')
                    except (ValueError,TypeError,KeyError,httpx.ResponseNotRead):
                        event['usage_status'] = 'unread_or_unparseable_response'
                return response
            except BaseException:
                event['usage_status'] = 'transport_exception'
                raise

        async def async_block(*args, **kwargs):
            audit.blocked += 1
            raise UsageBudgetExceeded('asynchronous request path not audited in this synchronous pilot')

        with patch.object(httpx.Client,'send',send), patch.object(httpx.AsyncClient,'send',async_block):
            yield self


def summarize(events, prices=None):
    """Exact model ID rates, USD per million tokens. No inferred or current rates."""
    prices = prices or {}
    counts = Counter(e['kind'] for e in events)
    missing = sum(e['usage_status']!='reported' for e in events)
    priced = 0
    cost = 0.0
    for e in events:
        rate = prices.get(e['model'])
        if e['usage_status']!='reported' or rate is None:
            continue
        cost += (e['input_tokens']*rate['input'] + e['output_tokens']*rate['output'])/1_000_000
        priced += 1
    return {'observed_requests':len(events),'generation_requests':counts['generation'],
            'embedding_requests':counts['embedding'],'responses_with_missing_usage':missing,
            'reported_input_tokens':sum(e['input_tokens'] or 0 for e in events),
            'reported_output_tokens':sum(e['output_tokens'] or 0 for e in events),
            'reported_total_tokens':sum(e['total_tokens'] or 0 for e in events),
            'all_observed_responses_reported_usage':bool(events) and missing==0,
            'priced_requests':priced,'observed_token_cost_usd':cost if events and priced==len(events) else None,
            'priced_subset_cost_usd':cost if priced else None,
            'billing_certified':False}
