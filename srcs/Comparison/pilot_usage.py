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
    """Observe actual HTTPX clients, including clients owned by OpenAI SDK.

    SDK request hooks cover cached/custom clients; a low-level HTTPX hook
    covers direct clients. Never claim completeness from zero observations.
    Response bodies are inspected in memory only after the caller reads them.
    """
    def __init__(self, max_requests, *, pilot=True):
        if type(max_requests) is not int or max_requests<1 or (pilot and max_requests>100):
            raise ValueError('request budget must be positive (pilot: at most 100)')
        self.limit = max_requests
        self.events = []
        self.blocked = 0
        self.sdk_clients_attached = 0
        self.unobserved_callback_detected = False
        self._responses = []
        self._attached = {}
        self._pending = {}
        from threading import RLock
        self._lock = RLock()

    def _request(self, request):
        with self._lock:
            kind = endpoint(request)
            if self.unobserved_callback_detected or kind is None or len(self.events) >= self.limit:
                self.blocked += 1
                raise UsageBudgetExceeded('pilot transport endpoint or request budget blocked')
            event = {'kind':kind, 'status_code':None, 'model':None,
                     'input_tokens':None, 'output_tokens':None, 'total_tokens':None,
                     'usage_status':'not_observed'}
            self.events.append(event)
            return event

    def _response(self, response, event):
        event['status_code'] = response.status_code
        self._responses.append((response,event))

    def finalize(self):
        """Called after SDK invocation returns; do not read streaming bodies."""
        import httpx
        for response,event in self._responses:
            if not 200 <= response.status_code < 300:
                event['usage_status']='non_success_response'
                continue
            try:
                body=response.json()
                if not isinstance(body,dict): raise ValueError('non-object response')
                u=body.get('usage'); model=body.get('model')
                event['model']=model if isinstance(model,str) else None
                if not isinstance(u,dict):
                    event['usage_status']='usage_missing'; continue
                i=nonnegative_int(u.get('prompt_tokens',u.get('input_tokens')))
                o=0 if event['kind']=='embedding' else nonnegative_int(u.get('completion_tokens',u.get('output_tokens')))
                total=nonnegative_int(u.get('total_tokens'))
                event.update(input_tokens=i,output_tokens=o,total_tokens=total)
                event['usage_status']='reported' if i is not None and o is not None and total is not None and i+o==total and event['model'] else 'incomplete'
            except (ValueError,TypeError,KeyError,httpx.ResponseNotRead):
                event['usage_status']='unread_or_unparseable_response'
        self._responses.clear()
        for event in self._pending.values():
            event['usage_status']='transport_exception'
        self._pending.clear()

    def check_callback(self, summary, callback):
        """Stop further observed requests if a completed invocation escaped accounting."""
        count=callback.get('successful_requests')
        if type(count) is int and count>summary['generation_requests']:
            self.unobserved_callback_detected=True

    def attach(self,client):
        """Attach to the actual SDK-owned client, restoring hooks on exit."""
        import httpx
        if not isinstance(client,httpx.Client):
            raise UsageBudgetExceeded('unsupported OpenAI SDK HTTP client; request blocked')
        if id(client) in self._attached: return
        hooks={k:list(v) for k,v in client.event_hooks.items()}
        def request_hook(request):
            self._pending[id(request)]=self._request(request)
        def response_hook(response):
            event=self._pending.pop(id(response.request),None)
            if event is None:
                raise UsageBudgetExceeded('SDK response missing audited request')
            self._response(response,event)
        client.event_hooks={'request':[request_hook]+hooks.get('request',[]),
                            'response':[response_hook]+hooks.get('response',[])}
        self._attached[id(client)]=(client,hooks)
        self.sdk_clients_attached+=1

    @contextmanager
    def observe(self):
        import httpx
        from contextlib import ExitStack
        original=httpx.Client._send_single_request
        audit=self
        def send(client,request,*args,**kwargs):
            if id(client) in audit._attached:
                return original(client,request,*args,**kwargs)
            event=audit._request(request)
            try:
                response=original(client,request,*args,**kwargs)
                audit._response(response,event)
                return response
            except BaseException:
                event['usage_status']='transport_exception'; raise
        async def async_block(*args,**kwargs):
            audit.blocked+=1
            raise UsageBudgetExceeded('asynchronous request path not audited')
        with ExitStack() as stack:
            stack.enter_context(patch.object(httpx.Client,'_send_single_request',send))
            stack.enter_context(patch.object(httpx.AsyncClient,'send',async_block))
            try:
                from openai._base_client import SyncAPIClient
            except ImportError:
                SyncAPIClient=None
            if SyncAPIClient is not None:
                original_sdk=SyncAPIClient.request
                def sdk_request(client,*args,**kwargs):
                    audit.attach(client._client)
                    return original_sdk(client,*args,**kwargs)
                stack.enter_context(patch.object(SyncAPIClient,'request',sdk_request))
            try:
                yield self
            finally:
                self.finalize()
                for client,hooks in self._attached.values():
                    client.event_hooks=hooks
                self._attached.clear()


def reconcile(summary,callback):
    """A callback mismatch is a failed audit, not a zero-cost model run."""
    comparable=bool(summary['generation_requests']) and summary['all_observed_responses_reported_usage']
    requests=callback.get('successful_requests'); tokens=callback.get('total_tokens')
    result=dict(summary)
    result['callback_generation_requests_match']=(requests==summary['generation_requests'] if comparable and type(requests) is int else None)
    result['callback_generation_tokens_match']=(tokens==summary.get('generation_total_tokens') if comparable and type(tokens) is int else None)
    result['accounting_reconciled']=bool(result['callback_generation_requests_match'] is True and result['callback_generation_tokens_match'] is True and not result.get('blocked_requests'))
    return result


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
            'generation_total_tokens':sum(e['total_tokens'] or 0 for e in events if e['kind']=='generation'),
            'reported_input_tokens':sum(e['input_tokens'] or 0 for e in events),
            'reported_output_tokens':sum(e['output_tokens'] or 0 for e in events),
            'reported_total_tokens':sum(e['total_tokens'] or 0 for e in events),
            'all_observed_responses_reported_usage':bool(events) and missing==0,
            'priced_requests':priced,'observed_token_cost_usd':cost if events and priced==len(events) else None,
            'priced_subset_cost_usd':cost if priced else None,
            'billing_certified':False}


def audited_execute(execute, validation, config, field_rules, state_rules, out, *, max_requests, prices, price_metadata=None, **kwargs):
    """Shared live wrapper for final paired CLI. Do not modify baseline code."""
    from .inputs import write_json, write_rows
    audit=TransportAudit(max_requests,pilot=False)
    original=validation.evaluate_one
    usage_rows=[]
    def measured(*args,**kw):
        start=len(audit.events); blocked=audit.blocked
        raw=original(*args,**kw)
        audit.finalize()
        events=audit.events[start:]
        summary=summarize(events,prices)
        summary['blocked_requests']=audit.blocked-blocked
        audit.check_callback(summary,raw.get('usage') or {})
        summary=reconcile(summary,raw.get('usage') or {})
        raw['pilot_transport_usage']=summary
        usage_rows.append({'test_id':raw.get('test_id'),'transport':summary,'events':events})
        return raw
    with audit.observe(),patch.object(validation,'evaluate_one',measured):
        rows=execute(config,field_rules,state_rules,out,**kwargs)
    summary=summarize(audit.events,prices)
    summary.update(blocked_requests=audit.blocked,request_budget=max_requests,sdk_clients_attached=audit.sdk_clients_attached,
                   price_metadata=price_metadata,unobserved_callback_detected=audit.unobserved_callback_detected,
                   all_invoked_cases_reconciled=bool(usage_rows) and all(x['transport']['accounting_reconciled'] for x in usage_rows))
    write_rows(out/'transport_usage.jsonl',usage_rows)
    write_json(out/'transport_summary.json',summary)
    return rows


def sdk_smoke():
    """Real installed synchronous SDK, fake HTTP responses, zero network/API.

    Deliberately exercise both endpoint types and verify the budget before
    letting the operator start a paid replay. Requires installed OpenAI SDK.
    """
    import httpx
    from openai import OpenAI
    def fake(request):
        if endpoint(request)=='embedding':
            return httpx.Response(200,json={'object':'list','model':'text-embedding-3-small',
                'data':[{'object':'embedding','index':0,'embedding':[0.0,1.0]}],
                'usage':{'prompt_tokens':5,'total_tokens':5}})
        if endpoint(request)=='generation':
            return httpx.Response(200,json={'id':'fixture','object':'chat.completion','created':1,
                'model':'gpt-4.1-mini','choices':[{'index':0,'message':{'role':'assistant','content':'fixture'},'finish_reason':'stop'}],
                'usage':{'prompt_tokens':7,'completion_tokens':2,'total_tokens':9}})
        raise AssertionError('unexpected mock request')
    audit=TransportAudit(2)
    with httpx.Client(transport=httpx.MockTransport(fake)) as client:
        with audit.observe():
            sdk=OpenAI(api_key='offline-test-only',base_url='https://api.openai.com/v1',http_client=client,max_retries=0)
            sdk.chat.completions.create(model='gpt-4.1-mini',messages=[{'role':'user','content':'offline fixture'}])
            sdk.embeddings.create(model='text-embedding-3-small',input='offline fixture')
            try:
                sdk.embeddings.create(model='text-embedding-3-small',input='budget check')
            except Exception:
                if audit.blocked!=1: raise
            else: raise AssertionError('budget did not block third request')
    s=summarize(audit.events)
    if not (s['generation_requests']==1 and s['embedding_requests']==1 and s['reported_total_tokens']==14
            and audit.blocked==1 and audit.sdk_clients_attached>=1 and s['all_observed_responses_reported_usage']):
        raise RuntimeError('installed SDK audit self-test failed')
    return dict(s,blocked_requests=audit.blocked,sdk_clients_attached=audit.sdk_clients_attached,network_used=False)
