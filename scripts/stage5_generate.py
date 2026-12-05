#!/usr/bin/env python3
"""Stage 5.1–5.2 development generation. No hardware, validation or final data.

Use a fresh output directory outside the checkout. Live API access requires
explicit opt-in and a request budget; offline template and corpus import do not.
"""
from __future__ import annotations

import argparse
import ast
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from srcs.Generation import candidates as c
from srcs.Generation import generators as g
from srcs.Comparison.pilot_usage import TransportAudit, summarize
from scripts.plan_stage33_mutations import resolve_config_path

XML = ROOT / 'data/sem_seed/merged_augmented.xml'
XML_SHA = '265f0f877d097d201ac509364eae55349a1f2635085abdb2c77b452936639d11'
SEM_CONFIG = ROOT / 'config/semfuzz_config.json'
FUZZER = ROOT / 'srcs/Test_Seq_Generation/SemFuzz.py'
PRICES = ROOT / 'config/stage49_pilot_prices.json'


def write_json(path, data):
    with path.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(data, stream, ensure_ascii=True, indent=2, allow_nan=False)
        stream.write('\n')


def write_rows(path, rows):
    with path.open('x', encoding='utf-8', newline='\n') as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=True, allow_nan=False) + '\n')


def verify_scope():
    """Check our small static catalog against actual inherited source and XML."""
    raw = XML.read_bytes()
    if hashlib.sha256(raw.replace(b'\r\n', b'\n')).hexdigest() != XML_SHA:
        raise ValueError('frozen augmented XML content mismatch')
    root = ET.fromstring(raw)
    for name in c.FIELDS:
        widths = [f.findtext('field_bit_length')
                  for p in root.findall(f'.//packet[@name="{c.FIELD_LAYER}"]')
                  for f in p.findall(f'field[@name="{name}"]')]
        if not widths or set(widths) != {'8'}:
            raise ValueError('field metadata changed: ' + name)
    paths = [ast.literal_eval(node.value) for node in ast.walk(ast.parse(FUZZER.read_text(encoding='utf-8')))
             if isinstance(node, ast.Assign) and any(isinstance(t, ast.Attribute) and
                 isinstance(t.value, ast.Name) and t.value.id == 'self' and t.attr == 'base_sc'
                 for t in node.targets)]
    if paths != [list(c.BASE_PATH)]:
        raise ValueError('inherited SC base path changed; inspect before generation')
    return {'xml_sha256_raw': c.file_hash(XML), 'xml_sha256_canonical_lf': XML_SHA,
            'fuzzer_sha256': c.file_hash(FUZZER)}


def source_paths():
    config = c.strict_json(SEM_CONFIG.read_text(encoding='utf-8'))
    provider = config['llm']['model_provider']
    field = resolve_config_path(config['semfuzz']['field_seed_file_path'], provider)
    state = resolve_config_path(config['semfuzz']['state_seed_file_path'], provider)
    if ROOT not in field.parents or ROOT not in state.parents:
        raise ValueError('original corpus must be within the checkout')
    return field, state, provider


def package_version(name):
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def original_inventory(seed):
    field, state, provider = source_paths()
    hashes = {str(p.relative_to(ROOT)): c.file_hash(p) for p in (SEM_CONFIG, field, state)}
    rows = c.import_original(field, state, seed)
    if any(c.file_hash(ROOT / name) != expected for name, expected in hashes.items()):
        raise ValueError('original corpus changed during import')
    return rows, {'configured_provider': provider, 'source_sha256': hashes,
                  'generation_cost_historical_usd': None,
                  'generation_latency_historical_seconds': None,
                  'note': 'Cached corpus import, no new generation. Seed labels inventory only.'}


def direct_generate(out, seed, field_count, state_count, max_requests, client_factory=None):
    """At most one non-retried synchronous SDK request per nonzero branch.

    The optional factory is for actual-SDK mock-transport testing only. The CLI
    always uses the default SDK HTTP client, the same path audited in Stage 4.10.
    """
    g.check_counts(field_count, state_count)
    requested = {'field': field_count, 'state': state_count}
    needed = sum(n > 0 for n in requested.values())
    if type(max_requests) is not int or not needed <= max_requests <= 2:
        raise ValueError('request allowance must cover nonzero branches and be at most two')
    prices = c.strict_json(PRICES.read_text(encoding='utf-8'))
    audit = TransportAudit(max_requests)
    records, rows = [], []
    # Persist exact input before contacting API. Seed is a campaign label, not
    # an asserted provider RNG seed. No secrets, spec rules or corpus in prompt.
    params = {branch: g.request_parameters(branch, n) for branch, n in requested.items() if n}
    write_json(out / 'requests.json', params)
    try:
        if client_factory is None:
            from openai import OpenAI
            key = os.environ.get('OPENAI_API_KEY')
            if not key:
                raise ValueError('OPENAI_API_KEY missing')
            client_factory = lambda: OpenAI(api_key=key, base_url='https://api.openai.com/v1',
                                            max_retries=0, timeout=g.TIMEOUT_SECONDS)
        # Close only after observation hooks have been restored.
        with client_factory() as client:
            with audit.observe():
                audit.attach(client._client)
                for branch, parameters in params.items():
                    start = time.monotonic()
                    before = len(audit.events)
                    record = {'branch': branch, 'requested': requested[branch],
                              'status': 'request_failed', 'parsed_proposals': 0,
                              'sdk_usage': None, 'sdk_model': None, 'usage_reconciled': False}
                    try:
                        response = client.chat.completions.create(**parameters)
                        record['sdk_model'] = response.model
                        record['sdk_request_id'] = getattr(response, '_request_id', None)
                        if response.usage is not None:
                            record['sdk_usage'] = {
                                'input_tokens': response.usage.prompt_tokens,
                                'output_tokens': response.usage.completion_tokens,
                                'total_tokens': response.usage.total_tokens}
                        # Preserve original SDK response including finish reason,
                        # model, request ID and token usage before any parsing.
                        write_json(out / f'{branch}_response.json', response.model_dump(mode='json'))
                        if len(response.choices) != 1:
                            record['status'] = 'unexpected_choice_count'
                        elif response.choices[0].finish_reason != 'stop':
                            record['status'] = 'non_stop_finish_reason'
                        else:
                            new_rows, status = g.parse_response(response.choices[0].message.content,
                                                               branch, requested[branch], seed)
                            rows.extend(new_rows)
                            record.update(status=status, parsed_proposals=len(new_rows))
                    except KeyboardInterrupt:
                        record['status'] = 'interrupted'
                    except Exception as exc:
                        # Exception messages can contain sensitive headers/body;
                        # record class and HTTP status, not credentials or body.
                        record.update(error_type=type(exc).__name__,
                                      http_status=getattr(exc, 'status_code', None))
                    finally:
                        audit.finalize()
                        record['elapsed_seconds'] = time.monotonic() - start
                        events = audit.events[before:]
                        record['observed_requests'] = len(events)
                        if len(events) == 1 and record['sdk_usage'] is not None:
                            event = events[0]
                            record['usage_reconciled'] = (
                                event['kind'] == 'generation' and event['usage_status'] == 'reported'
                                and event['model'] == record['sdk_model']
                                and all(event[key] == value for key, value in record['sdk_usage'].items()))
                        records.append(record)
                        write_json(out / f'{branch}_receipt.json', record)
                    # Never make another request if accounting failed or an
                    # invocation was blocked; preserve unattempted branch slots.
                    if not record['usage_reconciled'] or audit.blocked or record['status'] == 'interrupted':
                        break
    except Exception as exc:
        write_json(out / 'client_error.json', {'error_type': type(exc).__name__})
    usage = summarize(audit.events, prices['models'])
    usage.update({'request_budget': max_requests, 'blocked_requests': audit.blocked,
                  'sdk_clients_attached': audit.sdk_clients_attached,
                  'price_source': prices['source'], 'price_date': prices['date'],
                  'usage_verified': (len(records) == needed and all(r['usage_reconciled'] for r in records)
                                     and len(audit.events) == needed and audit.blocked == 0 and
                                     usage['generation_requests'] == needed and
                                     usage['all_observed_responses_reported_usage'])})
    write_json(out / 'transport_usage.json', audit.events)
    write_json(out / 'transport_summary.json', usage)
    completed = (len(records) == needed and all(r['status'] == 'parsed' for r in records)
                 and usage['usage_verified'] and not (out / 'client_error.json').exists())
    return rows, records, usage, completed


def create_output(path):
    path = path.expanduser().resolve()
    if path == ROOT or ROOT in path.parents:
        raise ValueError('output must be outside repository')
    path.mkdir(parents=True, exist_ok=False, mode=0o700)
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--generator', choices=c.GENERATORS, required=True)
    parser.add_argument('--seed', type=int, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--field-count', type=int)
    parser.add_argument('--state-count', type=int)
    parser.add_argument('--live', action='store_true', help='consent to paid API calls (direct_llm only)')
    parser.add_argument('--max-api-requests', type=int)
    args = parser.parse_args(argv)
    try:
        if args.seed < 0:
            raise ValueError('seed must be nonnegative')
        if args.generator == 'bsfuzzer':
            if args.field_count is not None or args.state_count is not None:
                raise ValueError('original inventory imports all occurrences; no generation counts')
        else:
            if args.field_count is None or args.state_count is None:
                raise ValueError('explicit field and state counts required')
            g.check_counts(args.field_count, args.state_count)
        if args.generator == 'direct_llm':
            needed = int(args.field_count > 0) + int(args.state_count > 0)
            if not args.live or args.max_api_requests not in range(needed, 3):
                raise ValueError('direct LLM needs --live and explicit request allowance (one per nonzero branch, max two)')
            if not os.environ.get('OPENAI_API_KEY') or package_version('openai') is None:
                raise ValueError('OpenAI SDK and environment API key required')
        elif args.live or args.max_api_requests is not None:
            raise ValueError('API options valid only for direct_llm')
        scope_check = verify_scope()
        out = create_output(args.out)
        manifest = {'format': 'generation-run-1', 'partition': 'development',
                    'generator': args.generator, 'seed': args.seed, 'pairing': c.PAIRING,
                    'scope': c.catalog(), 'scope_checks': scope_check,
                    'started_utc': datetime.now(timezone.utc).isoformat(),
                    'repository_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
                    'python_version': platform.python_version(),
                    'sdk_versions': {name: package_version(name) for name in ('openai', 'httpx', 'httpx2')},
                    'source_sha256': {str(p.relative_to(ROOT)): c.file_hash(p) for p in
                                      (Path(c.__file__), Path(g.__file__), Path(__file__),
                                       ROOT / 'srcs/Send_Packet/passkey_state_probe.py',
                                       ROOT / 'srcs/Comparison/pilot_usage.py', PRICES)},
                    'requested': {'field': args.field_count, 'state': args.state_count},
                    'live_api': args.live, 'max_api_requests': args.max_api_requests,
                    'llm_provider_seed_sent': False, 'hardware_run': False,
                    'final_evaluation': False}
        write_json(out / 'manifest.json', manifest)
        start = time.monotonic()
        complete = True
        records = []
        details = {}
        if args.generator == 'bsfuzzer':
            rows, details = original_inventory(args.seed)
        elif args.generator == 'template':
            rows = g.template_generate(args.seed, args.field_count, args.state_count)
            details = {'algorithm': 'uniform_byte_and_single_generic_sequence_edit_v1',
                       'llm_requests': 0}
        else:
            rows, records, usage, complete = direct_generate(out, args.seed, args.field_count,
                                                              args.state_count, args.max_api_requests)
            details = {'model': g.MODEL, 'temperature': g.TEMPERATURE,
                       'transport': usage, 'provider_sampling_reproducible': False,
                       'request_receipts': records}
        elapsed = time.monotonic() - start
        write_rows(out / 'candidates.jsonl', rows)
        write_json(out / 'legacy_preview.json', c.preview_legacy(rows))
        branch_counts = c.counts(rows)
        for branch, n in manifest['requested'].items():
            if n is not None:
                proposed = branch_counts[branch]['proposed']
                branch_counts[branch].update(requested=n,
                    within_budget_proposed=min(n, proposed),
                    unfilled_slots=max(0, n - proposed),
                    exact_requested_count=(proposed == n))
        summary = {'status': 'completed' if complete else 'incomplete',
                   'status_meaning': 'Pipeline status, not candidate validity or fulfillment of requested counts.',
                   'partition': 'development', 'generator': args.generator,
                   'scope': c.SCOPE, 'seed': args.seed, 'branch_counts': branch_counts,
                   'generation_or_import_elapsed_seconds': elapsed,
                   'details': details, 'execution_authorized': False,
                   'started_hardware_cases': 0, 'accuracy_computed': False,
                   'artifact_sha256': {p.name: c.file_hash(p) for p in sorted(out.iterdir()) if p.is_file()}}
        write_json(out / 'summary.json', summary)
        print(json.dumps(summary, indent=2))
        return 0 if complete else 2
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print('GATE: STOP: ' + str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
