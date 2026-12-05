#!/usr/bin/env python3
"""Bounded Stage 5.3 development smoke, using the same inherited SC executor.

plan is offline; run requires explicit owned-ESP32/JW attestation and a live
serial log. review is read-only. No API calls, final datasets, or accuracy.
The unified multi-seed/time-budget campaign scheduler is a separate milestone.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from srcs.Generation import candidates as c, generators as g, execution as e
from scripts import stage5_generate as gen
from srcs.Oracle.adapters.semfuzz import normalize_semfuzz_record
from scripts import review_stage339_justworks_esp32 as device_review

SOURCE_DIRS = {'bsfuzzer': 'original', 'direct_llm': 'direct', 'template': 'template'}
REFERENCE_CENTRAL = 'c2:91:7b:34:8a:15'  # existing standalone reference only
REFERENCE_TIMEOUT = 180
SERIAL_TAIL_SECONDS = 1.2
# The smoke explicitly uses the same inherited mode/packet layer for each
# generator. Do not inherit unattended Passkey opt-ins or timeline TX logging.
DISABLED_ENV = ('BSFUZZ_ORACLE_TIMELINE_CAPTURE', 'BSFUZZ_STAGE339_UNATTENDED',
                'BSFUZZ_STAGE339_TARGET_PASSKEY_CONFIRMED', 'BSFUZZ_STAGE339_FIXED_PASSKEY')


def source_file(directory, name):
    e.require(isinstance(name, str) and name not in ('', '.', '..') and Path(name).name == name,
              'invalid artifact filename')
    file = directory / name
    e.require(file.is_file() and not file.is_symlink(), 'missing or symbolic artifact: ' + str(file))
    return file


def code_hashes():
    paths = [Path(__file__), Path(e.__file__), Path(c.__file__), Path(g.__file__), Path(gen.__file__),
             gen.FUZZER, gen.XML, ROOT/'srcs/Send_Packet/Bluetooth_SUL.py',
             ROOT/'srcs/Send_Packet/Packet_Constuction.py', ROOT/'libs/driver/NRF52_dongle.py',
             ROOT/'srcs/Send_Packet/AutoDiscovery.py', ROOT/'srcs/Send_Packet/constant.py',
             ROOT/'srcs/Config_File/Esp32/config.py', ROOT/'srcs/Config_File/Esp32/esp_ble_security.ini',
             ROOT/'ble_secure_connections_pairing_test.py', ROOT/'scripts/review_stage3310_justworks_trace.py',
             Path(device_review.__file__), ROOT/'srcs/Oracle/adapters/campaign_timeline.py',
             ROOT/'srcs/Test_Seq_Generation/pairing_coverage_model.py',
             ROOT/'srcs/Test_Seq_Generation/mutation_execution.py']
    return {str(p.relative_to(ROOT)): c.file_hash(p) for p in paths}


def load_generation(directory, generator):
    """Re-read generation evidence; do not trust claimed eligibility/counts.

    These are local content-integrity checks, not authenticated API receipts.
    The original and template outputs can be reconstructed deterministically;
    direct LLM output is reconstructed from retained response content, no API.
    """
    directory = Path(directory).resolve()
    e.require(ROOT not in directory.parents and directory != ROOT, 'generation input must be external')
    summary_path = source_file(directory, 'summary.json')
    summary = e.read_json(summary_path)
    files = summary['artifact_sha256']
    e.require(type(files) is dict and {'manifest.json', 'candidates.jsonl', 'legacy_preview.json'} <= set(files),
              'missing required generation artifacts')
    e.require(set(files) | {'summary.json'} == {p.name for p in directory.iterdir()},
              'generation directory does not match artifact inventory')
    for name, expected in files.items():
        e.require(c.file_hash(source_file(directory, name)) == expected, 'generation artifact changed: ' + name)
    manifest = e.read_json(directory/'manifest.json')
    seed = manifest['seed']
    e.require(type(seed) is int and seed >= 0 and manifest['format'] == 'generation-run-1' and
              manifest['scope'] == c.catalog() and manifest['scope_checks'] == gen.verify_scope() and
              manifest['pairing'] == c.PAIRING and manifest['hardware_run'] is False and
              manifest['final_evaluation'] is False and summary['status'] == 'completed' and
              summary['scope'] == c.SCOPE and summary['seed'] == seed and
              summary['execution_authorized'] is False and summary['started_hardware_cases'] == 0 and
              summary['accuracy_computed'] is False and
              all(m['partition'] == 'development' and m['generator'] == generator for m in (manifest, summary)),
              'wrong generation scope, partition, provenance or pipeline status')
    # Verify the actual source revision fingerprints saved by Stage 5.2. Its
    # commit may predate the Stage 5.2 commit: content, not that HEAD, is binding.
    expected_sources = {str(p.relative_to(ROOT)): c.file_hash(p) for p in
                        (Path(c.__file__), Path(g.__file__), Path(gen.__file__),
                         ROOT/'srcs/Send_Packet/passkey_state_probe.py',
                         ROOT/'srcs/Comparison/pilot_usage.py', gen.PRICES)}
    e.require(manifest['source_sha256'] == expected_sources, 'generation source fingerprints differ')
    rows = e.read_rows(directory/'candidates.jsonl')
    e.require(all(r['generator'] == generator and r['seed'] == seed for r in rows), 'mixed candidate provenance')
    preview = c.preview_legacy(rows)
    e.require(preview == e.read_json(directory/'legacy_preview.json'), 'candidate preview mismatch')
    requested = manifest['requested']
    e.require(set(requested) == set(c.BRANCHES), 'invalid branch requests')
    if generator == 'bsfuzzer':
        regenerated, details = gen.original_inventory(seed)
        e.require(requested == {'field': None, 'state': None} and summary['details'] == details and
                  manifest['live_api'] is False, 'original corpus provenance mismatch')
    else:
        g.check_counts(requested['field'], requested['state'])
        if generator == 'template':
            e.require(manifest['live_api'] is False, 'template cannot use API')
            regenerated = g.template_generate(seed, requested['field'], requested['state'])
        else:
            parameters = {b: g.request_parameters(b, requested[b]) for b in c.BRANCHES if requested[b]}
            e.require(manifest['live_api'] is True and e.read_json(directory/'requests.json') == parameters,
                      'direct LLM prompt/configuration mismatch')
            transport = e.read_json(directory/'transport_summary.json')
            e.require(transport['usage_verified'] is True and transport['observed_requests'] == len(parameters) and
                      transport['generation_requests'] == len(parameters) and transport['blocked_requests'] == 0 and
                      transport['request_budget'] == manifest['max_api_requests'] and
                      summary['details']['transport'] == transport and summary['details']['model'] == g.MODEL,
                      'direct generation accounting incomplete')
            from srcs.Comparison.pilot_usage import summarize
            transport_events = e.read_json(directory/'transport_usage.json')
            rates = e.read_json(gen.PRICES)['models']
            observed_usage = summarize(transport_events, rates)
            e.require(len(transport_events) == len(parameters) and
                      all(transport[k] == v for k,v in observed_usage.items()), 'direct transport totals differ from events')
            regenerated, receipts = [], []
            for index, branch in enumerate(parameters):
                response = e.read_json(directory/f'{branch}_response.json')
                receipt = e.read_json(directory/f'{branch}_receipt.json')
                e.require(len(response['choices']) == 1 and response['choices'][0]['finish_reason'] == 'stop' and
                          receipt['status'] == 'parsed' and receipt['usage_reconciled'] is True and
                          receipt['sdk_model'] == response['model'] and receipt['branch'] == branch and
                          receipt['requested'] == requested[branch], 'direct generation response/receipt mismatch')
                raw_usage = response['usage']
                expected_usage = {'input_tokens': raw_usage['prompt_tokens'],
                                  'output_tokens': raw_usage['completion_tokens'],
                                  'total_tokens': raw_usage['total_tokens']}
                event = transport_events[index]
                e.require(all(type(v) is int and v >= 0 for v in expected_usage.values()) and
                          expected_usage['input_tokens'] + expected_usage['output_tokens'] == expected_usage['total_tokens'] and
                          receipt['sdk_usage'] == expected_usage and receipt['observed_requests'] == 1 and
                          event['kind'] == 'generation' and event['usage_status'] == 'reported' and
                          event['model'] == response['model'] and all(event[k] == v for k,v in expected_usage.items()),
                          'direct response usage differs from independent transport receipt')
                parsed, status = g.parse_response(response['choices'][0]['message']['content'], branch, requested[branch], seed)
                e.require(status == 'parsed' and len(parsed) == receipt['parsed_proposals'], 'direct response parse mismatch')
                regenerated.extend(parsed)
                receipts.append(receipt)
            e.require(receipts == summary['details']['request_receipts'], 'direct receipt inventory mismatch')
    e.require(rows == regenerated, 'candidate content differs from saved generator source')
    branch_counts = c.counts(rows)
    for branch, n in requested.items():
        if n is not None:
            proposed = branch_counts[branch]['proposed']
            branch_counts[branch].update(requested=n, within_budget_proposed=min(n, proposed),
                                        unfilled_slots=max(0, n-proposed), exact_requested_count=(n == proposed))
    e.require(branch_counts == summary['branch_counts'], 'generation accounting mismatch')
    return rows, {'summary_sha256': c.file_hash(summary_path), 'manifest_sha256': files['manifest.json'],
                  'candidates_sha256': files['candidates.jsonl'], 'seed': seed, 'branch_counts': branch_counts}


def plan_document(directory, generators, fields, states):
    inventories, receipts = {}, {}
    for generator in generators:
        inventories[generator], receipts[generator] = load_generation(directory/'generation'/generator, generator)
    e.require(len({r['seed'] for r in receipts.values()}) == 1, 'smoke generation seed identifiers differ')
    schedule = e.select(inventories, generators, fields, states)
    plan = {'format': e.PLAN_FORMAT, 'partition': 'development', 'scope': c.SCOPE,
            'pairing': c.PAIRING, 'seed': next(iter(receipts.values()))['seed'],
            'generators': list(generators), 'field_per_generator': fields, 'state_per_generator': states,
            'selection_policy': 'first_eligible_occurrences_fields_then_states_fixed_generator_order_no_dedup',
            'generation_runs': receipts, 'code_sha256': code_hashes(), 'schedule': schedule,
            'reference_counts_as_test': False, 'final_experiment': False}
    plan['plan_sha256'] = c.digest(plan)
    return plan


def make_plan(source, out, generators, fields, states):
    gen.verify_scope()
    source = source.resolve()
    # Validate inputs and counts before creating the output directory.
    for generator in generators:
        load_generation(source/SOURCE_DIRS[generator], generator)
    out = gen.create_output(out)
    (out/'generation').mkdir()
    for generator in generators:
        path = source/SOURCE_DIRS[generator]
        dest = out/'generation'/generator
        dest.mkdir()
        for name in e.read_json(path/'summary.json')['artifact_sha256'] | {'summary.json': None}:
            shutil.copyfile(source_file(path, name), dest/name)
    plan = plan_document(out, generators, fields, states)
    e.write_json(out/'plan.json', plan)
    print('PLAN PASS: ' + str(len(plan['schedule'])) + ' development cases; no BLE/API')
    for item in plan['schedule']:
        row = item['candidate']
        print(f"  {item['number']:02d} {row['candidate_id']} {row['raw']}")
    return plan


def verify_plan(directory):
    plan = e.read_json(directory/'plan.json')
    recomputed = plan_document(directory, plan['generators'], plan['field_per_generator'], plan['state_per_generator'])
    e.require(plan == recomputed, 'plan or generator snapshots differ from frozen inputs')
    return plan


def live_environment(port):
    env = os.environ.copy()
    # The runner neither needs nor exposes any API credentials. Child code
    # passes config_file=None to Fuzz_Session; never invokes response validation.
    for key in DISABLED_ENV + ('OPENAI_API_KEY', 'GROK_API_KEY', 'XAI_API_KEY'):
        env.pop(key, None)
    # Fix the same existing ESP32 setup for each generator, not a hidden mode
    # switch. Target address remains the historical scanning hint only.
    env.update(BSFUZZ_PORT=port, BSFUZZ_PAIRING_TYPE='sc', BSFUZZ_PACKET_LAYER='1',
               BSFUZZ_AUTO_DISCOVER='1', BSFUZZ_TARGET_NAME='ESP_BLE_SECURITY',
               BSFUZZ_TARGET_SERVICE_UUID16='0x180D', BSFUZZ_DISCOVERY_TIMEOUT='25',
               BSFUZZ_REFRESH_SECONDS='900', BSFUZZ_RAT='1',
               BSFUZZ_TARGET_ADDRESS='76:11:B6:3E:4F:DF', BSFUZZ_RESUME_FROM='1')
    return env


def runtime_paths():
    # Match the inherited Stage 4.9 entry point, including vendored Scapy.
    sys.path[:0] = [str(ROOT), str(ROOT/'srcs'), str(ROOT/'scripts'),
                    str(ROOT/'libs'), str(ROOT/'libs/boofuzz')]


def worker(directory):
    """Internal worker. The parent verifies plan, attestation and timeout.

    One inherited Fuzz_Session.fuzz call with one candidate; no retries,
    replacement selection or hidden suffix. New driver/SUL per occurrence.
    """
    runtime_paths()
    import logging
    from scapy.layers.bluetooth4LE import BTLE
    from BSFuzz.srcs.Config_File.Esp32 import config
    from BSFuzz.srcs.Send_Packet.Bluetooth_SUL import Bluetooth_SUL
    from BSFuzz.libs.driver.NRF52_dongle import NRF52Dongle
    from BSFuzz.srcs.Send_Packet.AutoDiscovery import discover_target
    from BSFuzz.srcs.Test_Seq_Generation.SemFuzz import Fuzz_Session
    from BSFuzz.srcs.Log_Config.logger_config import configure_logger
    from BSFuzz.srcs.Packet_Process.Out_map import get_map
    from srcs.Oracle.adapters.campaign_timeline import frame, baseline_frame

    directory = directory.resolve()
    run = e.read_json(directory.parent.parent/'run_manifest.json')
    item = e.read_json(directory/'case.json')
    e.require(run['format'] == e.RUN_FORMAT and run['partition'] == 'development' and
              run['owned_esp32_attested'] is True and run['jw_firmware_attested'] is True and
              item in run['schedule'] and run['code_sha256'] == code_hashes(), 'worker manifest mismatch')
    e.require(directory.name == f"case_{item['number']:03d}" and
              ROOT not in directory.parents, 'worker path mismatch')
    e.require((directory/'started.json').is_file() and not (directory/'receipt.json').exists() and
              not (directory/'journal.jsonl').exists(), 'worker requires a fresh dispatched case')
    row = item['candidate']
    fields, states = e.legacy_inputs(row)
    e.require(all(item[k] == v for k, v in e.identities(row).items()), 'worker identity mismatch')
    e.write_json(directory/'fields.json', fields)
    e.write_json(directory/'states.json', states)
    reviewed_xml = directory.parent.parent/'reviewed.xml'
    e.require(c.file_hash(reviewed_xml) == gen.XML_SHA, 'reviewed XML changed')
    e.require(config.device['pairing_type'] == 'sc' and config.device['packet_layer'] == 1 and
              config.device['port_name'] == run['port'] and config.device['auto_discover'] is True and
              config.device['target_name'] == 'ESP_BLE_SECURITY' and
              not any(os.environ.get(k) for k in DISABLED_ENV), 'unexpected legacy runtime configuration')
    # Require the actual vendored Scapy, whose byte-field behavior was tested
    # in Stage 5.2, rather than accidentally using a system package.
    import scapy
    e.require(ROOT/'libs' in Path(scapy.__file__).resolve().parents, 'not using vendored Scapy')
    configure_logger('stage53_jw', str(directory/'host.log'), logging.INFO)
    journal = e.Journal(directory/'journal.jsonl')
    driver = None
    try:
        journal.add('worker_entered')
        device = config.device
        driver = NRF52Dongle(port_name=device['port_name'], logs_pcap=False)
        def refresh(address, rat):
            return discover_target(driver, target_name=device['target_name'], previous_address=address,
                                   previous_rat=rat, iat=device['iat'], service_uuid=device['target_service_uuid16'],
                                   timeout=device['discovery_timeout'])
        address, rat = refresh(device['advertiser_address'], device['rat'])
        journal.add('target_discovered', address=address, rat=rat)
        sul = Bluetooth_SUL(driver, address, device['iat'], rat, device['role'], device['rx_len'], device['tx_len'],
                            'stage53_jw', None, 'll_pkts', device['config_file'],
                            return_handle_layer=['ll_pkts','smp_pkts'], send_handle_layer=['ll_pkts','smp_pkts'],
                            passkey_entry=False, auto_discover_fn=refresh, refresh_interval=device['refresh_interval'])
        def packet_name(data):
            return get_map('|'.join(BTLE(data).summary().split(' / ')))
        def request_bytes(packet):
            layer = packet.getlayer(c.FIELD_LAYER)
            e.require(layer is not None, 'missing actual pairing request layer')
            return bytes(layer)
        observed = e.ObservedSession(row, sul, driver, journal, packet_name=packet_name,
                                     request_bytes=request_bytes,
                                     frame=lambda data, plaintext: frame(data) if plaintext else baseline_frame(data))
        observed.install()
        session = Fuzz_Session(sul=sul, logger_handle='stage53_jw', config_file=None,
                               block_packet=config.fuzz['block_packet'],
                               block_packet_truncated=config.fuzz['block_packet_truncated'],
                               block_packet_add=config.fuzz['block_packet_add'],
                               output_file_path=str(directory/'record.jsonl'), pairing_type='sc', resume_from=1)
        e.require(session.base_path == list(c.BASE_PATH), 'legacy base path changed')
        session.field_semseed_file_path = str(directory/'fields.json')
        session.state_semseed_file_path = str(directory/'states.json')
        session.semfuzz_xml_path = str(reviewed_xml)
        session.fuzz()
        journal.add('worker_fuzz_returned')
    finally:
        try:
            if driver is not None:
                driver.close()
                journal.add('driver_closed')
        finally:
            journal.close()


def subprocess_case(command, log_path, env, timeout):
    """One bounded process, no retries. The log survives failure or timeout."""
    with log_path.open('xb') as log:
        try:
            result = subprocess.run(command, cwd=ROOT, env=env, stdout=log,
                                    stderr=subprocess.STDOUT, timeout=timeout)
        except subprocess.TimeoutExpired:
            return {'status': 'timed_out', 'returncode': None}
        except KeyboardInterrupt:
            return {'status': 'interrupted', 'returncode': None}
        except OSError as exc:
            return {'status': 'failed', 'returncode': None, 'error_type': type(exc).__name__}
        return {'status': 'returned' if result.returncode == 0 else 'failed', 'returncode': result.returncode}


def device_slice(path, serial_path, start):
    raw = e.serial_delta(serial_path, start)
    (path/'esp32_delta.log').write_bytes(raw)
    complete = e.complete_serial_lines(raw, start['at_line_boundary'])
    (path/'esp32_complete_lines.log').write_bytes(complete)
    return {'raw_bytes': len(raw), 'complete_line_bytes': len(complete),
            'serial_start': start, 'raw_sha256': c.file_hash(path/'esp32_delta.log'),
            'complete_lines_sha256': c.file_hash(path/'esp32_complete_lines.log')}


def inspect_case(directory, item, process, serial_receipt):
    """Re-evaluate retained actual case data; never treat no trace as a pass."""
    row = item['candidate']
    outcome = {'number': item['number'], 'candidate_id': row['candidate_id'],
               'generator': row['generator'], 'branch': row['branch'], 'started': True,
               'attempted': None, 'field_attempt_changed': None, 'exported': False,
               'status': process['status'] if process['status'] != 'returned' else 'evidence_error',
               'device_state_evidence': 'unavailable', 'device_review': None,
               'evidence': None, 'legacy_normalizable': None, 'reason': None}
    evidence = None
    try:
        events = e.read_rows(directory/'journal.jsonl')
        evidence = e.inspect_journal(row, events)
        # An interrupted prefix without a send record is not definitive proof
        # of no attempt: parent could kill a worker during an unflushed write.
        outcome['attempted'] = (True if evidence['candidate_attempt_observed'] else
                                False if process['status'] in ('returned', 'failed') else None)
        outcome['field_attempt_changed'] = evidence['field_attempt_changed']
        outcome['evidence'] = {k: v for k, v in evidence.items() if k != 'outputs'}
        if process['status'] == 'returned':
            e.require(process['returncode'] == 0 and [x['event'] for x in events[-2:]] ==
                      ['worker_fuzz_returned', 'driver_closed'], 'worker did not return and close normally')
            native = e.read_rows(directory/'record.jsonl.execution.jsonl')
            records = e.read_rows(directory/'record.jsonl') if (directory/'record.jsonl').exists() else []
            e.require(len(native) == 1, 'expected one native execution event')
            if native[0]['status'] == 'skipped':
                e.require(not records and not evidence['candidate_attempt_observed'] and
                          native[0]['candidate_index'] == 1 and native[0]['branch'] == row['branch'] and
                          native[0]['mutation'] == row['raw'] and native[0]['transmission'] == 'not_attempted',
                          'runtime skip contradicts execution evidence')
                outcome.update(status='runtime_skipped', reason=native[0]['reason'])
            else:
                e.require(len(records) == 1, 'expected one legacy record')
                e.verify_legacy(row, records[0], native[0], evidence)
                outcome['status'] = 'completed'
                # Keep unnormalizable native records visible, not silently dropped.
                try:
                    normalize_semfuzz_record(records[0], 'record.jsonl', 1)
                except ValueError:
                    outcome['legacy_normalizable'] = False
                else:
                    outcome['legacy_normalizable'] = True
                outcome['exported'] = True
        else:
            outcome['reason'] = 'worker_' + process['status']
    except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
        if process['status'] == 'returned':
            outcome['status'] = 'evidence_error'
        outcome['reason'] = 'journal_or_legacy_review: ' + str(exc)[:240]
    if serial_receipt is None:
        # This is an instrumentation failure, not a device fault. Keep any
        # independently verified execution observations and stop the run.
        outcome['serial_capture_error'] = True
    else:
        outcome['serial_capture_error'] = False
        raw = (directory/'esp32_delta.log').read_bytes()
        complete = (directory/'esp32_complete_lines.log').read_bytes()
        e.require(c.file_hash(directory/'esp32_delta.log') == serial_receipt['raw_sha256'] and
                  c.file_hash(directory/'esp32_complete_lines.log') == serial_receipt['complete_lines_sha256'] and
                  len(raw) == serial_receipt['raw_bytes'] and len(complete) == serial_receipt['complete_line_bytes'] and
                  complete == e.complete_serial_lines(raw, serial_receipt['serial_start']['at_line_boundary']),
                  'serial slice changed')
        if evidence and isinstance(evidence['central'], str) and e.MAC.fullmatch(evidence['central']):
            try:
                # Existing conservative reviewer: one connection, matching
                # central, no inferred protocol states/transitions.
                report = device_review.review(directory/'esp32_complete_lines.log', evidence['central'])
            except (OSError, ValueError) as exc:
                outcome['device_state_evidence'] = 'unverified'
                outcome['device_review_reason'] = str(exc)[:240]
            else:
                outcome['device_state_evidence'] = 'reviewed_lower_bound'
                outcome['device_review'] = report
    return outcome


def not_started(item, reason):
    row = item['candidate']
    return {'number': item['number'], 'candidate_id': row['candidate_id'], 'generator': row['generator'],
            'branch': row['branch'], 'started': False, 'attempted': False, 'status': 'not_started',
            'reason': reason, 'field_attempt_changed': None, 'exported': False,
            'device_state_evidence': 'unavailable', 'device_review': None,
            'legacy_normalizable': None, 'evidence': None, 'serial_capture_error': False}


def output_inventory(directory):
    return {p.name: c.file_hash(p) for p in sorted(directory.iterdir()) if p.is_file() and p.name != 'receipt.json'}


def exports(out, manifest, outcomes, *, write):
    """Export only actual completed legacy records. Account for every other case.

    One source per generator (same seed), exact native JSONL bytes. Mapping is
    separate from the protected legacy record. Comparison currently can't ingest
    a not-started legacy row, so its denominator is NOT the scheduled denominator.
    """
    sources, mapping = [], []
    for generator in manifest['generators']:
        completed = [o for o in outcomes if o['generator'] == generator and o['exported']]
        if not completed:
            continue
        path = out/f'{generator}_records.jsonl'
        records = b''.join((out/'cases'/f"case_{o['number']:03d}"/'record.jsonl').read_bytes() for o in completed)
        if write:
            with path.open('xb') as stream:
                stream.write(records)
        else:
            e.require(path.read_bytes() == records, 'aggregate legacy source changed')
        run_id = manifest['run_id'] + '-' + generator
        sources.append({'kind': 'semfuzz', 'path': str(path), 'pairing': c.PAIRING,
                        'configuration': c.PAIRING, 'seed': manifest['seed'], 'run_id': run_id,
                        'partition': 'development'})
        for number, outcome in enumerate(completed, 1):
            item = manifest['schedule'][outcome['number']-1]
            mapping.append({'case_id': f'{run_id}:{number}', 'execution_id': manifest['run_id'] + ':' + str(outcome['number']),
                            'candidate_id': outcome['candidate_id'], 'generator': generator, 'branch': outcome['branch'],
                            'source_line': number, 'exact_case_sha256': item['exact_case_sha256'],
                            'normalized_definition_sha256': item['normalized_definition_sha256'],
                            'execution_actions_sha256': item['execution_actions_sha256'],
                            'record_sha256': c.file_hash(out/'cases'/f"case_{outcome['number']:03d}"/'record.jsonl'),
                            'legacy_normalizable': outcome['legacy_normalizable']})
    sources_doc = {'format': 'paired-sources-1', 'sources': sources}
    if write:
        e.write_json(out/'sources.json', sources_doc)
        e.write_rows(out/'trace_mapping.jsonl', mapping)
    else:
        e.require(e.read_json(out/'sources.json') == sources_doc and e.read_rows(out/'trace_mapping.jsonl') == mapping,
                  'paired source mapping changed')
    return len(mapping)


def run_summary(manifest, outcomes, reference, elapsed_ns, exported):
    summary = e.summarize(outcomes, manifest['schedule'])
    e.require(summary['total']['exported_legacy_records'] == exported, 'export count mismatch')
    # Reconcile the scheduling denominator against the full source inventory.
    generation_accounting = {}
    for generator, generation in manifest['generation_runs'].items():
        generation_accounting[generator] = {}
        for branch, counts in generation['branch_counts'].items():
            scheduled = summary['by_generator'][generator]['by_branch'][branch]['scheduled']
            eligible = counts['static_eligible']
            e.require(0 <= scheduled <= eligible <= counts['proposed'], 'generation/schedule denominator mismatch')
            generation_accounting[generator][branch] = {'proposed': counts['proposed'],
                'static_eligible': eligible, 'not_static_eligible': counts['proposed']-eligible,
                'scheduled': scheduled, 'eligible_not_selected': eligible-scheduled}
    summary['generation_accounting'] = generation_accounting
    summary.update(format='stage53-summary-1', partition='development', run_id=manifest['run_id'],
                   plan_sha256=manifest['plan_sha256'], reference_status=reference['status'],
                   reference_in_campaign_counts=False, campaign_wall_elapsed_ns=elapsed_ns,
                   campaign_status='completed' if reference['status'] == 'passed' and
                       all(o['status'] == 'completed' and not o['serial_capture_error'] for o in outcomes) else 'stopped',
                   coverage_basis='per_case_existing_ESP32_device_state_lower_bound_only_no_TX_credit_no_edge_inference',
                   paired_export_denominator='actual_integrity_checked_legacy_records_only; see scheduled outcome counts',
                   negotiated_method_established_for_mutations=False, physical_observation_complete=False,
                   paid_api_requests=0, accuracy_computed=False, final_evaluation=False)
    return summary


def run(plan_dir, out, serial_path, port, timeout, owned, jw):
    e.require(owned and jw, 'explicit owned ESP32 and SC Just Works firmware confirmations required')
    e.require(type(timeout) is int and 30 <= timeout <= 180, 'case timeout must be 30..180 seconds')
    serial_path = serial_path.resolve()
    e.require(serial_path.is_file() and ROOT not in serial_path.parents, 'external ESP32 serial capture file required')
    e.require(Path(port).is_absolute() and stat.S_ISCHR(Path(port).stat().st_mode), 'dongle serial character device missing')
    plan_dir = plan_dir.resolve()
    plan = verify_plan(plan_dir)
    out = gen.create_output(out)
    # Prevent copying a stale reference or generation pilot into the run.
    shutil.copytree(plan_dir/'generation', out/'generation')
    shutil.copyfile(plan_dir/'plan.json', out/'plan.json')
    e.require(verify_plan(out) == plan, 'plan snapshot mismatch')
    (out/'reviewed.xml').write_bytes(gen.XML.read_bytes().replace(b'\r\n', b'\n'))
    e.require(c.file_hash(out/'reviewed.xml') == gen.XML_SHA, 'XML snapshot mismatch')
    (out/'cases').mkdir()
    ref_dir = out/'reference'
    ref_dir.mkdir()
    env = live_environment(port)
    manifest = {'format': e.RUN_FORMAT, 'partition': 'development', 'run_id': 's53-' + uuid.uuid4().hex,
                'plan_sha256': plan['plan_sha256'], 'seed': plan['seed'], 'generators': plan['generators'],
                'schedule': plan['schedule'], 'code_sha256': plan['code_sha256'],
                'generation_runs': plan['generation_runs'],
                'repo_commit': subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
                'started_utc': e.utc(), 'pairing': c.PAIRING, 'owned_esp32_attested': True,
                'jw_firmware_attested': True, 'port': port, 'serial_log': str(serial_path),
                'case_timeout_seconds': timeout, 'reference_timeout_seconds': REFERENCE_TIMEOUT,
                'serial_capture_tail_seconds': SERIAL_TAIL_SECONDS,
                'bsfuzz_environment': {k: v for k,v in env.items() if k.startswith('BSFUZZ_') and k in (
                    'BSFUZZ_PORT','BSFUZZ_PAIRING_TYPE','BSFUZZ_PACKET_LAYER','BSFUZZ_AUTO_DISCOVER',
                    'BSFUZZ_TARGET_NAME','BSFUZZ_TARGET_SERVICE_UUID16','BSFUZZ_DISCOVERY_TIMEOUT',
                    'BSFUZZ_REFRESH_SECONDS','BSFUZZ_RAT','BSFUZZ_TARGET_ADDRESS','BSFUZZ_RESUME_FROM')},
                'disabled_environment': list(DISABLED_ENV), 'executor': 'one_fresh_legacy_Fuzz_Session_per_case',
                'seed_scope': 'generation_identifier_not_transport_rng_seed',
                'observation_policy': 'legacy_response_plus_link_filtered_redacted_host_frames_and_external_serial',
                'final_experiment': False}
    e.write_json(out/'run_manifest.json', manifest)
    start_ns = time.monotonic_ns()
    reference = {'status': 'failed', 'reason': None}
    try:
        before = e.serial_start(serial_path)
        e.write_json(ref_dir/'started.json', {'serial_start': before, 'started_utc': e.utc()})
        process = subprocess_case([sys.executable, str(ROOT/'ble_secure_connections_pairing_test.py')],
                                  ref_dir/'host.log', env, REFERENCE_TIMEOUT)
        time.sleep(SERIAL_TAIL_SECONDS)
        receipt = device_slice(ref_dir, serial_path, before)
        reference.update(process=process, serial_receipt=receipt)
        e.require(process['status'] == 'returned', 'strict Just Works reference process did not succeed')
        from scripts.review_stage3310_justworks_trace import review
        report = review(ref_dir/'host.log', ref_dir/'esp32_complete_lines.log', REFERENCE_CENTRAL)
        e.write_json(ref_dir/'review.json', report)
        reference['status'] = 'passed'
    except (OSError, ValueError, KeyError, TypeError, KeyboardInterrupt) as exc:
        reference['reason'] = 'reference_gate: ' + (str(exc)[:240] or type(exc).__name__)
    reference['files'] = output_inventory(ref_dir)
    e.write_json(ref_dir/'receipt.json', reference)
    print('REFERENCE ' + reference['status'].upper() + ' (separate from candidates)', flush=True)
    outcomes = []
    stop = None if reference['status'] == 'passed' else 'reference_gate_not_passed'
    for item in manifest['schedule']:
        if stop is not None:
            outcomes.append(not_started(item, stop))
            continue
        directory = out/'cases'/f"case_{item['number']:03d}"
        directory.mkdir()
        e.write_json(directory/'case.json', item)
        print(f"CASE {item['number']}/{len(manifest['schedule'])}: {item['candidate']['candidate_id']}", flush=True)
        try:
            before = e.serial_start(serial_path)
        except (OSError, ValueError, KeyboardInterrupt):
            outcomes.append(not_started(item, 'serial_start_failed'))
            stop = 'serial_start_failed'
            # case.json remains for review, no started.json and no worker.
            continue
        start = time.monotonic_ns()
        timing = {'started_utc': e.utc(), 'campaign_start_offset_ns': start-start_ns, 'serial_start': before}
        e.write_json(directory/'started.json', timing)
        process = subprocess_case([sys.executable, '-m','scripts.stage53_execute','_worker', '--case-dir', str(directory)],
                                  directory/'console.log', env, timeout)
        worker_elapsed = time.monotonic_ns()-start
        serial_receipt = None
        serial_error = None
        try:
            time.sleep(SERIAL_TAIL_SECONDS)
            serial_receipt = device_slice(directory, serial_path, before)
        except (OSError, ValueError, KeyboardInterrupt) as exc:
            serial_error = 'serial_capture: ' + (str(exc)[:240] or type(exc).__name__)
        end = time.monotonic_ns()
        outcome = inspect_case(directory, item, process, serial_receipt)
        outcome.update(execution_id=manifest['run_id'] + ':' + str(item['number']),
                       started_utc=timing['started_utc'], ended_utc=e.utc(),
                       campaign_start_offset_ns=timing['campaign_start_offset_ns'],
                       campaign_end_offset_ns=end-start_ns, worker_elapsed_ns=worker_elapsed,
                       case_wall_elapsed_ns=end-start, serial_error=serial_error)
        receipt = {'process': process, 'serial_receipt': serial_receipt, 'outcome': outcome,
                   'files': output_inventory(directory)}
        e.write_json(directory/'receipt.json', receipt)
        outcomes.append(outcome)
        print(f"  {outcome['status']} attempted={outcome['attempted']} device={outcome['device_state_evidence']}", flush=True)
        if outcome['status'] != 'completed' or outcome['serial_capture_error']:
            stop = 'prior_case_stopped_or_evidence_capture_failed'
    # Every scheduled occurrence is in the ledger, including unstarted cases.
    # Save a complete ledger before exporting or summarizing.
    e.write_rows(out/'outcomes.jsonl', outcomes)
    count = exports(out, manifest, outcomes, write=True)
    elapsed = time.monotonic_ns()-start_ns
    summary = run_summary(manifest, outcomes, reference, elapsed, count)
    summary['artifact_sha256'] = {name: c.file_hash(out/name) for name in
                                  ('run_manifest.json','plan.json','reviewed.xml','outcomes.jsonl','sources.json','trace_mapping.jsonl')}
    summary['case_receipt_sha256'] = {str(p.relative_to(out)): c.file_hash(p)
                                      for p in sorted((out/'cases').glob('*/receipt.json'))}
    summary['reference_receipt_sha256'] = c.file_hash(ref_dir/'receipt.json')
    e.write_json(out/'summary.json', summary)
    print(json.dumps(summary, indent=2))
    return 0 if summary['campaign_status'] == 'completed' else 2


def review_run(out):
    out = out.resolve()
    plan = verify_plan(out)
    manifest, summary = e.read_json(out/'run_manifest.json'), e.read_json(out/'summary.json')
    e.require(manifest['format'] == e.RUN_FORMAT and manifest['partition'] == 'development' and
              manifest['plan_sha256'] == plan['plan_sha256'] and manifest['schedule'] == plan['schedule'] and
              manifest['code_sha256'] == plan['code_sha256'] and manifest['generators'] == plan['generators'] and
              manifest['seed'] == plan['seed'] and manifest['generation_runs'] == plan['generation_runs'], 'run manifest mismatch')
    for name, expected in summary['artifact_sha256'].items():
        e.require(c.file_hash(source_file(out,name)) == expected, 'run artifact changed: ' + name)
    e.require(set(summary['artifact_sha256']) == {'run_manifest.json','plan.json','reviewed.xml','outcomes.jsonl','sources.json','trace_mapping.jsonl'} and
              c.file_hash(out/'reviewed.xml') == gen.XML_SHA, 'run artifact inventory/XML mismatch')
    reference = e.read_json(out/'reference/receipt.json')
    e.require(summary['reference_receipt_sha256'] == c.file_hash(out/'reference/receipt.json') and
              summary['case_receipt_sha256'] == {str(p.relative_to(out)): c.file_hash(p) for p in
                                                   sorted((out/'cases').glob('*/receipt.json'))}, 'receipt inventory changed')
    e.require(reference['files'] == output_inventory(out/'reference'), 'reference artifacts changed')
    if reference['status'] == 'passed':
        from scripts.review_stage3310_justworks_trace import review
        e.require(reference['process']['status'] == 'returned' and
                  review(out/'reference/host.log', out/'reference/esp32_complete_lines.log', REFERENCE_CENTRAL) ==
                  e.read_json(out/'reference/review.json'), 'reference review mismatch')
    outcomes = e.read_rows(out/'outcomes.jsonl')
    e.require(len(outcomes) == len(manifest['schedule']), 'outcome inventory count mismatch')
    previous_end = 0
    stopped = reference['status'] != 'passed'
    for item, outcome in zip(manifest['schedule'], outcomes):
        directory = out/'cases'/f"case_{item['number']:03d}"
        if not outcome['started']:
            e.require(not (directory/'started.json').exists() and not (directory/'receipt.json').exists(),
                      'unstarted case has worker evidence')
            e.require(outcome == not_started(item,outcome['reason']), 'invalid unstarted outcome')
            stopped = True
            continue
        e.require(not stopped, 'case started after a safety STOP')
        receipt = e.read_json(directory/'receipt.json')
        e.require(receipt['files'] == output_inventory(directory) and receipt['outcome'] == outcome and
                  e.read_json(directory/'case.json') == item, 'case artifact or receipt mismatch')
        observed = inspect_case(directory,item,receipt['process'],receipt['serial_receipt'])
        e.require(all(outcome[k] == v for k,v in observed.items()), 'case review differs from recorded outcome')
        start = e.read_json(directory/'started.json')
        e.require(outcome['execution_id'] == manifest['run_id']+':'+str(item['number']) and
                  outcome['started_utc'] == start['started_utc'] and
                  outcome['campaign_start_offset_ns'] == start['campaign_start_offset_ns'] and
                  previous_end <= outcome['campaign_start_offset_ns'] <= outcome['campaign_end_offset_ns'] <= summary['campaign_wall_elapsed_ns'] and
                  outcome['case_wall_elapsed_ns'] == outcome['campaign_end_offset_ns']-outcome['campaign_start_offset_ns'] and
                  0 <= outcome['worker_elapsed_ns'] <= outcome['case_wall_elapsed_ns'], 'invalid case timing/identity')
        previous_end = outcome['campaign_end_offset_ns']
        stopped = outcome['status'] != 'completed' or outcome['serial_capture_error']
    count = exports(out, manifest, outcomes, write=False)
    expected = run_summary(manifest, outcomes, reference, summary['campaign_wall_elapsed_ns'], count)
    e.require(all(summary[k] == v for k,v in expected.items()), 'summary accounting differs from evidence')
    print('REVIEW PASS: all scheduled occurrences reconciled; no BLE/API, no accuracy')
    print(json.dumps(summary, indent=2))
    return summary


def review_partial(out):
    """Read-only accounting after an interrupted parent; no completed-run claim.

    A dispatched case without a validated receipt is unknown, not completed or
    definitively unattempted. Positive journal evidence may survive a hard kill.
    No paired sources are created and a new run directory is required to retry.
    """
    out = out.resolve()
    e.require(not (out/'summary.json').exists(), 'completed summary exists; use review')
    plan = verify_plan(out)
    manifest = e.read_json(out/'run_manifest.json')
    e.require(manifest['format'] == e.RUN_FORMAT and manifest['partition'] == 'development' and
              manifest['schedule'] == plan['schedule'] and manifest['plan_sha256'] == plan['plan_sha256'] and
              manifest['code_sha256'] == plan['code_sha256'], 'partial run manifest mismatch')
    outcomes = []
    for item in manifest['schedule']:
        directory = out/'cases'/f"case_{item['number']:03d}"
        if not (directory/'started.json').exists():
            e.require(not (directory/'receipt.json').exists() and not (directory/'journal.jsonl').exists(),
                      'case evidence without dispatch marker')
            outcomes.append(not_started(item, 'no_dispatch_marker_in_partial_run'))
            continue
        e.require(e.read_json(directory/'case.json') == item, 'partial case identity mismatch')
        if (directory/'receipt.json').is_file():
            receipt = e.read_json(directory/'receipt.json')
            e.require(receipt['files'] == output_inventory(directory), 'partial case artifact changed')
            outcome = inspect_case(directory, item, receipt['process'], receipt['serial_receipt'])
            e.require(all(receipt['outcome'][k] == v for k,v in outcome.items()), 'partial receipt mismatch')
        else:
            outcome = inspect_case(directory, item, {'status':'interrupted','returncode':None}, None)
            outcome['reason'] = 'parent_incomplete_no_terminal_receipt'
        # Partial review never emits evaluation inputs, even if a case was
        # previously complete; count the retained record separately.
        outcome['exported'] = False
        outcomes.append(outcome)
    summary = e.summarize(outcomes, manifest['schedule'])
    summary.update(partition='development', run_id=manifest['run_id'], campaign_status='parent_incomplete',
                   paired_export_created_by_review=False, final_evaluation=False, accuracy_computed=False)
    print(json.dumps(summary, indent=2))
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    p = sub.add_parser('plan', help='snapshot existing generation artifacts and choose small development smoke')
    p.add_argument('--generation-root', required=True, type=Path)
    p.add_argument('--out', required=True, type=Path)
    p.add_argument('--generators', nargs='+', choices=c.GENERATORS, default=list(c.GENERATORS))
    p.add_argument('--fields', type=int, default=1)
    p.add_argument('--states', type=int, default=1)
    p = sub.add_parser('run', help='owned-hardware development smoke, no API')
    p.add_argument('--plan', required=True, type=Path)
    p.add_argument('--out', required=True, type=Path)
    p.add_argument('--serial-log', required=True, type=Path)
    p.add_argument('--port', default='/dev/ttyACM0')
    p.add_argument('--case-timeout', type=int, default=120)
    p.add_argument('--ack-owned-esp32', action='store_true')
    p.add_argument('--ack-jw-firmware', action='store_true')
    p = sub.add_parser('review', help='recompute development execution accounting, no hardware/API')
    p.add_argument('--run-dir', required=True, type=Path)
    p = sub.add_parser('review-partial', help='read-only accounting of an interrupted parent, no export')
    p.add_argument('--run-dir', required=True, type=Path)
    p = sub.add_parser('_worker', help=argparse.SUPPRESS)
    p.add_argument('--case-dir', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if args.action == 'plan':
            e.require(len(args.generators) == len(set(args.generators)), 'duplicate generator selection')
            make_plan(args.generation_root, args.out, [x for x in c.GENERATORS if x in args.generators],args.fields,args.states)
        elif args.action == 'run':
            return run(args.plan,args.out,args.serial_log,args.port,args.case_timeout,args.ack_owned_esp32,args.ack_jw_firmware)
        elif args.action == 'review':
            review_run(args.run_dir)
        elif args.action == 'review-partial':
            review_partial(args.run_dir)
        else:
            worker(args.case_dir)
        return 0
    except (ValueError, OSError, KeyError, TypeError, IndexError, subprocess.SubprocessError, ImportError) as exc:
        print('GATE: STOP: ' + str(exc), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print('GATE: STOP: interrupted; preserve all partial artifacts; do not resume same directory', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
