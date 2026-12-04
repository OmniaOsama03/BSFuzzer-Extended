"""Offline, hash-bound inputs for paired validator experiments. No ground truth here."""
import hashlib
from datetime import datetime
import json
from pathlib import Path
import re

from Oracle.adapters.campaign import read_campaign
from Oracle.adapters.campaign_wire import parse_record
from Oracle.adapters.semfuzz import normalize_semfuzz_record
from Oracle.adapters.campaign_validation import contract_digest, _contract_map, _timeline_contract_map
from Oracle.rules import load_rules
from Oracle.schema import validate_trace
from BSFuzz.srcs.Bug_Verification import Validation

ROOT = Path(__file__).resolve().parents[2]
METHODS = ('just_works', 'passkey_entry')
CONFIGS = METHODS + ('mixed',)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=False, allow_nan=False).encode()).hexdigest()


def file_hash(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def read_rows(path):
    rows = []
    for line_no, line in enumerate(Path(path).read_text(encoding='utf-8').splitlines(), 1):
        if line.strip():
            row = json.loads(line)
            require(isinstance(row, dict), f'{path}:{line_no}: expected object')
            rows.append((line_no, row))
    return rows


def write_json(path, value):
    with Path(path).open('x', encoding='utf-8') as f:
        json.dump(value, f, indent=2, sort_keys=True, allow_nan=False)
        f.write('\n')


def write_rows(path, rows):
    with Path(path).open('x', encoding='utf-8') as f:
        for row in rows:
            f.write(json.dumps(row, sort_keys=True, allow_nan=False) + '\n')


def index_rows(rows, name):
    indexed = {}
    for row in rows:
        key = row.get('case_id')
        require(isinstance(key, str) and key and key not in indexed, f'{name}: invalid or duplicate case_id {key}')
        indexed[key] = row
    return indexed


def frozen_rules(root=ROOT):
    base = root / 'rules/reviewed'
    loaded = load_rules(root / 'rules/approved')
    freeze = load_json(base / 'approval_manifest.json')
    drafts = {p.stem: load_json(p) for p in (base / 'proposed').glob('*.json')}
    rules = {r['rule_id']: r for r in loaded.admitted}
    require(len(rules) == len(drafts) == freeze['approved_count'] == 100 and not loaded.rejected,
            'need exactly 100 approved reviewed rules, no rejected files')
    require(set(rules) == set(drafts) and loaded.ruleset['sha256'] == freeze['ruleset_sha256'],
            'approved rules do not match freeze manifest')
    require(all(contract_digest(rules[k]) == contract_digest(drafts[k]) for k in rules),
            'approved executable content differs from reviewed drafts')
    contracts = _contract_map(reviewed=True)
    additional = _timeline_contract_map()
    require(not set(contracts) & set(additional), 'overlapping contract registries')
    contracts.update(additional)
    require(all(k in rules and contract_digest(rules[k]) == v['rule_sha256']
                for k, v in contracts.items()), 'contract does not match frozen rule')
    return rules, loaded.ruleset, contracts


# Names used in BSFuzzer's existing field report, not new spec interpretations.
WIRE_NAMES = {'pairing_response': 'SM_Pairing_Response', 'pairing_failed': 'SM_Failed',
              'pairing_confirm': 'SM_Confirm', 'pairing_random': 'SM_Random',
              'public_key': 'SM_Public_Key', 'dhkey_check': 'SM_DHKey_Check',
              'keypress': 'SM_Keypress_Notification', 'security_request': 'SM_Security_Request',
              'identity_information': 'SM_Identity_Information',
              'identity_address_information': 'SM_Identity_Address_Information',
              'signing_information': 'SM_Signing_Information',
              'encryption_information': 'SM_Encryption_Information',
              'master_identification': 'SM_Master_Identification'}


WIRE_PACKETS = {k: k+'_pkt' for k in WIRE_NAMES}
WIRE_PACKETS.update(public_key='pairing_public_key_pkt', dhkey_check='pairing_dhkey_check_pkt',
                    keypress='pairing_keypress_notification_pkt')


def campaign_state_names(step):
    """Use only known packet names; merge overlapping raw and legacy events safely."""
    obs = step['observation']
    legacy = obs['frame_observations']
    if any(len(f['layers']) != 1 for f in legacy):
        return None, ['ambiguous_frame_layer_order']
    names = list(step['received'])
    capture = obs.get('oracle_rx_v1')
    losses = []
    if capture is not None:
        if capture['capture_errors']:
            losses.append('raw_capture_errors')
        records = capture['records']
        linked = {r['legacy_event_position'] for r in records if r['legacy_event_position'] is not None}
        raw_only = [r for r in records if r['legacy_event_position'] is None]
        if raw_only and len(linked) != len(legacy):
            # Legacy-only frames have no absolute frame index to merge with new
            # raw-only records. Their relative order cannot be reconstructed.
            return None, losses + ['raw_legacy_order_unresolved']
        if raw_only:
            names = [WIRE_PACKETS[parse_record(r)['command']] for r in records]
    if len(names) != obs['active_link_frames_received']:
        losses.append('some_active_frames_not_represented_in_legacy_report')
    if not names and obs['active_link_frames_received'] != 0:
        return None, losses + ['unknown_response_not_empty']
    if not names:
        losses.append('silence_not_established')
    return names, losses


def campaign_llm_view(trace):
    """Make a *loss-labelled* legacy prompt view; never fabricate missing prefix or payload.

    Original field prompt uses the mutation and response report only. State prompt
    uses sent/received groups. A raw-frame capture is not a full SMP transcript.
    """
    mutation = trace['mutation']
    steps = trace['steps']
    losses = ['campaign_projection_not_original_semfuzz_record', 'host_only_partial_history']
    if not steps or any(s['observation']['scope'] != 'host_rx_active_link_frames' for s in steps):
        return None, losses + ['missing_ordered_or_plaintext_observations']
    record = {'base_path': ','.join('(' + s['sent'] + ')' for s in steps),
              'mutation': mutation['packet'], 'fuzz_result': None}
    if mutation['kind'] == 'state':
        groups = []
        for step in steps:
            names, lost = campaign_state_names(step)
            losses.extend(lost)
            if names is None:
                return None, sorted(set(losses))
            groups.append('(' + (','.join(names) or 'empty') + ')')
        record['outputs'] = ','.join(groups)
        return record, sorted(set(losses + ['state_prompt_has_packet_names_only']))
    if mutation['kind'] != 'field' or len(steps) != 1:
        return None, losses + ['field_response_scope_not_single_observation']
    record['mutation'] = ','.join(mutation[k] for k in ('packet', 'layer', 'field', 'value'))
    obs = steps[0]['observation']
    capture = obs.get('oracle_rx_v1')
    if not capture or capture['capture_errors']:
        return None, losses + ['no_reliable_raw_field_capture']
    frames = capture['records']
    # If raw capture omits active-link frames, don't claim a complete response report.
    if len(frames) != obs['active_link_frames_received']:
        losses.append('some_active_frames_not_represented_in_legacy_report')
    if not frames:
        # A bounded non-observation is not proof of silent drop. The unchanged
        # baseline receives its native empty token; guarded metrics abstain.
        if obs['active_link_frames_received'] != 0:
            return None, losses + ['unknown_response_not_empty']
        record.update(fuzz_result='empty', outputs='(empty)')
        return record, losses + ['silence_not_established']
    text = [f'Total response packets number: {len(frames)}']
    names = []
    for i, frame in enumerate(frames, 1):
        parsed = parse_record(frame)
        names.append(WIRE_PACKETS[parsed['command']])
        text.append(f"The {i} packet name: {WIRE_NAMES[parsed['command']]}")
        text.extend(f'  {k}: 0x{v:02x}' for k, v in parsed['fields'].items())
        if not parsed['full_frame_hash_rechecked']:
            losses.append('redacted_payload_not_available_to_legacy_prompt')
    record['fuzz_result'] = text[0] + '\n\n' + '\n'.join(text[1:])
    record['outputs'] = '(' + ','.join(names) + ')'
    return record, sorted(set(losses + ['field_prompt_lacks_prefix_timeline_and_device_logs']))


def _known_pairing(value):
    aliases = {'sc_passkey': 'passkey_entry', 'passkey_entry': 'passkey_entry',
               'passkey': 'passkey_entry', 'sc_justworks': 'just_works',
               'sc_just_works': 'just_works', 'just_works': 'just_works', 'justworks': 'just_works'}
    return aliases.get(re.sub(r'[ -]+','_',value.strip().lower())) if isinstance(value, str) else None


def _case(source, path, number, trace, record, branch, raw_identity, losses, status, report=None):
    case_id = f"{source['run_id']}:{number}"
    observed = _known_pairing((trace or {}).get('metadata', {}).get('pairing_type'))
    if observed is None and record is not None:
        observed = _known_pairing(record.get('pairing_type'))
    pairing=source['pairing']
    if pairing=='per_record':
        require(observed in METHODS, f'{case_id}: mixed source requires explicit per-record configured pairing')
        pairing=observed
    else:
        require(observed is None or observed == pairing, f'{case_id}: pairing configuration contradicts trace')
    info = {'case_id': case_id, 'source_kind': source['kind'], 'source_path': str(path),
            'source_number': number, 'partition': source['partition'], 'pairing': pairing,
            'configuration': source['configuration'], 'pairing_basis':'declared_configured_pairing_not_negotiated', 'seed': source['seed'], 'run_id': source['run_id'],
            'branch': branch, 'status': status, 'projection_losses': losses,
            'raw_identity_sha256': raw_identity, 'observed_time': ((trace or {}).get('metadata',{}).get('probe_completed_utc') if source['kind']=='campaign' else (trace or {}).get('source',{}).get('time')), 'synthetic': bool(trace and trace.get('source', {}).get('kind') == 'synthetic')}
    # Hash both views, the actual case identity and the exact source evidence.
    info['trace_sha256'] = digest({'info': info, 'trace': trace, 'llm_record': record})
    return {'info': info, 'trace': trace, 'llm_record': record, 'campaign_report': report}


def load_cases(config_path):
    config_path = Path(config_path).resolve()
    conf = load_json(config_path)
    require(set(conf)=={'format','sources'} and conf.get('format') == 'paired-sources-1' and isinstance(conf.get('sources'), list) and conf['sources'],
            'expected paired-sources-1 with nonempty sources')
    cases = []
    seen_sources = set()
    run_ids = set()
    for source in conf['sources']:
        require(set(source) == {'kind','path','pairing','configuration','seed','run_id','partition'},
                'source needs kind,path,pairing,configuration,seed,run_id,partition only')
        kind = source['kind']
        require(kind in ('semfuzz','campaign','offline') and source['pairing'] in METHODS+('per_record',) and
                source['configuration'] in CONFIGS and source['configuration'] in (source['pairing'], 'mixed') and
                source['partition'] in ('development','heldout') and type(source['seed']) is int and
                source['seed'] >= 0 and isinstance(source['run_id'], str) and
                re.fullmatch(r'[A-Za-z0-9_.-]+', source['run_id']), 'invalid source metadata')
        path = (config_path.parent / Path(source['path']).expanduser()).resolve()
        require(path not in seen_sources, 'same source listed twice: ' + str(path))
        seen_sources.add(path)
        require(source['run_id'] not in run_ids, 'run_id must identify exactly one source: '+source['run_id'])
        run_ids.add(source['run_id'])
        if kind == 'campaign':
            require(source['pairing'] == 'passkey_entry', 'current integrated campaign adapter is Passkey-only')
            report = read_campaign(path)
            for row in report['cases']:
                trace = row['trace']
                record, losses = campaign_llm_view(trace) if trace else (None, ['case_not_projected'])
                branch = 'state' if row['selected_case']['kind'] == 'original_state_early' else 'field'
                raw_id = row.get('probe_sha256') or digest({'manifest': report['manifest_sha256'], 'number': row['case_number']})
                cases.append(_case(source,path,row['case_number'],trace,record,branch,raw_id,losses,row['status'],report))
            continue
        for number, row in read_rows(path):
            if kind == 'semfuzz':
                record = row
                try:
                    trace = normalize_semfuzz_record(record, path.name, number)
                    losses = []
                except ValueError as exc:
                    trace, losses = None, ['normalization_error: ' + str(exc)]
                branch = Validation.classify_record(record)
            else:
                require(set(row) == {'trace','llm_record'}, 'offline rows require trace and llm_record only')
                trace, record = row['trace'], row['llm_record']
                require(isinstance(trace, dict) and not validate_trace(trace), 'invalid offline trace')
                require(trace.get('source',{}).get('kind') != 'campaign_probe', 'campaign traces must use campaign source reader')
                require(record is None or isinstance(record, dict), 'invalid offline LLM record')
                if record is not None:
                    normalized = normalize_semfuzz_record(record, path.name, number)
                    require([(s['sent'],s['received']) for s in normalized['steps']] ==
                            [(s['sent'],s['received']) for s in trace['steps']], 'offline LLM view differs from normalized sequence')
                    m1, m2 = normalized['mutation'], trace['mutation']
                    require((m1 is None and m2 is None) or (m1 and m2 and all(m1.get(k)==m2.get(k)
                            for k in ('kind','packet','layer','field','value','step'))), 'offline mutation differs across views')
                if record is not None:
                    for observed_step,native_step in zip(trace['steps'],normalized['steps']):
                        for observed_detail,native_detail in zip(observed_step.get('received_details',[]),native_step.get('received_details',[])):
                            a,b=observed_detail['fields'],native_detail['fields']
                            require(all(a[k]==b[k] for k in a.keys()&b.keys()),'offline LLM and oracle observed fields contradict')
                losses = ['offline_pair_requires_independent_evidence_equivalence_review']
                if record is not None and any(s.get('received_details',[]) != n.get('received_details',[]) for s,n in zip(trace['steps'],normalized['steps'])):
                    losses.append('offline_observed_fields_not_all_present_in_legacy_view')
                if 'scoped_facts' in trace or 'logical_evidence' in trace:
                    losses.append('offline_typed_facts_or_logical_events_not_in_original_prompt')
                branch = Validation.classify_record(record) if record is not None else (trace.get('mutation') or {}).get('kind','unclassified')
            case = _case(source,path,number,trace,record,branch,digest(row),losses,
                         'RECORDED' if trace is not None else 'UNPARSEABLE')
            require(not case['info']['synthetic'] or source['partition']=='development', 'synthetic cases cannot be held out')
            cases.append(case)
    require(bool(cases), 'no source cases')
    index_rows([c['info'] for c in cases], 'sources')
    # Repeated experimental behaviors are legitimate. A byte-identical artifact
    # across development and held-out partitions is not.
    partitions = {}
    for c in cases:
        i = c['info']; key = i['raw_identity_sha256']
        partitions.setdefault(key,set()).add(i['partition'])
    require(all(len(p)==1 for p in partitions.values()), 'development/held-out artifact overlap')
    # Relative discovery time is based on recorded observations, not validation
    # latency. Never invent campaign start times or use filesystem timestamps.
    by_run = {}
    for c in cases:
        by_run.setdefault(c['info']['run_id'],[]).append(c)
    for group in by_run.values():
        times = []
        try:
            times = [datetime.fromisoformat(c['info']['observed_time'].replace('Z','+00:00')) for c in group]
            offsets = [(t-times[0]).total_seconds() for t in times]
            if any(b<a for a,b in zip(offsets,offsets[1:])):
                offsets = [None]*len(group)
        except (ValueError, TypeError, AttributeError):
            offsets = [None]*len(group)
        for c,elapsed in zip(group,offsets):
            c['info']['elapsed_from_first_observation_s'] = elapsed
    return cases
