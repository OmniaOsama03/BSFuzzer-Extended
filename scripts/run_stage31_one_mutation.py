#!/usr/bin/env python3
"""Opt-in Stage 3.1 *hardware development smoke*, not a final experiment.

Run EXACTLY ONE original field-mutation seed through the actual BLE fuzzer's
Fuzz_Session.fuzz() path, with the canonical prefix up to round-one Confirm.
Leaves all production code, dataset files, XML, and default workflow unchanged.
No LLM is instantiated and the ESP32 must ALREADY be running DisplayOnly/MITM
Passkey Entry firmware. Inspect ESP32 serial logs to verify configuration.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import runpy
import sys

ROOT = Path(__file__).resolve().parents[1]
for directory in (ROOT, ROOT / 'libs', ROOT / 'libs' / 'boofuzz'):
    sys.path.insert(0, str(directory))

SEED_REL = Path('data/sem_seed/grok/field_semseed_parse_deduplicated.json')
SEED = ['pairing_confirm_pkt', 'BTLE_DATA', 'RFU', '01']
PREFIX = ['ll_version_ind_pkt', 'll_feature_req_pkt', 'll_length_req_pkt',
          'smp_pairing_request_pkt', 'smp_pairing_public_key_pkt']


def validate_plan(seed_path):
    seeds = json.loads(Path(seed_path).read_text(encoding='utf-8'))
    if SEED not in seeds.get('pairing_confirm_pkt', []):
        raise ValueError('The chosen original mutation seed does not exist; refusing to substitute one')
    return {
        'pairing_type': 'sc_passkey',
        'target_step': 'first_pairing_confirm',
        'required_unmutated_prefix': PREFIX,
        'original_seed': SEED,
        'expected_field_candidate_events': 1,
        'scope': 'development_only_not_full_pairing_or_bonding',
    }


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--plan', action='store_true', help='Read-only, no hardware and no API calls')
    group.add_argument('--live', action='store_true', help='Explicit single-case BLE hardware test')
    args = parser.parse_args()
    plan = validate_plan(ROOT / SEED_REL)
    print('STAGE 3.1 ONE-MUTATION SMOKE PLAN')
    print(json.dumps(plan, indent=2), flush=True)
    if args.plan:
        print('PLAN ONLY: no files, radio, or model calls')
        return 0

    # Guard against accidentally testing Just Works or using original incomplete
    # metadata. The user must separately verify actual ESP32 flashed firmware.
    needed = {
        'BSFUZZ_PAIRING_TYPE': 'sc_passkey',
        'BSFUZZ_PACKET_LAYER': '6',
        'BSFUZZ_AUTO_DISCOVER': '1',
    }
    for key, expected in needed.items():
        if os.environ.get(key) != expected:
            parser.error(f'{key} must explicitly equal {expected!r}')
    xml_str = os.environ.get('BSFUZZ_XML_PATH')
    xml_sha = os.environ.get('BSFUZZ_XML_SHA256', '').lower()
    if not xml_str or len(xml_sha) != 64:
        parser.error('Set BSFUZZ_XML_PATH and its SHA256 from Stage 2 metadata candidate')
    xml = Path(xml_str).resolve()
    if not xml.is_file() or sha(xml) != xml_sha:
        parser.error('Augmented XML missing or SHA256 mismatch; refusing radio test')

    base = Path.home() / 'bsfuzzer_verification'
    run_dir = base / ('stage31_one_case_' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
    run_dir.mkdir(parents=True, exist_ok=False)
    plan.update({'source_sha256': sha(ROOT / SEED_REL), 'xml_path': str(xml), 'xml_sha256': xml_sha})
    (run_dir/'plan.json').write_text(json.dumps(plan, indent=2)+'\n')
    one_seed = run_dir/'one_original_seed.json'
    one_seed.write_text(json.dumps({'pairing_confirm_pkt': [SEED]}, indent=2)+'\n')
    no_states = run_dir/'empty_state_seeds.json'
    no_states.write_text('[]\n')

    # Actual SUL, automatic discovery, driver and fuzzer are instantiated by
    # the existing production entry point; monkey-patch only THIS process to
    # bound the campaign to a single canonical Step 5 mutation. No repo edits.
    from BSFuzz.srcs.Config_File.Esp32 import config
    from BSFuzz.srcs.Test_Seq_Generation.SemFuzz import Fuzz_Session
    from BSFuzz.srcs.llm_model.ModConf import ModelConfig
    config.fuzz['output_file_path'] = str(run_dir/'mutations.jsonl')
    config.fuzz['fuzz_pcap_filename'] = str(run_dir/'radio.pcap')
    config.device['log_path'] = str(run_dir/'fuzzer.log')
    config.device['key_path'] = str(run_dir/'key_material_LOCAL_ONLY.txt')
    config.fuzz['resume_from'] = 0
    original_fuzz = Fuzz_Session.fuzz
    original_get_llm = ModelConfig.get_llm

    def one_case_fuzz(self):
        if self.pairing_type != 'sc_passkey':
            raise RuntimeError('Not running Passkey Entry; aborting')
        if self.base_sc_passkey[:5] != PREFIX or self.base_sc_passkey[5] != 'smp_pairing_confirm_pkt':
            raise RuntimeError('Canonical prefix changed; aborting instead of guessing')
        self.base_path = self.base_sc_passkey[:6]  # exactly one confirm target
        self.field_semseed_file_path = str(one_seed)
        self.state_semseed_file_path = str(no_states)
        self.resume_from = 0
        print('HARDWARE SMOKE: one candidate only; unmutated prefix = 5 packets', flush=True)
        return original_fuzz(self)

    Fuzz_Session.fuzz = one_case_fuzz
    ModelConfig.get_llm = lambda self: None  # stored seeds; NO Grok/API initialization
    print('RUN_DIR=' + str(run_dir), flush=True)
    try:
        namespace = runpy.run_path(str(ROOT/'srcs/ble_fuzzing.py'), run_name='__main__')
    finally:
        Fuzz_Session.fuzz = original_fuzz
        ModelConfig.get_llm = original_get_llm
        if 'namespace' in locals() and 'driver' in namespace:
            namespace['driver'].close()

    events_file = run_dir/'mutations.jsonl.execution.jsonl'
    events = [json.loads(line) for line in events_file.read_text().splitlines()] if events_file.is_file() else []
    if len(events) != 1:
        print('SMOKE INCOMPLETE: expected one execution record; got', len(events))
        print('Logs and metadata retained in:', run_dir)
        return 2
    event = events[0]
    print('EXECUTION STATUS:', event.get('status'))
    print('REASON:', event.get('reason'))
    print('TRANSMISSION:', event.get('transmission'))
    print('RUN_DIR=' + str(run_dir))
    if event.get('status') == 'executed' and event.get('transmission') == 'attempted':
        print('STAGE 3.1 HARDWARE SMOKE: mutation send ATTEMPT recorded, not full pairing proof')
        return 0
    print('STAGE 3.1 HARDWARE SMOKE: not yet successful; inspect setup stages and ESP32 monitor')
    return 2

if __name__ == '__main__':
    sys.exit(main())
