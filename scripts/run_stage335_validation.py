#!/usr/bin/env python3
"""Stage 3.3.5: explicit, one-at-a-time hardware verification of existing probes.

Does not implement new mutation semantics. Does not run a campaign. The only
live action is a single invocation of the ALREADY REVIEWED Stage 3.3.4 runner,
with a fixed original target, seed index, and (where relevant) passkey round.
Random and DHKey Check use their original Stage 3.3.3 executor; the other
targets use Stage 3.3.4. No target falls back to another executor.
Do not confuse a successful probe with a specification or vulnerability verdict.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
STAGE333 = ROOT / 'scripts' / 'run_stage333_one_mutation.py'
STAGE334 = ROOT / 'scripts' / 'run_stage334_probe.py'
STAGE333_TARGETS = frozenset(('random', 'dhkey_check'))


@dataclass(frozen=True)
class Case:
    name: str
    target: str
    index: int
    round: int | None
    purpose: str
    interpretation_limit: str
    confirm_followup: bool = False


# Explicit reviewed selections from the ORIGINAL Grok field-seed dataset.
# These are 1-BASED indices. Never select a different seed silently.
CASES = (
    Case('request_iocap', 'request_iocap', 85, None,
         'Reach Phase 1, change one IO capability octet',
         'Association model may change; truncated pairing is not a protocol verdict'),
    Case('request_authentication', 'request_authentication', 108, None,
         'Reach Phase 1, change authentication requirement octet',
         'A rejection/timeout cannot establish later authentication behavior'),
    Case('public_key_x', 'public_key_x', 85, None,
         'Reach public key exchange, alter X coordinate',
         'Peer may reject point or await further packets; no fault claim'),
    Case('public_key_y', 'public_key_y', 96, None,
         'Reach public key exchange, alter Y coordinate',
         'No private-key repair; no post-mutation DHKey continuation'),
    Case('confirm_round20', 'confirm', 85, 20,
         'Verify 19 complete rounds, mutate round 20 Confirm',
         'Stopping before Random means an SMP timeout is inconclusive'),
    Case('confirm_round1_with_random', 'confirm', 85, 1,
         'Mutate Confirm round 1, wait for peer Confirm, then send ONE original Random',
         'Bounded one-message continuation; no remaining rounds or encryption', True),
    Case('confirm_round20_with_random', 'confirm', 85, 20,
         'Mutate Confirm round 20, wait for peer Confirm, then send ONE original Random',
         'Do not continue DHKey Check or encryption; no automatic fault claim', True),
    Case('random_round20', 'random', 85, 20,
         'Verify 19 complete rounds, then mutate the 20th Random',
         'Host send attempt is not RF-delivery proof'),
    Case('dhkey_check', 'dhkey_check', 85, None,
         'Verify all 20 rounds, mutate DHKey Check',
         'No automatic encryption or Phase 3 suffix is sent'),
    Case('phase3_irk', 'phase3_identity_irk', 85, None,
         'Reach verified encryption and mutate initiator IRK',
         'Identity Address is deliberately omitted; timeout cannot be attributed to IRK'),
)


def case_by_name(name: str) -> Case:
    for item in CASES:
        if item.name == name:
            return item
    raise ValueError('Unrecognized case: ' + str(name))


def args_for(case: Case, *, plan_dir: Path, stage_timeout: float,
             observe_seconds: float, live: bool):
    if not plan_dir.is_dir():
        raise ValueError('Planning directory missing: ' + str(plan_dir))
    if stage_timeout <= 0 or observe_seconds <= 0:
        raise ValueError('Timeouts must be positive')
    runner = STAGE333 if case.target in STAGE333_TARGETS else STAGE334
    command = [sys.executable, str(runner), '--live' if live else '--plan',
               '--plan-dir', str(plan_dir), '--target', case.target,
               '--seed-index', str(case.index), '--stage-timeout', str(stage_timeout),
               '--observe-seconds', str(observe_seconds)]
    if case.round is not None:
        command.extend(['--round', str(case.round)])
    if case.confirm_followup:
        if case.target != 'confirm':
            raise ValueError('Confirm follow-up is restricted to Confirm target')
        command.append('--confirm-followup-random')
    return command


def review_original_indices():
    """Fail closed if the explicitly selected original seed has drifted."""
    cfg = json.loads((ROOT / 'config' / 'semfuzz_config.json').read_text())
    provider = cfg['llm']['model_provider']
    template = cfg['semfuzz']['field_seed_file_path']
    path = Path(template.replace('${PROJECT_ROOT}', str(ROOT))
                     .replace('${model_provider}', provider))
    seeds = json.loads(path.read_text())
    expected = {
        'request_iocap': ('pairing_request_pkt', 'SM_Pairing_Request', 'iocap', 1),
        'request_authentication': ('pairing_request_pkt','SM_Pairing_Request','authentication', 1),
        'public_key_x': ('pairing_public_key_pkt', 'SM_Public_Key', 'key_x', 32),
        'public_key_y': ('pairing_public_key_pkt', 'SM_Public_Key', 'key_y', 32),
        'confirm': ('pairing_confirm_pkt','SM_Confirm','confirm', 16),
        'random': ('pairing_random_pkt','SM_Random','random', 16),
        'dhkey_check': ('pairing_dhkey_check_pkt','SM_DHKey_Check','dhkey_check', 16),
        'phase3_identity_irk': ('identity_information_pkt','SM_Identity_Information','irk', 16),
    }
    result = {}
    for case in CASES:
        pkt, layer, field, size = expected[case.target]
        entries = seeds.get(pkt, ())
        if not (1 <= case.index <= len(entries)):
            raise ValueError(f'{case.name}: original seed index out of range')
        entry = entries[case.index-1]
        if (not isinstance(entry, list) or len(entry) != 4 or
                entry[:3] != [pkt, layer, field]):
            raise ValueError(f'{case.name}: original seed label differs from reviewed target')
        try:
            data = bytes.fromhex(entry[3])
        except ValueError as exc:
            raise ValueError(f'{case.name}: invalid source hex') from exc
        if len(data) != size:
            raise ValueError(f'{case.name}: original seed is not exactly {size} bytes')
        result[case.name] = {'target': case.target, 'seed_index_1_based':case.index,
                             'round_1_based':case.round, 'original_seed':entry,
                             'expected_octets':size,
                             'confirm_followup_enabled':case.confirm_followup}
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--list', action='store_true', help='Offline catalog, no radio')
    mode.add_argument('--plan', action='store_true', help='Delegate ONE offline plan to its original Stage 3.3.3/3.3.4 executor')
    mode.add_argument('--live', action='store_true', help='Delegate ONE live case to its original Stage 3.3.3/3.3.4 executor')
    parser.add_argument('--case', choices=[x.name for x in CASES])
    parser.add_argument('--plan-dir', type=Path)
    parser.add_argument('--stage-timeout', type=float, default=8)
    parser.add_argument('--observe-seconds', type=float, default=8)
    parser.add_argument('--ack-one-live-case', action='store_true',
                        help='Explicitly acknowledge one hardware mutation')
    args = parser.parse_args(argv)
    try:
        catalog = review_original_indices()
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error(f'Original source seed validation failed: {exc}')
    if args.list:
        for case in CASES:
            print(json.dumps({**catalog[case.name], 'purpose':case.purpose,
                              'interpretation_limit':case.interpretation_limit}, sort_keys=True))
        print('LIST ONLY: no Bluetooth, no source changes, no experiments run.')
        return 0
    if not args.case or not args.plan_dir:
        parser.error('--case and --plan-dir are required for --plan or --live')
    if args.live and not args.ack_one_live_case:
        parser.error('--live requires --ack-one-live-case; no hardware attempted')
    if not STAGE334.is_file() or not STAGE333.is_file():
        parser.error('Required reviewed Stage 3.3.3/3.3.4 runner is absent')
    case = case_by_name(args.case)
    print('CASE=' + case.name, 'TARGET=' + case.target,
          'ORIGINAL_SEED_INDEX=' + str(case.index),
          'ROUND=' + str(case.round), flush=True)
    print('PURPOSE=' + case.purpose, flush=True)
    print('INTERPRETATION_LIMIT=' + case.interpretation_limit, flush=True)
    print('METHOD=one previously reviewed Stage 3.3.3/3.3.4 probe; never a campaign', flush=True)
    print('RUNNER=' + ('Stage3.3.3' if case.target in STAGE333_TARGETS else 'Stage3.3.4'), flush=True)
    try:
        command = args_for(case, plan_dir=args.plan_dir, stage_timeout=args.stage_timeout,
                           observe_seconds=args.observe_seconds, live=args.live)
    except ValueError as exc:
        parser.error(str(exc))
    return subprocess.run(command, cwd=str(ROOT), env=os.environ.copy(), check=False).returncode


if __name__ == '__main__':
    sys.exit(main())
