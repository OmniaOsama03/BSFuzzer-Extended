#!/usr/bin/env python3
"""Create a reproducible BSFuzzer run envelope (no hardware operation).

This intentionally prepares metadata and directories only. Fuzzer instrumentation,
packet capture and final metrics are separate tasks; never mistake an empty run
folder for a successful experiment.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
from importlib import metadata
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]

# Strict allowlist: NEVER serialize the whole process environment or config keys.
ENV_FIELDS = (
    'BSFUZZ_PAIRING_TYPE', 'BSFUZZ_PACKET_LAYER', 'BSFUZZ_RESUME_FROM',
    'BSFUZZ_AUTO_DISCOVER', 'BSFUZZ_TARGET_NAME', 'BSFUZZ_PORT',
    'BSFUZZ_DISCOVERY_TIMEOUT', 'BSFUZZ_REFRESH_SECONDS', 'BSFUZZ_RAT',
    'BSFUZZ_TARGET_SERVICE_UUID16',
)
PKGS = ('scapy', 'pycryptodome', 'langchain', 'langchain-openai',
        'langchain-community', 'langchain-classic', 'openai', 'pytest')


def _git(*args: str) -> str | None:
    try:
        proc = subprocess.run(['git', '-C', str(ROOT), *args],
                              capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout.strip() if proc.returncode == 0 else None


def _sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_label(label: str) -> str:
    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,49}', label):
        raise ValueError('label must be 1–50 characters containing letters, digits, _ or -')
    return label


def _source_snapshot() -> dict:
    configuration = ROOT / 'config' / 'semfuzz_config.json'
    public_config = {}
    if configuration.is_file():
        raw = json.loads(configuration.read_text(encoding='utf-8'))
        public_config = {k: raw.get('llm', {}).get(k) for k in
                         ('model_provider', 'model', 'embedding_model', 'temperature')}
    provider = public_config.get('model_provider') or 'grok'
    files = ['config/semfuzz_config.json', 'data/sem_seed/merged.xml',
             'srcs/ble_fuzzing.py', 'srcs/Test_Seq_Generation/SemFuzz.py',
             'srcs/Config_File/Esp32/config.py',
             'srcs/Config_File/Esp32/esp_ble_security.ini',
             f'data/sem_seed/{provider}/field_semseed_parse_deduplicated.json',
             f'data/sem_seed/{provider}/inner_field_semseed_parse.json',
             f'data/sem_seed/{provider}/state_seed_sc_parsed.json']
    return {
        'fuzzer_model_settings': public_config,
        'file_sha256': {name: _sha256(ROOT / name) for name in files},
    }


def _versions() -> dict:
    out = {}
    for name in PKGS:
        try:
            out[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            out[name] = None
    return out


def create_run(*, output_root: Path, phase: str, pairing: str, seed: int,
               duration_seconds: int | None, max_tests: int | None,
               firmware_id: str | None, label: str | None = None) -> Path:
    if seed < 0:
        raise ValueError('seed must be non-negative')
    if duration_seconds is not None and duration_seconds <= 0:
        raise ValueError('duration-seconds must be positive')
    if max_tests is not None and max_tests <= 0:
        raise ValueError('max-tests must be positive')
    if label is not None:
        _safe_label(label)
    if phase == 'final' and (not firmware_id or duration_seconds is None or max_tests is None):
        raise ValueError('final runs require --firmware-id, --duration-seconds and --max-tests')
    # A final result must point to a committed, unmodified source tree.
    git_commit = _git('rev-parse', 'HEAD')
    git_dirty = bool(_git('status', '--porcelain', '--untracked-files=no'))
    if phase == 'final' and (not git_commit or git_dirty):
        raise ValueError('final runs require a clean Git checkout with a valid commit')
    effective_pairing = os.environ.get('BSFUZZ_PAIRING_TYPE', 'sc')
    expected = 'sc' if pairing == 'justworks' else 'sc_passkey'
    if effective_pairing != expected:
        raise ValueError(f'{pairing} requires BSFUZZ_PAIRING_TYPE={expected}; current effective value is {effective_pairing!r}')

    created = datetime.now(timezone.utc)
    timestamp = created.strftime('%Y%m%dT%H%M%SZ')
    suffix = uuid.uuid4().hex[:8]
    base = f'{timestamp}_{phase}_{pairing}_s{seed}_{suffix}'
    if label:
        base += '_' + label
    run_dir = output_root.expanduser().resolve() / phase / base
    # Unique mkdir: a run is never silently overwritten or appended to.
    run_dir.mkdir(parents=True, exist_ok=False)
    (run_dir / 'raw').mkdir()
    (run_dir / 'derived').mkdir()
    manifest = {
        'schema_version': '0.1',
        'run_id': base,
        'phase': phase,
        'status': 'PREPARED_NOT_EXECUTED',
        'created_at_utc': created.isoformat(timespec='seconds'),
        'pairing_method': pairing,
        'random_seed': seed,
        'budgets': {'duration_seconds': duration_seconds, 'max_tests': max_tests},
        'hardware': {'dut': 'ESP32 DevKit', 'bridge': 'nRF52840 USB dongle',
                     'firmware_id': firmware_id, 'firmware_config_verified': False,
                     'initial_bond_state': 'UNRECORDED'},
        'source': {'git_commit': git_commit, 'git_tracked_files_dirty': git_dirty, **_source_snapshot()},
        'environment': {'python': platform.python_version(),
                        'os': platform.platform(),
                        'packages': _versions(),
                        'bsfuzz_options': {k: os.environ[k] for k in ENV_FIELDS if k in os.environ}},
        'required_evidence': {
            'mutation_records': 'raw/mutations.jsonl',
            'console': 'raw/fuzzer_console.log',
            'dut_serial': 'raw/esp32_serial.log',
            'packet_events': 'raw/packets.jsonl',
            'oracle_verdicts': 'derived/oracle_verdicts.jsonl',
            'llm_verdicts': 'derived/llm_verdicts.jsonl',
            'summary': 'derived/summary.json',
        },
        'notes': ['Evidence files are not generated by prepare_experiment_run.py.',
                  'No LLM credentials or decrypted BLE keys are stored in this manifest.'],
    }
    (run_dir / 'manifest.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    return run_dir


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-root', type=Path, default=Path.home() / 'bsfuzzer_experiments')
    parser.add_argument('--phase', choices=('development', 'pilot', 'final'), default='development')
    parser.add_argument('--pairing', choices=('justworks', 'passkey'), required=True)
    parser.add_argument('--seed', type=int, required=True)
    parser.add_argument('--duration-seconds', type=int)
    parser.add_argument('--max-tests', type=int)
    parser.add_argument('--firmware-id', help='Exact ESP-IDF project commit/hash or build identifier')
    parser.add_argument('--label', help='Optional short label (no spaces)')
    args = parser.parse_args(argv)
    try:
        run_dir = create_run(output_root=args.output_root, phase=args.phase,
                             pairing=args.pairing, seed=args.seed,
                             duration_seconds=args.duration_seconds,
                             max_tests=args.max_tests, firmware_id=args.firmware_id,
                             label=args.label)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    print(f'RUN_DIR={run_dir}')
    print('Prepared metadata only. This did NOT run the fuzzer or capture packets.')
    print('Do not classify this run as successful until the evidence files have been recorded and validated.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
