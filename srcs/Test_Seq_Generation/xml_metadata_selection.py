"""Explicit, hash-checked XML selection for BSFuzzer development runs.

Default behavior uses the original config XML.  An external XML file is used
ONLY when BSFUZZ_XML_PATH and BSFUZZ_XML_SHA256 are both explicitly provided.
This module does not interpret Bluetooth semantics or change mutation filtering.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import xml.etree.ElementTree as ET


@dataclass(frozen=True)
class XMLSelection:
    path: str
    sha256: str
    source: str


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def select_xml_metadata(configured_xml, *, environ=None):
    """Return explicitly selected metadata, rejecting ambiguous overrides.

    For dev overrides the fingerprint is supplied independently by the
    provenance report.  A changed XML file is rejected before fuzzing.
    """
    env = os.environ if environ is None else environ
    has_path = 'BSFUZZ_XML_PATH' in env
    has_sha = 'BSFUZZ_XML_SHA256' in env
    if has_path != has_sha:
        raise ValueError('Set BOTH BSFUZZ_XML_PATH and BSFUZZ_XML_SHA256, or neither.')

    if has_path:
        value = env['BSFUZZ_XML_PATH']
        expected = env['BSFUZZ_XML_SHA256']
        if not value or not value.strip():
            raise ValueError('BSFUZZ_XML_PATH must not be empty.')
        candidate = Path(value).expanduser()
        if not candidate.is_absolute():
            raise ValueError('BSFUZZ_XML_PATH must be an absolute file path.')
        if not re.fullmatch(r'[0-9a-fA-F]{64}', expected or ''):
            raise ValueError('BSFUZZ_XML_SHA256 must be a full 64-character hex digest.')
        source = 'explicit_development_override'
    else:
        candidate = Path(configured_xml).expanduser()
        source = 'original_config'

    if not candidate.is_file():
        raise FileNotFoundError(f'XML metadata file does not exist: {candidate}')
    path = candidate.resolve()
    actual = _digest(path)
    if has_path and actual != expected.lower():
        raise ValueError('Selected XML SHA-256 does not match BSFUZZ_XML_SHA256; refusing to fuzz.')
    if has_path:
        # Fail early on broken candidate XML; original configured XML behavior
        # remains unchanged (its parser is called by the existing fuzzer).
        ET.parse(path)
    return XMLSelection(str(path), actual, source)
