"""Shared pytest setup for BSFuzzer-Extended.

Puts ``srcs/`` on sys.path so tests can ``import Oracle`` directly. This avoids the
original code's ``BSFuzz.*`` package-name requirement and never imports BSFuzz modules
that open the serial port or create LLM clients at import time.
"""

import copy
import os
import sys
import types

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRCS = os.path.join(REPO_ROOT, "srcs")
if SRCS not in sys.path:
    sys.path.insert(0, SRCS)

# Test-only alias: original BSFuzz code imports itself as ``BSFuzz.*`` (the repository was
# meant to be checked out in a directory named BSFuzz). Point that package name at this
# checkout so e.g. ``BSFuzz.libs.ble_decrypter.utils.key`` imports without renaming anything.
if "BSFuzz" not in sys.modules:
    _alias = types.ModuleType("BSFuzz")
    _alias.__path__ = [REPO_ROOT]
    sys.modules["BSFuzz"] = _alias

FIXTURES = os.path.join(REPO_ROOT, "tests", "oracle", "fixtures")


def _base_rule():
    """A valid, approved SYNTHETIC test rule (not a real spec-derived rule)."""
    return {
        "rule_format": "0.1",
        "rule_id": "RULE-TEST-001",
        "requirement_id": "REQ-TEST-001",
        "title": "Synthetic test rule",
        "description": "SYNTHETIC fixture for oracle unit tests; not derived from the spec.",
        "spec": {"version": "5.0", "volume_part": "Vol 3, Part H", "clause": "TEST",
                 "page": "not determined", "text": "synthetic", "source": "synthetic"},
        "preconditions": [],
        "required_events": [],
        "verdict_conditions": {
            "pass": {"received": {"packet": "pairing_response_pkt", "at": 0}},
            "fail": {"received": {"packet": "pairing_failed_pkt", "at": 0}},
        },
        "observation_requirements": [],
        "status": "approved",
        "provenance": {"generated_by": "test-fixture", "generated_on": "2026-11-13",
                       "pipeline": "manual"},
        "review": {"history": [{"decision": "approved", "by": "test-reviewer",
                                "on": "2026-11-13", "reason": "synthetic fixture"}]},
    }


def _base_trace(received_lists=None, mutation=None, complete=False):
    received_lists = received_lists if received_lists is not None else [["pairing_response_pkt"]]
    sent = ["pairing_request_pkt", "pairing_confirm_pkt", "pairing_random_pkt"]
    steps = []
    for i, rec in enumerate(received_lists):
        steps.append({"index": i, "sent": sent[i % len(sent)], "received": list(rec),
                      "observation_complete": complete})
    return {"trace_format": "0.1",
            "source": {"file": "synthetic", "line": None, "kind": "synthetic"},
            "metadata": {"pairing_type": None, "target": None},
            "mutation": mutation, "steps": steps}


@pytest.fixture
def make_rule():
    def _make(**overrides):
        rule = copy.deepcopy(_base_rule())
        rule.update(overrides)
        return rule
    return _make


@pytest.fixture
def make_trace():
    return _base_trace


@pytest.fixture
def fixtures_dir():
    return FIXTURES
