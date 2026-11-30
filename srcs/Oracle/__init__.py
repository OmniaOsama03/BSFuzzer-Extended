"""BSFuzzer-Extended deterministic oracle (milestone 1).

Evaluates normalized BLE traces against human-approved, machine-checkable rules and
returns PASS / FAIL / INCONCLUSIVE with evidence. Stdlib only; never imports BSFuzz
hardware/LLM modules, scapy, or any LLM client, and never asks an LLM for a verdict.

The original LLM-based judgement in srcs/Bug_Verification/Validation.py is untouched.
"""

from .adapters import TraceError, normalize_semfuzz_line, normalize_semfuzz_record
from .evaluator import FAIL, INCONCLUSIVE, PASS, error_report, evaluate
from .rules import LoadResult, load_rules
from .schema import RULE_FORMAT, TRACE_FORMAT, validate_rule, validate_trace

FORMAT_VERSION = "0.1"

__all__ = [
    "FORMAT_VERSION", "RULE_FORMAT", "TRACE_FORMAT", "PASS", "FAIL", "INCONCLUSIVE",
    "TraceError", "LoadResult", "load_rules", "normalize_semfuzz_line",
    "normalize_semfuzz_record", "evaluate", "error_report", "validate_rule", "validate_trace",
]
