# COSC723 — Integration progression

These commits progressively integrate code that was **developed earlier in a separate BSFuzzer-Agentic folder**. Their commit dates show *integration time*, not the original implementation dates. Preserve the original archive and development notes for attribution.

| Stage | Scope | Current state |
|---|---|---|
| 01 | Portable paths and machine-independent configuration | Integrated, tests passed, pushed to `main` |
| 02 | Optional automatic BLE discovery and address refresh | Integrated; offline + ESP32 discovery checked; pushed to `main` |
| 03 | LE Secure Connections Passkey Entry support | Patch prepared; 20/20 confirmations verified earlier in a separate hardware checkout; full bonding still **not** verified |
| 04 | Deterministic oracle engine | Not integrated; earlier controlled tests passed |
| 05 | LLM-assisted rule proposals and human review | Not integrated; generated rules require semantic review |
| 06 | Trace adapter, evidence extraction, and oracle integration | Not integrated; existing staging patches and tests available |
| 07 | Repair original LLM validator and add remaining baselines | Not integrated |
| 08 | Final end-to-end experiments, clean datasets and reproducibility | Pending |

**Per-commit workflow:** explain the change; apply only the relevant files; run offline tests; inspect the Git diff; check hardware if applicable; commit to `main` after tests pass; push and record results.

**Data hygiene:** raw test logs and secret files should not be committed by accident; use documented, sanitized example traces and clean run IDs for final evaluation.
