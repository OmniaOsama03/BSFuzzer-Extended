# Stage 4.2 Round 2: expanded deterministic rule drafts

This is a **development** rule set. It contains 87 candidate requirements (72 original, 15 additional), 76 executable drafts (5 recorded-field, 7 existing logical-event, 64 new scoped-observation drafts), and 11 blocked candidates. It does not claim 200 rules, final semantic verification, independent human approval, or readiness for hardware grading. The original Round 1 catalogue and proposed files are preserved. Do not load both Round 1 and Round 2 together: the same stable IDs identify revised drafts.

## Evidence contract

The `scoped_facts` representation contains one independently delimited occurrence, with a typed value and source reference for each observation. `scope` is the kind of observation, not the rule to select. Preconditions use this and the relevant facts to automatically select applicability. A missing fact is unknown; false applicability is NOT_APPLICABLE. A negative observation such as no transmission is admissible only when a producer establishes complete history for that occurrence. References do not authenticate the facts. **No real-artifact producer exists yet for this contract; the production evaluator refuses scoped facts on non-synthetic evidence.** Do not manually assign fact values based on a rule or desired verdict. No actual cryptographic keys or secret values should be exported. Key examples are synthetic.

For each new rule, `srcs/RuleProposal/round2.py` records the scope, predicates, independently measured operands, compliant/violating fixture values, and limitations. Some rules require device-side instrumentation (timer snapshots, local notification, policy, key lineage); others require directional, complete logical captures or independently computed cryptographic values. The synthetic SMP SDU helper derives only non-secret packet type, size and keypress encoding from bytes, not direction or completeness. It is not a real capture adapter.

`review.json` records the disposition and source for every requirement; `proposed/` holds the pending JSON rules. The original catalogue contains the fuller applicability, exception and evidence notes for IDs 001–072. The additional 15 candidates use Core 5.0 Part H references. The source audit checks original PDF text anchors, archived source hashes and clause references; the SDU lengths additionally rely on figures 3.4–3.10 and 3.14–3.16. Table 3.8 supplies the notification encoding; Figure 3.11 supplies LinkKey bit position. Anchor verification is not a proof of correct interpretation. The source version is the archived Core 5.0, not a claim about current errata. Exact duplicate executable contracts are rejected; overlapping scoped requirements (e.g. phase-3 encryption and per-key encryption) still require human review before reporting independent metrics.

## Verification commands

From repository root, after the Round 1 patch is installed:

```
python -m pytest -q tests/rule_proposal/test_stage42_round2.py
python -m pytest -q tests/oracle tests/rule_proposal tests/validator
python -m scripts.review_stage42_round2 --pdf --historical result/log_file/Esp32/semfuzz_output.json
```

The optional `--pdf` switch requires `pdftotext` (poppler-utils). Without it, the standard audit still checks archived sources and compiled rule integrity. The historical command checks only the five scoped observed-field drafts. Its PASS/FAIL values are field diagnostics, **not confirmed DUT compliance or accuracy results**. No AI API calls are made. No approval records are created. The existing campaign and approval gates remain enabled. The original BSFuzzer LLM validator, prompts, Passkey implementation and campaign generation are unchanged.

## Remaining blockers

The 11 blocked requirements are recorded individually in `review.json`. The main engineering limitation is real evidence production: no reliable directions, delivery, round boundaries, complete histories, local SMP timer instrumentation, or decryption can be inferred from the existing partial host logs. A reviewed subset can be enabled for real traces only when its evidence is established. Final independent trace labeling, comparison mapping and metrics remain separate. The 200+ target was not achieved; additional rules would need new source review and a wider, defensible scope, not duplication or changing the meaning of 'executable'.
