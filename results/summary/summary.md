# Results summary

## Coverage (all executed cases of the 20 reported campaigns)

| Configuration | Completed / scheduled | Common ESP32 states (per seed) | Mean common state coverage |
|---|---|---|---|
| BSFuzzer + Just Works | 500 / 500 | 3 3 3 3 3 of 15 | 20% |
| Direct LLM + Just Works | 485 / 485 | 3 3 3 3 3 of 15 | 20% |
| Template + Just Works | 478 / 485 | 3 3 3 3 3 of 15 | 20% |
| BSFuzzer + Passkey Entry | 118 / 500 | 3 2 3 2 3 of 15 | 17% |

Passkey Entry state machine (BSFuzzer + Passkey Entry only; not comparable to Just Works): states per seed 7 7 6 7 6 of 15 (mean 44%), transitions per seed 8 8 6 8 6 of 27 (mean 27%).

## Accuracy (labelled cases; INCONCLUSIVE means the evidence did not support a verdict)

| Configuration | Validator | Labelled | Definitive | Correct | False alarms | Missed | Coverage | Strict accuracy | Accuracy when definitive |
|---|---|---|---|---|---|---|---|---|---|
| BSFuzzer + Just Works | Deterministic oracle | 25 | 0 | 0 | 0 | 0 | 0% | 0% |  |
| BSFuzzer + Just Works | LLM validator (identity guard) | 25 | 0 | 0 | 0 | 0 | 0% | 0% |  |
| BSFuzzer + Just Works | LLM validator (without guard) | 25 | 24 | 17 | 7 | 0 | 96% | 68% | 71% |
| Direct LLM + Just Works | Deterministic oracle | 24 | 0 | 0 | 0 | 0 | 0% | 0% |  |
| Direct LLM + Just Works | LLM validator (identity guard) | 24 | 0 | 0 | 0 | 0 | 0% | 0% |  |
| Direct LLM + Just Works | LLM validator (without guard) | 24 | 21 | 19 | 2 | 0 | 88% | 79% | 90% |
| Template + Just Works | Deterministic oracle | 25 | 0 | 0 | 0 | 0 | 0% | 0% |  |
| Template + Just Works | LLM validator (identity guard) | 25 | 0 | 0 | 0 | 0 | 0% | 0% |  |
| Template + Just Works | LLM validator (without guard) | 25 | 22 | 18 | 4 | 0 | 88% | 72% | 82% |
| BSFuzzer + Passkey Entry | Deterministic oracle | 55 | 16 | 16 | 0 | 0 | 29% | 29% | 100% |
| All Just Works (pooled) | Deterministic oracle | 74 | 0 | 0 | 0 | 0 | 0% | 0% |  |
| All Just Works (pooled) | LLM validator (identity guard) | 74 | 0 | 0 | 0 | 0 | 0% | 0% |  |
| All Just Works (pooled) | LLM validator (without guard) | 74 | 67 | 54 | 13 | 0 | 90% | 73% | 81% |

The LLM validator has no input format for Passkey Entry campaign traces, so Passkey Entry accuracy is reported for the deterministic oracle only and is not directly comparable to the Just Works comparison.
