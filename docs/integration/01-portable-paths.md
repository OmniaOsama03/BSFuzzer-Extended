# Integration 01 — Portable paths and local configuration

This commit is a **portability foundation**, not a pairing/oracle feature.

## Changes
- Add `project_paths.py` for checkout-relative JSON paths.
- Replace absolute developer-home paths in the existing JSON configs, while
  **keeping the original model provider (grok)** and existing seed selections.
- Make ESP32 file paths checkout-relative and dongle serial port configurable
  with `BSFUZZ_PORT`, without changing pairing mode or packet-layer settings.
- Update the existing fuzzing entry point and SemFuzz config loader to resolve
  paths under the active checkout.
- Make `ModelConfig` read an optional private `config/model_key.json` or the
  `BSFUZZ_KEY_FILE` override; existing exported API keys take precedence.
- Ignore `config/model_key.json` in Git and add offline regression tests.

## Checks
```bash
python -m unittest discover -s tests/portability -v
python -m compileall -q project_paths.py srcs/ble_fuzzing.py \
  srcs/Config_File/Esp32/config.py srcs/Test_Seq_Generation/SemFuzz.py \
  srcs/llm_model/ModConf.py
```

No ESP32 or nRF dongle is required for this stage. **This change does not
include auto-discovery or Passkey Entry yet.** Those belong to later commits.

## Note
Other non-entry-point utilities may still contain old paths. They will be
handled when their corresponding features are integrated, so this stage stays
focused and reviewable.
