# BSFuzzer-Extended

COSC723 - Cybersecurity in the Internet of Things Applications, Fall 2026  
Omnia Osama Ahmed (100068007) and Salwa Mohammed Razaulla (100069377)

## 1. Project overview

This project extends [BSFuzzer](https://github.com/yangting111/BSFuzz), a framework for testing Bluetooth Low Energy (BLE) implementations. BSFuzzer uses the Bluetooth Core Specification to generate tests that modify packet fields or change the order of messages exchanged between devices. It then uses a large language model (LLM) to determine whether the device's responses comply with the specification.

Our project introduces two main extensions:

- **Passkey Entry:** The original BSFuzzer evaluation was limited to Just Works authentication. We extend its pairing implementation to support LE Secure Connections with Passkey Entry to allow additional authentication steps to be tested.
- **Deterministic oracle:** Instead of relying on an LLM to decide whether a device's response is correct, we evaluate the recorded behavior against 100 executable rules derived from Bluetooth Core Specification v5.0 and reviewed by the team. The oracle returns PASS if the evaluated behavior complies with the rule, FAIL if it violates the rule, and INCONCLUSIVE if there is insufficient evidence to decide.

We also implement two additional test generators for comparison with BSFuzzer. The Direct LLM generator produces test cases using an LLM without BSFuzzer's semantic generation pipeline, while the Template generator uses predefined packet templates and randomized mutations. All three generators use a common experimental platform to schedule tests, execute them and record the responses.

## 2. Hardware and software setup

### Hardware and connections

| Component | Description |
|---|---|
| Device under test (DUT) | ESP32-WROOM-32E DevKit running Espressif's Bluedroid BLE stack |
| BLE communication interface | Nordic nRF52840 USB dongle running the SweynTooth-derived firmware used by BSFuzzer |
| Host computer | Windows PC with AMD Ryzen AI 9 HX 370 processor |
| Virtual machine | Ubuntu 26.04.1 LTS, running in Oracle VirtualBox with 4 virtual CPUs, 7.3 GiB guest-visible RAM and a 60 GiB virtual disk |

BSFuzzer-Extended runs in the Ubuntu virtual machine. The nRF52840 dongle is connected to the VM through VirtualBox USB passthrough, which allows the fuzzer to communicate wirelessly with the ESP32 over BLE.

The ESP32 is also connected directly to the Windows host through a separate USB cable. This connection is used to flash firmware and record serial output from the ESP32. The serial log is saved in a shared folder that is accessible to Ubuntu, which allows the framework to use both the BLE packet exchanges and the device's own logs during evaluation.

```text
Windows host
  |
  +-- VirtualBox / Ubuntu VM -- USB -- nRF52840 dongle
  |                                          |
  |                                       BLE link
  |                                          |
  +-- USB (flashing and serial logs) ------- ESP32
  |
  +-- Shared folder (serial logs) --------- Ubuntu VM
```

In our setup, the dongle appeared as `/dev/ttyACM0` in Ubuntu, and the ESP32 appeared as `COM13` in Windows. The shared folder was `C:\Shared` on Windows and `/media/sf_Shared` in Ubuntu. These paths depend on the computer being used.

### Software and firmware

- **Ubuntu:** Miniconda, Python 3.11, the Python dependencies listed in the repository, and BSFuzzer's bundled Scapy library and nRF52840 driver (`libs/driver/NRF52_dongle.py`).
- **Windows:** ESP-IDF 5.5.6 and esptool for building and flashing the ESP32 application, and Python with PySerial for recording serial logs.
- **ESP32 firmware:** We used the ESP-IDF `gatt_security_server` example with two separate configurations of LE Secure Connections. The Just Works configuration used no input/output capability. The Passkey Entry configuration used DisplayOnly capability, MITM protection and a fixed laboratory passkey. The resulting build directories were named `build_final_jw` and `build`, respectively.
- **LLM services:** GPT-4.1 mini was used for Direct LLM generation and the original BSFuzzer response validator in our experiments. The validator used `text-embedding-3-small` for specification retrieval. The original BSFuzzer state-machine and mutation artifacts were reused. Rule construction and AI-assisted development are documented in `AI_USE.md`.

## 3. Running the experiments

The following instructions describe our experimental procedure. All physical tests were conducted on our own laboratory ESP32. The required hardware, matching firmware and supporting files must be prepared before running the experiments. The saved results in this repository should not be overwritten.

### Step 1: Prepare the environment

Open an Ubuntu terminal in the BSFuzzer-Extended repository folder. With Miniconda installed, create and activate the Python environment and install the dependencies:

```bash
conda create -n BSFuzz_env python=3.11.8
conda activate BSFuzz_env
python -m pip install -r requirements.txt
python -m pip install -r requirements-validator.txt
python -m pip install pyserial faiss-cpu
```

If the environment already exists, only the activation command is needed. The requirements files list the dependencies.

### Step 2: Prepare the hardware and start serial logging

The nRF52840 dongle must already have the compatible BSFuzzer bridge firmware and be connected to the Ubuntu VM. The ESP32 must have the corresponding Just Works or Passkey Entry application built and flashed using ESP-IDF on Windows. Both firmware builds were prepared before our campaigns. Their application binary SHA-256 hashes are recorded in `results/provenance/2026-12-05/setup.json` and `results/provenance/2026-12-06/setup.json`. 

Configure the VirtualBox shared folder and make sure it can be read from Ubuntu. On Windows, open PowerShell in the repository folder and start the serial logging script:

```powershell
python scripts/stage339_capture_esp32_serial.py --port COM13 --baud 115200 --out C:\Shared\esp32_events.log --ack-owned-esp32
```

Keep this window open during testing. Close any other program using the ESP32 serial port. Stop the logger before flashing the other firmware and restart it afterwards. The log should contain the ESP32's advertising and connection events.

### Step 3: Set up the experiment

We defined four configurations, each with five fixed random seeds (72311, 72322, 72333, 72344 and 72355). Each campaign is one run of a configuration using one seed. It is limited to 50 field tests, 50 state tests and 20 minutes.

| Configuration name | Test generator | Pairing method |
|---|---|---|
| `bsfuzzer_justworks` | BSFuzzer | Just Works |
| `direct_llm_justworks` | Direct LLM | Just Works |
| `template_justworks` | Template | Just Works |
| `bsfuzzer_passkey` | BSFuzzer | Passkey Entry |

We used `scripts/stage55_platform.py` to manage the campaigns. Before initializing a new experiment, the following files are required:

| File | Purpose |
|---|---|
| `config.json` | Specifies the seeds, time limits, test counts and validation API budget. The configuration used is included in `results/provenance/2026-12-05/config.json`. |
| `setup.json` | Describes the hardware, actual hashes of both firmware builds, device reset policy and ground-truth reviewers. The two historical versions are included in the dated provenance folders. |
| `development_inventory.jsonl` | Identifies previously collected development traces so that they cannot be reused in the final evaluation. The original file was stored separately on our VM and is not included. A new held-out experiment requires a genuine inventory of its prior development traces. |

Create a separate working folder outside the repository. The examples below use `$HOME/cosc723_experiment`. Place the three prepared files in that folder before running the initialization command. The firmware hashes and reset policy must describe the actual setup; the archived values are historical records, not substitutes for verification of new hardware.

From the repository root in Ubuntu, with the Conda environment active:

```bash
WORK="$HOME/cosc723_experiment"
EXP="$WORK/experiment"
SERIAL_LOG=/media/sf_Shared/esp32_events.log

python -m scripts.stage55_platform init --root "$EXP" \
  --config "$WORK/config.json" --setup "$WORK/setup.json" \
  --partition heldout --generation-api-requests 10 \
  --development-inventory "$WORK/development_inventory.jsonl"
```

The command creates the experiment directory, which must not already exist, and records the design and source-code version. The `heldout` partition is used for the final evaluation, separately from development testing.

### Step 4: Generate candidates and plan campaigns

The BSFuzzer generator imports the existing mutation corpus. The Template generator creates its candidates without an LLM. The Direct LLM generator uses an OpenAI API key and requests 50 field and 50 state candidates per seed. The key was supplied privately through the terminal and was not stored in the repository.

For seed `72311`, the generation commands were:

```bash
python -m scripts.stage55_platform generate --root "$EXP" --generator bsfuzzer --seed 72311
python -m scripts.stage55_platform generate --root "$EXP" --generator template --seed 72311
python -m scripts.stage55_platform generate --root "$EXP" --generator direct_llm --seed 72311 --live
```

Repeat generation for each of the remaining four seeds. The Direct LLM command requires `OPENAI_API_KEY` to be available in the terminal environment and makes paid API requests.

Next, the experiment planner selects eligible candidates from the generated test cases and records their execution order. The Passkey Entry planner additionally uses the existing reviewed BSFuzzer mutation inventory. This inventory was prepared with `scripts/plan_stage33_mutations.py` from `data/sem_seed/merged_augmented.xml` and saved in `$WORK/original_plan`.

For the Just Works configurations, the planning command has the following form:

```bash
python -m scripts.stage55_platform plan --root "$EXP" \
  --configuration bsfuzzer_justworks --seed 72311
```

The same planning command is used for the other two Just Works configurations. Passkey Entry additionally requires `--original-plan "$WORK/original_plan"`. Plan all four configurations for each seed, then freeze the 20 campaign plans:

```bash
python -m scripts.stage55_platform freeze --root "$EXP"
```

Freezing records the selected cases and their order so that the campaign plans cannot be changed unnoticed during the experiments. The plans used in the project are preserved in `results/provenance/<run-date>/plans/`.

### Step 5: Execute the campaigns

We grouped the campaigns by pairing method to avoid changing the ESP32 firmware between individual runs. The 15 Just Works campaigns were run with the Just Works firmware, and the five Passkey Entry campaigns with the Passkey Entry firmware.

Before starting a campaign, the dongle must be available in Ubuntu, the ESP32 must be advertising, and Windows serial logging must be active. The firmware hash supplied to the runner must match the firmware recorded in the experiment's setup file. In our setup, Windows saved the verified application hashes to the shared folder as `cosc723_jw_sha256.txt` and `cosc723_passkey_sha256.txt`.

For example, the BSFuzzer Just Works campaign for seed 72311 was started using:

```bash
JW_FW=$(tr -d '\r\n' < /media/sf_Shared/cosc723_jw_sha256.txt)
python -m scripts.stage55_platform run --root "$EXP" \
  --configuration bsfuzzer_justworks --seed 72311 \
  --serial-log "$SERIAL_LOG" --port /dev/ttyACM0 \
  --ack-owned-esp32 --firmware-attestation "$JW_FW"
```

The Direct LLM and Template campaigns use the same runner with their respective configuration names. Each configuration is executed once per seed.

For Passkey Entry, the ESP32 is switched to the Passkey firmware. The passkey is supplied privately at runtime. The environment requirements are checked by `pk_environment()` in `scripts/stage55_platform.py`; the runner uses the `bsfuzzer_passkey` configuration and the matching Passkey firmware hash.

At the beginning of each campaign, the runner verifies the recorded experiment settings and performs an unmodified reference pairing check. It then executes the scheduled tests and stores the packet exchanges, serial observations and execution outcomes under `$EXP/runs/`. A campaign stops when its time or test limit is reached, its scheduled cases are exhausted, or the connection cannot safely continue. Interrupted or incomplete campaigns are retained rather than automatically repeated.

### Step 6: Collect and evaluate the data

After the campaigns, we collected the execution records and prepared them for response validation:

```bash
python -m scripts.stage55_platform collect --root "$EXP" --out "$WORK/collection"
python -m scripts.stage55_platform prepare --collection "$WORK/collection" --out "$WORK/prepare"
```

We selected 25 Just Works cases per generator using sampling seed 723 and separately reviewed all 55 executed Passkey Entry field cases. The scripts in `scripts/evaluation/` prepare these case sets and identify the rules relevant to each case. The team reviewed the recorded behavior against Bluetooth Core Specification v5.0 and assigned ground-truth labels before running the validators.

The `labels` command creates the label template, `validate` runs the validators on the selected traces, `score` compares their verdicts against the reviewed ground truth, and `figures` generates the evaluation plots. The Just Works evaluation used both validators. The Passkey Entry evaluation used the deterministic oracle only, as the original LLM validator does not support the Passkey trace format used in our project. The separate Passkey evaluation used `scripts/paired_validation.py`.

### Historical execution and reproducibility

The initial campaigns were run on December 5, 2026, using commit `7398bdd5`. Following a correction to Passkey state-sequence handling (commit `93dc694e`), both BSFuzzer configurations were rerun across all five seeds on December 6. The submitted experiments use the December 5 Direct LLM and Template campaigns and the December 6 BSFuzzer campaigns. The December 6 batches started with a flash erase for each firmware configuration; operator resets and other changes are documented in `results/operator_notes.txt`.

The original firmware builds, complete development inventory and VM working folders are external to the repository. The instructions above document the actual experimental procedure, rather than promise a standalone reproduction on a fresh machine. In particular, the historical experiment directories are tied to their respective code versions and original file paths. The reported campaign records, frozen plans, reviewed labels and evaluation outputs are included in `results/`.

## 4. Repository organization

| Directory or file | Contents |
|---|---|
| `srcs/Test_Seq_Generation/`, `srcs/Send_Packet/` | Test execution and BLE pairing implementation |
| `srcs/Generation/` | Test generation baselines and common candidate representation |
| `srcs/Oracle/`, `rules/` | Deterministic oracle, reviewed rules and their specification references |
| `srcs/Bug_Verification/` | Original BSFuzzer LLM validator |
| `srcs/Comparison/` | Validator comparison and experimental metrics |
| `scripts/` | Experiment platform and supporting scripts |
| `scripts/evaluation/` | Sampling, ground-truth preparation and result consolidation |
| `data/`, `libs/`, `config/` | Specification data, inherited mutation seeds, libraries and configuration |
| `results/runs/` | Recorded campaign executions |
| `results/evaluation/` | Ground-truth labels, predictions and scores |
| `results/provenance/` | Frozen experimental configurations and campaign plans |
| `results/summary/`, `results/figures/` | Final summary tables and figures |

## 5. Attribution

This repository extends the implementation by T. Yang et al., *BSFuzzer: Context-Aware Semantic Fuzzing for BLE Logic Flaw Detection*, NDSS 2026. DOI: 10.14722/ndss.2026.240094. The original implementation and subsequent development history are preserved in Git.
