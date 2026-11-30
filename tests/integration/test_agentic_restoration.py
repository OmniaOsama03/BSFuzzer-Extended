"""Integration 7 source-parity checks; hardware and API free."""
from pathlib import Path
import ast
import pytest

ROOT = Path(__file__).resolve().parents[2]
RESTORED = (
    'srcs/Bug_Verification/Field-Level_Rule_Extraction.py',
    'srcs/Bug_Verification/State-Level_Rule_Extraction.py',
    'srcs/Bug_Verification/Validation.py',
    'srcs/Log_Config/logger_analyse.py',
    'srcs/Packet_Process/Pcap_Packet_Process.py',
    'srcs/Semantic_Parsing/MSC_dot.py',
    'srcs/Semantic_Parsing/PDF_txt.py',
    'srcs/Semantic_Parsing/Packet_Packet_Semantics.py',
    'srcs/Semantic_Parsing/Single_Field_Semantics.py',
    'srcs/Semantic_Parsing/Txt_faiss.py',
    'srcs/Semantic_Parsing/merge.py',
    'srcs/Test_Seq_Generation/Field_Seed.py',
    'srcs/Test_Seq_Generation/Field_Seed_Parse.py',
    'srcs/Test_Seq_Generation/Field_Seed_deduplicate.py',
    'srcs/Test_Seq_Generation/State_Seed.py',
    'srcs/Test_Seq_Generation/State_Seed_Parse.py',
)

@pytest.mark.parametrize("relative", RESTORED)
def test_restored_modules_parse_and_use_portable_paths(relative):
    source = (ROOT / relative).read_text(encoding="utf-8")
    ast.parse(source, filename=relative)
    assert 'from BSFuzz.project_paths import project_path' in source
    assert '/home/yangting' not in source


def test_validation_loads_project_config_without_old_absolute_path():
    text = (ROOT / 'srcs/Bug_Verification/Validation.py').read_text(encoding='utf-8')
    assert 'with open(project_path("config/semresult_config.json")' in text
    assert 'config = expand_project_paths(json.load(file))' in text


def test_optional_imports_match_original_agentic_source():
    assert 'from tkinter import N' not in (ROOT / 'libs/ble_decrypter/utils/ll_enc.py').read_text()
    assert 'from flask import g' not in (ROOT / 'libs/aalpy/learning_algs/deterministic/KV.py').read_text()


def test_original_diagnostic_scripts_present():
    for path in ('check_project_paths.py', 'check_oracle_with_real_trace.py', 'test_passkey_one_shot.py'):
        ast.parse((ROOT / path).read_text(encoding='utf-8'), filename=path)
