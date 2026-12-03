"""Runner gate tests; no paid calls or hardware."""
import json
import pytest
from scripts import run_trace_validation as runner


@pytest.mark.parametrize("rejected", [False, True])
def test_refuse_before_writing(tmp_path, rejected):
    source = tmp_path / "trace.jsonl"
    source.write_text(json.dumps({"mutation": None}) + "\n")
    rules = tmp_path / "rules"
    rules.mkdir()
    if rejected:
        (rules / "invalid.json").write_text("{}")
    out = tmp_path / "out"
    args = runner.parser().parse_args(["--mode", "deterministic", "--input", str(source), "--oracle-rules", str(rules), "--out-dir", str(out)])
    with pytest.raises(ValueError, match="Strict rule-set gate failed"):
        runner.run(args)
    assert not out.exists()
