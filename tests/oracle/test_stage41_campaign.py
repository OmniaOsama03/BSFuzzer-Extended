"""Synthetic saved-campaign fixtures; no hardware and no normative rule approval."""
import copy
import json
from pathlib import Path
import pytest

from Oracle.adapters.campaign import (read_campaign, project_observation, project_probe,
    CampaignEvidenceError, sha, HOST_PENDING, CORRELATED, UNVERIFIED, CAMPAIGN_KIND,
    FIELD_TARGETS, STATE_KIND, SERIAL, MANUAL)
from Oracle.expr import Context, evaluate_condition, TRUE, UNKNOWN
from Oracle.evaluator import evaluate
from Oracle.schema import validate_trace


def save(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def observation(*layers, reason=None):
    events = [{"layers": [x]} for x in layers]
    for event in events:
        if event["layers"] == ["SM_Failed"]:
            event["smp_failure_code"] = reason
    return {"outcome": "recorded", "protocol_events": events,
            "layer_counts": {x: layers.count(x) for x in set(layers)},
            "observation_window_max_seconds": 2.0,
            "active_link_frames_received": len(events), "raw_frames_received": len(events)}


def base_probe():
    return {"air_delivery": "not_proven", "spec_validation": "not_evaluated",
            "central_address_for_esp32_correlation": "aa:bb:cc:dd:ee:ff",
            "completed_utc": "2026-12-03T01:00:00+00:00"}


def state_probe():
    case = {"kind": "original_state_early", "state_seed_index_1_based": 9}
    tokens = ["smp_pairing_request_pkt", "ll_feature_req_pkt"]
    plan = {"kind": STATE_KIND, "schema_version": 1, "state_seed_index_1_based": 9,
            "original_tokens": tokens, "original_seed_unmodified": {"packet_name": "smp_pairing_request_pkt"}}
    probe = dict(base_probe(), status="all_original_tokens_sent_host_only", original_tokens=tokens,
                 sent_step_count=2, unsent_suffix=[], steps=[
        {"token_index": i, "original_token": token, "driver_send_attempted": True,
         "driver_send_returned": True, "serialized_sha256": "a"*64,
         "observation": observation("SM_Confirm", "SM_Confirm") if i == 0 else observation("SM_Failed", reason=4)}
        for i, token in enumerate(tokens)])
    ready = {"original_state_index": 9, "original_tokens": tokens}
    return case, plan, probe, ready


def field_probe(target="request_key_size", round_index=None, continuation="stop"):
    packet, layer, field = FIELD_TARGETS[target]
    seed = "06" if target == "request_key_size" else "ab"*16
    case = {"kind":"field", "target":target, "seed_index_1_based": 12}
    if round_index is not None:
        case["round_1_based"] = round_index
    if continuation != "stop":
        case["continuation"] = continuation
    plan = {"kind":"stage334_explicit_one_original_smp_field_development_probe", "schema_version":1,
            "target":target, "round_1_based":round_index, "original_mutation":[packet,layer,field,seed]}
    probe = dict(base_probe(), status="observation_recorded", mutation_transmission="attempted",
                 driver_send_returned=True, prefix_verified_rounds=(round_index-1 if round_index else 0),
                 packet_verification={"mutation_field_sha256":sha(bytes.fromhex(seed)),
                                      "smp_payload_exact_seed_verified":True},
                 observation=observation("SM_Failed", reason=6))
    ready = {"target":target, "round":round_index, "original_seed_index":12, "continuation":continuation}
    return case, plan, probe, ready


def project(data, status=UNVERIFIED, mode="host_only", extra=None):
    case, plan, probe, ready = data
    event = {"case_number":1, "status":status, "probe_result_sha256":"b"*64, "readiness":ready}
    event.update(extra or {})
    return project_probe(case,event,probe,plan,"fixture",mode,"c"*64)


def test_frame_repetition_preserved_not_round_count():
    trace = project(state_probe())
    assert not validate_trace(trace)
    first = trace["steps"][0]
    assert first["received"] == ["pairing_confirm_pkt"]*2
    assert first["observation"]["unique_logical_messages_verified"] is False
    assert first["observation"]["peer_direction_verified"] is False
    assert trace["metadata"]["negotiated_pairing_method"] is None
    assert trace["metadata"]["host_checkpoints"] == {}
    assert trace["metadata"]["history_complete"] is False


def test_failure_reason_and_missing_window():
    trace = project(field_probe())
    s = trace["steps"][0]
    assert s["received_details"][0]["fields"] == {"reason":6}
    assert s["received_details"][0]["direction"] == "host_rx"
    assert not s["observation_complete"]
    assert s["observation"]["window_max_seconds"] == 2.0
    assert s["observation"]["window_start_utc"] is None
    cond = {"observed_received_field":{"packet":"pairing_failed_pkt","field":"reason","op":"==","value":6,"at":0,"position":0}}
    assert evaluate_condition(cond,Context(trace))[0] == TRUE
    cond["observed_received_field"]["value"] = 5
    assert evaluate_condition(cond,Context(trace))[0] != TRUE


def test_missing_reason_not_zero():
    data = field_probe(); data[2]["observation"] = observation("SM_Failed")
    trace = project(data)
    assert trace["steps"][0]["received_details"][0]["fields"] == {}


def test_no_frames_does_not_prove_silence():
    data = field_probe(); data[2]["observation"] = observation()
    trace = project(data)
    assert evaluate_condition({"no_response":{"at":0}},Context(trace))[0] == UNKNOWN


def test_confirm_followup_separate_steps():
    data = field_probe("confirm",5,"one_original_random")
    data[2]["observation"] = {"mode":"explicit_confirm_then_original_random_one_step",
        "reference_random_transmission":"attempted", "reference_random_driver_send_returned":True,
        "layer_counts_during_confirm_wait":{"SM_Confirm":1},
        "after_reference_random_observation":observation("SM_Failed",reason=4)}
    trace = project(data)
    assert trace["steps"][0]["received"] == []
    assert trace["steps"][0]["observation"]["layer_counts"] == {"SM_Confirm":1}
    assert trace["steps"][1]["sent"] == "pairing_random_pkt"
    assert trace["steps"][1]["received"] == ["pairing_failed_pkt"]
    assert trace["metadata"]["host_checkpoints"]["prefix_verified_rounds_reported"] == 4
    assert trace["mutation"]["step"] == 0


@pytest.mark.parametrize("followup", [False, True])
def test_encrypted_observation_never_decoded(followup):
    data = field_probe("phase3_identity_irk",continuation="one_original_identity_address" if followup else "stop")
    probe = data[2]
    probe.update(status="phase3_mutation_and_address_sent_host_only" if followup else "phase3_mutation_sent_host_only",
                 prefix_verified_rounds=20, responder_dhkey_verified=True, encryption_verified=True,
                 mutation_evidence={"mutated_irk_sha256":sha(bytes.fromhex(data[1]["original_mutation"][3]))},
                 observation={"outcome":"encrypted_raw_frames_only_no_smp_verdict", "raw_received":3,
                              "matching_access_address":2,"decode_error":1,"decrypted_smp_verified":False})
    if followup:
        probe["phase3_identity_address_followup_evidence"]={"transmission":"attempted","driver_send_returned":True,"encrypted_once":True}
    trace = project(data)
    assert len(trace["steps"]) == (2 if followup else 1)
    assert all(not x["received"] and not x["observation_complete"] for x in trace["steps"])
    assert trace["metadata"]["phase3_raw_observation"]["matching_access_address"] == 2
    assert trace["metadata"]["host_checkpoints"]["encryption_verified_reported"] is True


def test_multiply_decoded_frame_not_linearized():
    raw = observation("SM_Confirm", "SM_Random")
    raw["protocol_events"] = [{"layers":["SM_Confirm","SM_Random"]}]
    projected = project_observation(raw)
    assert len(projected["frame_observations"]) == 1
    assert projected["received"] == []


@pytest.mark.parametrize("edit", ["wrong_hash","wrong_round","missing_followup","wrong_seed_index"])
def test_field_conflicts_fail_closed(edit):
    data = field_probe("confirm",5)
    if edit == "wrong_hash": data[2]["packet_verification"]["mutation_field_sha256"] = "f"*64
    elif edit == "wrong_round": data[2]["prefix_verified_rounds"] = 3
    elif edit == "missing_followup":
        data[0]["continuation"] = "one_original_random"; data[3]["continuation"] = "one_original_random"
    else: data[3]["original_seed_index"] = 13
    with pytest.raises(CampaignEvidenceError): project(data)


@pytest.mark.parametrize("edit", ["counter","bad_reason","unrelated_reason","unknown_layer","bad_window"])
def test_observation_conflicts_fail_closed(edit):
    raw = observation("SM_Failed", reason=4)
    if edit == "counter": raw["layer_counts"]["SM_Failed"] = 2
    elif edit == "bad_reason": raw["protocol_events"][0]["smp_failure_code"] = True
    elif edit == "unrelated_reason": raw["protocol_events"][0]["layers"] = ["SM_Confirm"]
    elif edit == "unknown_layer": raw["protocol_events"][0]["layers"] = ["unknown"]
    else: raw["observation_window_max_seconds"] = 0
    with pytest.raises(CampaignEvidenceError): project_observation(raw)


def test_auth_event_is_not_authentication_success(tmp_path):
    line = "I (5) SEC_GATTS_DEMO: Authentication complete, addr aa:bb:cc:dd:ee:ff"
    log = tmp_path/"serial.log"; log.write_text("old\n"+line+"\n")
    evidence={"event_kind":"application_auth_event","device_observed_central_address":"aa:bb:cc:dd:ee:ff",
              "device_log_verified_by":SERIAL,"source_log_path":str(log),"original_esp32_line":line,
              "log_offset_before_case":4,"log_size_at_review":log.stat().st_size}
    trace=project(field_probe(),CORRELATED,"serial_file",{
        "device_identity_evidence":evidence,"review":{"host_mechanism":"PASS","device_address_correlation":"MATCH"}})
    identity=trace["metadata"]["device_identity"]
    assert identity["recorded_identity_correlation"] and identity["independent_serial_bytes_rechecked"]
    assert identity["authentication_success_verified"] is False
    evidence["log_offset_before_case"] = 5
    with pytest.raises(CampaignEvidenceError):
        project(field_probe(),CORRELATED,"serial_file",{"device_identity_evidence":evidence,"review":{"host_mechanism":"PASS","device_address_correlation":"MATCH"}})


def test_manual_identity_not_independent_capture():
    evidence={"event_kind":"controller_cleanup_only","device_observed_central_address":"aa:bb:cc:dd:ee:ff",
              "device_log_verified_by":MANUAL,"original_esp32_line":"W BT_BTM: Deleting unpaired device aa:bb:cc:dd:ee:ff"}
    extra={"device_identity_evidence":evidence,"review":{"host_mechanism":"PASS","device_address_correlation":"MATCH"}}
    trace=project(field_probe(),CORRELATED,"manual",extra)
    assert not trace["metadata"]["device_identity"]["independent_serial_bytes_rechecked"]
    with pytest.raises(CampaignEvidenceError): project(field_probe(),CORRELATED,"serial_file",extra)
    evidence["device_observed_central_address"]="11:22:33:44:55:66"
    with pytest.raises(CampaignEvidenceError): project(field_probe(),CORRELATED,"manual",extra)


def test_campaign_projection_gated_before_rule_review(make_rule):
    trace=project(field_probe())
    rule=make_rule(verdict_conditions={"pass":{"received":{"packet":"pairing_failed_pkt","at":0}},
                                       "fail":{"no_response":{"at":0}}})
    report=evaluate(trace,[rule],"recorded")
    assert report["verdict"]=="INCONCLUSIVE"
    assert "development-only" in report["errors"][0]


def test_campaign_source_required_for_detail_tag():
    trace=project(field_probe()); trace["source"]["kind"]="semfuzz"
    assert validate_trace(trace)
    trace["source"]=None
    assert validate_trace(trace)


@pytest.fixture
def campaign_folder(tmp_path):
    folder=tmp_path/"stage338b_fuzz_loop_fixture";folder.mkdir()
    child=tmp_path/"stage334_one_mutation_fixture";child.mkdir()
    case,plan,probe,ready=field_probe()
    save(child/"plan.json",plan);save(child/"probe_result.json",probe)
    original=tmp_path/"manifest.json"
    manifest={"schema_version":2,"cases":[case]};save(original,manifest)
    digest=sha(original.read_bytes())
    save(folder/"manifest_snapshot.json",{"kind":CAMPAIGN_KIND,"schema_version":1,"dispatcher":"Fuzz_Session.fuzz",
        "manifest_sha256":digest,"manifest_path":str(original),"manifest":manifest,"stage339_evidence_mode":"host_only"})
    summary={"fuzz_session_invoked":True,"manifest_sha256":digest,"stage339_evidence_mode":"host_only",
             "air_delivery":"NOT_PROVEN","coverage":"NOT_COMPUTED","spec_verdict":"NOT_EVALUATED",
             "total_requested":1,"cases_started":1,"cases_host_pass":1,"cases_device_identity_correlated":0,
             "cases_host_pass_identity_unverified":1,"not_started":0,"stopped":False}
    save(folder/"summary.json",summary)
    event={"case_number":1,"selected_case":case,"kind":"field","started_utc":"2026-12-03T00:59:00+00:00"}
    start=dict(event,status="started")
    pending=dict(event,status=HOST_PENDING,readiness=ready,probe_exit_code=0,host_review={"host_mechanism":"PASS"},
                 probe_result_path=str(child/"probe_result.json"),probe_result_sha256=sha((child/"probe_result.json").read_bytes()))
    end=dict(pending,status=UNVERIFIED,device_identity_evidence=None)
    events=[start,pending,end]
    (folder/"events.jsonl").write_text("".join(json.dumps(x)+"\n" for x in events))
    return folder,child,events,summary,original


def test_campaign_accounting_and_projection(campaign_folder):
    folder,_,_,_,_=campaign_folder
    report=read_campaign(folder)
    assert report["projected_traces"]==1 and report["original_manifest_rechecked"]
    assert report["evaluation_ready"] is False and report["counts"]["cases_host_pass"]==1
    assert report["cases"][0]["trace"]["steps"][0]["received_details"][0]["fields"]=={"reason":6}


@pytest.mark.parametrize("edit",["probe","manifest","summary","duplicate","case","status"])
def test_campaign_integrity_mismatch(campaign_folder,edit):
    folder,child,events,summary,original=campaign_folder
    if edit=="probe": (child/"probe_result.json").write_text("{}")
    elif edit=="manifest": original.write_text("{}")
    elif edit=="summary": summary["cases_host_pass"]=0;save(folder/"summary.json",summary)
    elif edit=="duplicate": events.append(events[-1])
    elif edit=="case": events[-1]["case_number"]=2
    else: events[-1]["status"]="started"
    (folder/"events.jsonl").write_text("".join(json.dumps(x)+"\n" for x in events))
    with pytest.raises(CampaignEvidenceError): read_campaign(folder)


def test_stopped_and_unsent_are_not_dropped(campaign_folder):
    folder,_,events,summary,original=campaign_folder
    snapshot=json.loads((folder/"manifest_snapshot.json").read_text())
    snapshot["manifest"]["cases"].append(copy.deepcopy(events[0]["selected_case"]))
    save(original,snapshot["manifest"]);digest=sha(original.read_bytes())
    snapshot["manifest_sha256"]=digest;save(folder/"manifest_snapshot.json",snapshot)
    stop=dict(events[0],status="STOP",failure_reason="fixture interrupted")
    (folder/"events.jsonl").write_text(json.dumps(events[0])+"\n"+json.dumps(stop)+"\n")
    summary.update(manifest_sha256=digest,total_requested=2,cases_host_pass=0,
                   cases_host_pass_identity_unverified=0,not_started=1,stopped=True)
    save(folder/"summary.json",summary)
    report=read_campaign(folder)
    assert [x["status"] for x in report["cases"]]==["STOP","NOT_STARTED"]
    assert report["projected_traces"]==0


def test_cli_read_only_and_exclusive_output(campaign_folder,tmp_path,capsys):
    from scripts.review_stage41_campaign import main
    folder,child,_,_,_=campaign_folder
    original=(child/"probe_result.json").read_bytes()
    out=tmp_path/"projection.json"
    args=["--run-dir",str(folder),"--out",str(out)]
    assert main(args)==0
    assert "DEVELOPMENT ONLY" in capsys.readouterr().out
    assert main(args)==2
    assert (child/"probe_result.json").read_bytes()==original


def test_prefix_checkpoint_summaries_not_reconstructed_packets():
    data = field_probe("confirm", 5)
    data[2]["prefix_receive_diagnostics"] = [{"step":"pairing_confirm_pkt", "expected":"SM_Confirm",
        "elapsed_ms":4.1,"received_frames":2,"observed_layers":{"SM_Confirm":1},"outcome":"expected"}]
    data[2]["reference_events"] = [{"stage":"phase2_prefix","elapsed_ms":0.2},
                                      {"stage":"20_confirm_rounds_verified","elapsed_ms":4.1}]
    trace = project(data)
    checkpoints = trace["metadata"]["host_checkpoints"]
    assert checkpoints["prefix_receive_diagnostics"][0]["elapsed_ms"] == 4.1
    assert not checkpoints["prefix_receive_diagnostics"][0]["ordered_frame_history_available"]
    assert not checkpoints["prefix_history_reconstructed"]
    assert checkpoints["reference_checkpoints"][1]["source"] == "host_reference_checkpoint_not_packet_timestamp"
    assert len(trace["steps"]) == 1


def test_invalid_timestamp_and_reordered_reference_checkpoints():
    data = field_probe()
    data[2]["completed_utc"] = "2026-12-03T01:00:00"
    with pytest.raises(CampaignEvidenceError): project(data)
    data[2]["completed_utc"] = "2026-12-03T01:00:00+00:00"
    data[2]["reference_events"] = [{"stage":"first","elapsed_ms":5},{"stage":"second","elapsed_ms":4}]
    with pytest.raises(CampaignEvidenceError): project(data)


def test_latest_cli_chooses_saved_campaign(campaign_folder, monkeypatch, tmp_path, capsys):
    from scripts.review_stage41_campaign import main
    folder,child,events,_,_=campaign_folder
    root = tmp_path/"bsfuzzer_verification"; root.mkdir()
    # Move only the campaign folder into the conventional layout; update child
    # paths to the actual saved sibling location, like the real campaign loop.
    moved = root/folder.name; folder.rename(moved)
    moved_child = root/child.name; child.rename(moved_child)
    for event in events[1:]: event["probe_result_path"] = str(moved_child/"probe_result.json")
    (moved/"events.jsonl").write_text("".join(json.dumps(e)+"\n" for e in events))
    monkeypatch.setattr(Path,"home",classmethod(lambda cls:tmp_path))
    assert main(["--latest"]) == 0
    assert str(moved) in capsys.readouterr().out
