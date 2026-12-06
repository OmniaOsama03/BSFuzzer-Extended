"""Stage 5.6: campaign adapter projection of a peer-terminated partial state path.

Synthetic fixtures only. The frozen default (no policy recorded) must still
reject partial paths; the supplementary policy must project exactly the sent
prefix and label the limitation explicitly.
"""
import copy
import pytest

from Oracle.adapters.campaign import (project_probe, CampaignEvidenceError, UNVERIFIED, STATE_KIND,
                                      CONTINUE_RECORD_PARTIAL)
from Oracle.schema import validate_trace

TOKENS = ["smp_pairing_request_pkt", "smp_pairing_confirm_pkt", "ll_feature_req_pkt"]


def obs(outcome):
    return {"outcome": outcome, "protocol_events": [], "layer_counts": {},
            "observation_window_max_seconds": 2.0, "active_link_frames_received": 1, "raw_frames_received": 1}


def fixture(policy=CONTINUE_RECORD_PARTIAL):
    case = {"kind": "original_state_early", "state_seed_index_1_based": 9}
    plan = {"kind": STATE_KIND, "schema_version": 1, "state_seed_index_1_based": 9, "original_tokens": TOKENS,
            "original_seed_unmodified": {"packet_name": TOKENS[0]}, "policy": {}}
    if policy:
        plan["policy"]["state_probe_policy"] = policy
    steps = [{"token_index": 0, "original_token": TOKENS[0], "driver_send_attempted": True,
              "driver_send_returned": True, "serialized_sha256": "a"*64,
              "observation": obs("peer_pairing_failed_observed")}]
    probe = {"air_delivery": "not_proven", "spec_validation": "not_evaluated",
             "central_address_for_esp32_correlation": "aa:bb:cc:dd:ee:ff",
             "completed_utc": "2026-12-06T01:00:00+00:00",
             "status": "stopped_on_peer_termination_or_pairing_failure",
             "stop_reason": "peer_pairing_failed_observed", "original_tokens": TOKENS,
             "sent_step_count": 1, "unsent_suffix": TOKENS[1:], "steps": steps,
             "stop_on_inconclusive_state": False, "state_probe_policy": CONTINUE_RECORD_PARTIAL}
    ready = {"original_state_index": 9, "original_tokens": TOKENS}
    return case, plan, probe, ready


def project(data):
    case, plan, probe, ready = data
    event = {"case_number": 1, "status": UNVERIFIED, "probe_result_sha256": "b"*64, "readiness": ready}
    return project_probe(case, event, probe, plan, "fixture", "host_only", "c"*64)


def test_supplementary_partial_projects_sent_prefix_only():
    trace = project(fixture())
    assert not validate_trace(trace)
    assert len(trace["steps"]) == 1
    assert "state_path_partial_peer_terminated_unsent_suffix_recorded" in trace["metadata"]["limitations"]


def test_frozen_default_still_rejects_partial():
    with pytest.raises(CampaignEvidenceError):
        project(fixture(policy=None))


def test_uncertain_stop_rejected_under_supplementary():
    data = fixture(); data[2]["status"] = "stopped_on_uncertain_link_state"
    with pytest.raises(CampaignEvidenceError):
        project(data)


def test_probe_must_record_policy():
    data = fixture(); data[2]["state_probe_policy"] = "stop_on_inconclusive"
    with pytest.raises(CampaignEvidenceError):
        project(data)


def test_full_path_unaffected_and_unlabelled():
    data = fixture()
    probe = data[2]
    probe.update(status="all_original_tokens_sent_host_only", stop_reason=None, sent_step_count=3, unsent_suffix=[],
                 steps=[dict(copy.deepcopy(probe["steps"][0]), token_index=i, original_token=t,
                             observation=obs("matching_link_traffic_only_no_definitive_verdict"))
                        for i, t in enumerate(TOKENS)])
    trace = project(data)
    assert len(trace["steps"]) == 3
    assert "state_path_partial_peer_terminated_unsent_suffix_recorded" not in trace["metadata"]["limitations"]
