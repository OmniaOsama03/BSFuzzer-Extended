"""Integration of the combined ruleset with the unchanged Stage 4.3 adapter.

All campaign artifacts in these tests are fixtures, not hardware experiments.
"""
from pathlib import Path

import pytest
from Oracle.adapters.campaign import CampaignEvidenceError
from Oracle.adapters.campaign_validation import validate_campaign
from test_stage43_campaign_oracle import campaign_folder, replace_probe, record, results

ROOT = Path(__file__).resolve().parents[2]
OLD = ROOT / 'rules/round2/proposed'
NEW = ROOT / 'rules/round3/proposed'


@pytest.mark.parametrize('reason',[6,0])
def test_full_draft_set_does_not_change_old_campaign_verdicts(campaign_folder,reason):
    folder=replace_probe(campaign_folder,[record(bytes([5,reason]),legacy=0)],legacy_reason=reason)
    old=validate_campaign(folder,OLD,diagnostic=True)
    new=validate_campaign(folder,NEW,diagnostic=True)
    assert new['rule_count']==102 and new['contract_count']==19
    assert old['contract_sha256']==new['contract_sha256']
    old_results,new_results=results(old),results(new)
    assert all(new_results[rid]==row for rid,row in old_results.items())
    added=set(new_results)-set(old_results)
    assert len(added)==26
    assert all(new_results[rid]['verdict']=='INCONCLUSIVE' for rid in added)
    assert all('no reviewed evidence contract' in new_results[rid]['reason'] for rid in added)
    assert new['cases'][0]['trace_sha256']==old['cases'][0]['trace_sha256']
    assert new['final_experiment_ready'] is False


def test_combined_draft_set_cannot_be_used_as_approved(campaign_folder):
    folder=replace_probe(campaign_folder,[record(b'\x05\x06',legacy=0)])
    with pytest.raises(CampaignEvidenceError,match='approval gate'):
        validate_campaign(folder,NEW)
