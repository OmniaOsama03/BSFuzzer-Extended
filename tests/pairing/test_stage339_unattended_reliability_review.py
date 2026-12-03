import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from scripts.review_stage339_unattended import review
from scripts.review_stage339_reliability import aggregate

class TestUnattendedEvidence(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=Path(t.name)
    def mock_run(self,folder,mode='host_only',device=False,stopped=False):
        root=self.root/folder;root.mkdir()
        case={'kind':'confirm','seed_index_1_based':85,'round_1_based':20}
        mf=root/'manifest.json';mf.write_text(json.dumps({'schema_version':2,'cases':[case]}))
        digest=hashlib.sha256(mf.read_bytes()).hexdigest()
        (root/'manifest_snapshot.json').write_text(json.dumps({
           'kind':'stage338b_original_Fuzz_Session_fuzz_passkey_campaign','dispatcher':'Fuzz_Session.fuzz',
           'stage339_unattended':True,'stage339_evidence_mode':mode,'manifest_path':str(mf),
           'manifest_sha256':digest,'manifest':json.loads(mf.read_text())}))
        probe=root/'probe_result.json';probe.write_text(json.dumps({'central_address_for_esp32_correlation':'aa:bb:cc:dd:ee:ff'}))
        sh=hashlib.sha256(probe.read_bytes()).hexdigest()
        a={'case_number':1,'selected_case':case}
        start={**a,'status':'started'}
        pending={**a,'status':'host_pass_device_evidence_pending','host_review':{'host_mechanism':'PASS'},
           'probe_result_path':str(probe),'probe_result_sha256':sh}
        identity=({'device_observed_central_address':'aa:bb:cc:dd:ee:ff',
                    'device_log_verified_by':'append_only_external_serial_file_operator_configured'} if device else None)
        final={**pending,'status':'host_pass_esp32_identity_correlated' if device else 'host_pass_identity_unverified',
                'device_identity_evidence':identity}
        events=[start, pending,final] if not stopped else [start,{**a,'status':'STOP'}]
        (root/'events.jsonl').write_text('\n'.join(json.dumps(x) for x in events)+'\n')
        (root/'summary.json').write_text(json.dumps({
          'manifest_sha256':digest,'total_requested':1,'fuzz_session_invoked':True,
          'stage339_evidence_mode':mode,'cases_started':1,'cases_host_pass':int(not stopped),
          'cases_device_identity_correlated':int(device and not stopped),
          'cases_host_pass_identity_unverified':int(not device and not stopped),
          'not_started':0,'stopped':stopped,'stop_reason':'synthetic STOP' if stopped else None}))
        return root,probe,mf
    def test_host_only_complete_remains_unverified(self):
        r,_,_=self.mock_run('one');a=review(r)
        self.assertEqual(a['gate'],'HOST_PASS_DEVICE_IDENTITY_PARTIAL_OR_UNKNOWN')
        self.assertEqual(a['identity_unverified'],1);self.assertFalse(a['final_comparative_coverage_valid'])
    def test_serial_event_accounting(self):
        r,_,_=self.mock_run('one',mode='serial_file',device=True)
        self.assertEqual(review(r)['gate'],'HOST_AND_DEVICE_IDENTITY_PASS')
    def test_modified_probe_rejected(self):
        r,p,_=self.mock_run('one');p.write_text(p.read_text()+' ')
        with self.assertRaisesRegex(ValueError,'SHA256'):review(r)
    def test_modified_manifest_rejected(self):
        r,_,m=self.mock_run('one');m.write_text(m.read_text()+' ')
        with self.assertRaisesRegex(ValueError,'manifest modified'):review(r)
    def test_manual_mode_rejected(self):
        r,_,_=self.mock_run('one',mode='manual')
        with self.assertRaisesRegex(ValueError,'Not an unattended'):review(r)
    def test_stopped_run_not_misreported(self):
        r,_,_=self.mock_run('one',stopped=True)
        self.assertEqual(review(r)['gate'],'STOPPED_WITH_RECORDED_FAILURE')
    def test_repetition_never_called_long_campaign(self):
        dirs=[self.mock_run('run'+str(i))[0] for i in range(3)]
        a=aggregate(dirs)
        self.assertEqual(a['host_pass'],3)
        self.assertFalse(a['final_long_campaign_reliability_proven'])
        self.assertLess(a['host_pass_wilson95'][0],0.5)
    def test_repetition_duplicate_runs_rejected(self):
        r,_,_=self.mock_run('one')
        with self.assertRaisesRegex(ValueError,'different run'):aggregate([r,r,r])
    def test_repetition_failure_visible(self):
        dirs=[self.mock_run('run1')[0],self.mock_run('run2')[0],self.mock_run('run3',stopped=True)[0]]
        self.assertEqual(aggregate(dirs)['gate'],'STOP_INCOMPLETE_OR_FAILED')
    def test_repetition_mixed_mode_rejected(self):
        dirs=[self.mock_run('run1')[0],self.mock_run('run2',mode='serial_file')[0],self.mock_run('run3')[0]]
        with self.assertRaisesRegex(ValueError,'Do not combine'):aggregate(dirs)
if __name__=='__main__':unittest.main()
