#!/usr/bin/env python3
"""Read-only Stage 3.3.7 encrypted IRK+Identity Address mechanism verifier.

Not a compliance result. No BLE, XML changes, repair or transmission.
Separate independent ESP32 evidence is required for address correlation;
matching identities does not prove decryption or application acceptance.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT=Path(__file__).resolve().parents[1]

class ReviewError(ValueError):pass

def need(condition, reason):
    if not condition:raise ReviewError(reason)


def review(run_dir, *, esp32_address=None):
    run_dir=Path(run_dir).expanduser().resolve()
    plan=json.loads((run_dir/'plan.json').read_text())
    result=json.loads((run_dir/'probe_result.json').read_text())
    hashes=plan.get('sources_sha256')
    need(isinstance(hashes,dict) and len(hashes)>=10,
         'missing_source_file_hashes_in_original_run')
    need('srcs/Send_Packet/passkey_phase3_followup.py' in hashes,
         'followup_source_hash_missing')
    for rel,expected_hash in hashes.items():
        candidate=(ROOT/rel).resolve()
        need(ROOT.resolve() in candidate.parents and candidate.is_file(),
             'source_file_missing_or_outside_checkout: '+str(rel))
        need(hashlib.sha256(candidate.read_bytes()).hexdigest()==expected_hash,
             'source_file_changed_since_run: '+str(rel))
    need(plan.get('kind')=='stage334_explicit_one_original_smp_field_development_probe',
         'unrecognized_run_kind')
    need(plan.get('target')=='phase3_identity_irk','not_irK_original_mutation')
    # Stage3.3.4's plan schema stores the original SEED VALUE, not its index.
    # Compare exact bytes against the frozen catalog entry instead of inventing
    # a missing index property and rejecting a legitimate execution.
    need(plan.get('policy',{}).get('phase3_followup_address_enabled') is True,
         'followup_was_not_approved_in_original_plan')
    need(plan.get('original_mutation',[])[:3] == [
       'identity_information_pkt','SM_Identity_Information','irk'],
       'original_irk_seed_labels_mismatch')
    from run_stage335_validation import review_original_indices
    expected=review_original_indices()['phase3_irk']['original_seed']
    need(plan.get('original_mutation')==expected,'original_irk_seed_value_changed')
    xml=plan.get('xml',{})
    need(xml.get('selection')=='explicit_development_override','xml_was_not_explicitly_selected')
    xml_path=Path(str(xml.get('path','')))
    need(xml_path.is_file() and hashlib.sha256(xml_path.read_bytes()).hexdigest()==xml.get('sha256'),
         'xml_missing_or_changed')
    need(result.get('prefix_verified_rounds')==20,'not_all_twenty_rounds_verified')
    need(result.get('responder_dhkey_verified') is True,'dhkey_not_verified')
    need(result.get('encryption_verified') is True,'link_encryption_not_verified')
    need(result.get('status')=='phase3_mutation_and_address_sent_host_only',
         'phase3_two_message_probe_not_completed')
    inj=result.get('mutation_evidence',{})
    need(inj.get('payload_verified') is True,'mutated_IRK_payload_not_verified')
    need(inj.get('mutated_irk_sha256') == hashlib.sha256(bytes.fromhex(expected[3])).hexdigest(),
         'mutated_irk_does_not_match_original_seed')
    need(inj.get('encrypted_frame_constructed') is True,'mutated_IRK_encryption_missing')
    need(inj.get('driver_send_returned') is True,'mutated_IRK_driver_send_incomplete')
    need(inj.get('mutation_transmission')=='attempted','mutated_IRK_send_not_attempted')
    follow=result.get('phase3_identity_address_followup_evidence',{})
    need(follow.get('expected_initiator_distribution') == [
        'SM_Identity_Information','SM_Identity_Address_Information'],
         'unreviewed_phase3_key_distribution')
    need(follow.get('transmission')=='attempted' and
         follow.get('driver_send_returned') is True and
         follow.get('encrypted_once') is True and
         follow.get('further_distribution_sent') is False,
         'original_identity_address_followup_not_verified')
    for key in ('encrypted_frame_sha256','reference_smp_sha256'):
        need(bool(re.fullmatch('[0-9a-f]{64}',str(follow.get(key,'')))),
             'missing_identity_address_'+key)
    need(result.get('continuation')=='one_unmutated_encrypted_identity_address_after_mutated_irk',
         'unexpected_later_suffix')
    need(result.get('reference_phase3_host_complete') is False and
         result.get('device_authentication_verified') is False,
         'incorrect_reference_pairing_success_claim')
    host=result.get('central_address_for_esp32_correlation')
    need(isinstance(host,str) and bool(re.fullmatch('[0-9a-fA-F:]{17}',host)),
         'missing_host_address')
    if esp32_address is None:
        match='PENDING_EXTERNAL_LOG'
    else:
        need(bool(re.fullmatch(r'[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}',esp32_address)),
             'malformed_external_ESP32_address')
        need(host.lower()==esp32_address.lower(),'external_ESP32_address_mismatch')
        match='MATCH'
    return {'case':'phase3_irk_with_one_reference_identity_address',
            'host_mechanism':'PASS','device_address_correlation':match,
            'host_central_address':host,'run_dir':str(run_dir),
            'mutated_IRK_driver_send_returned':True,
            'original_encrypted_address_driver_send_returned':True,
            'decoded_mutated_IRK_at_ESP32':'NOT_PROVEN',
            'device_spec_verdict':'NOT_EVALUATED','on_air_delivery':'NOT_PROVEN',
            'note':'One original negotiated key-distribution suffix sent; host success is not device acceptance.'}


def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--run-dir',type=Path,required=True)
    ap.add_argument('--esp32-address')
    args=ap.parse_args(argv)
    try:result=review(args.run_dir,esp32_address=args.esp32_address)
    except (OSError,ValueError,KeyError,TypeError) as exc:
        print('GATE: STOP: '+str(exc))
        return 2
    print(json.dumps(result,indent=2))
    print('GATE: HOST PASS'+(' + ADDRESS MATCH' if args.esp32_address else '; ADDRESS PENDING'))
    print('NO Bluetooth spec verdict, no proof of decoded IRK, no radio operations.')
    return 0 if args.esp32_address else 3

if __name__=='__main__':sys.exit(main())
