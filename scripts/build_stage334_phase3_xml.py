#!/usr/bin/env python3
"""Build an EXPLICIT, non-overwriting Stage-3.3.4 XML candidate for IRK only.

The Stage 2 metadata candidate supplements Phase 1/2 layers, but it does not
include SM_Identity_Information. This script copies the reviewed Stage 2 file
and appends ONE verified 128-bit IRK layer from two agreeing repository XMLs.
It never edits merged.xml, the Stage 2 candidate, or semfuzz config; use the
output only after reviewing its provenance and hash.
"""
from __future__ import annotations
import argparse
import copy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]
LAYERS_EXPECTED=('BTLE_DATA','L2CAP_Hdr','SM_Pairing_Request',
                 'SM_Public_Key','SM_Confirm','SM_Random','SM_DHKey_Check')
IRK_LAYER='SM_Identity_Information'


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def get_single(root,name):
    nodes=root.findall(f".//packet[@name='{name}']")
    if len(nodes)!=1:
        raise ValueError(f'Expected exactly one {name} packet definition; found {len(nodes)}')
    return nodes[0]


def irk_fields(node):
    fields=[(f.get('name'),(f.findtext('field_bit_length') or '').strip())
            for f in node.findall('.//field')]
    if fields!=[('irk','128')]:
        raise ValueError('IRK reference must contain exactly one 128-bit irk field')
    return fields


def build(*, base_xml, out_dir):
    base_xml=Path(base_xml).expanduser().resolve()
    out_dir=Path(out_dir).expanduser().resolve()
    if not base_xml.is_file():
        raise FileNotFoundError('Stage 2 candidate does not exist: '+str(base_xml))
    if out_dir==ROOT or ROOT in out_dir.parents:
        raise ValueError('Output must not reside inside the repository')
    if out_dir.exists():
        raise FileExistsError('Refuse output directory overwrite: '+str(out_dir))
    backup=ROOT/'data/sem_seed/merged copy.xml'
    independent=ROOT/'data/sem_seed/smp_layer.xml'
    original=ROOT/'data/sem_seed/merged.xml'
    if not all(p.is_file() for p in (backup,independent,original)):
        raise FileNotFoundError('Missing historical metadata reference')
    base_root=ET.parse(base_xml).getroot()
    orig_root=ET.parse(original).getroot()
    ref_root=ET.parse(backup).getroot()
    other_root=ET.parse(independent).getroot()
    for name in LAYERS_EXPECTED:
        if not base_root.findall(f".//packet[@name='{name}']"):
            raise ValueError("Stage 2 XML missing required packet layer: "+name)
    if base_root.findall(f".//packet[@name='{IRK_LAYER}']"):
        raise ValueError('Input already contains the Phase 3 IRK layer; cannot append twice')
    # Compare existing nodes semantically; ElementTree.indent() changes only
    # formatting whitespace and should not be mistaken for a field edit.
    def normalized(node):
        clone=copy.deepcopy(node)
        for element in clone.iter():
            if element.text is not None and not element.text.strip():
                element.text=None
            if element.tail is not None and not element.tail.strip():
                element.tail=None
        return ET.tostring(clone,encoding='unicode')
    # Do not silently replace ANY field in the original XML, even unrelated.
    for packet in orig_root.findall('.//packet'):
        name=packet.get('name')
        expected=normalized(packet)
        base_nodes=base_root.findall(f".//packet[@name='{name}']")
        if not any(normalized(n)==expected for n in base_nodes):
            raise ValueError('Stage 2 candidate changed an existing merged.xml packet: '+str(name))
    reference=get_single(ref_root,IRK_LAYER)
    peer=get_single(other_root,IRK_LAYER)
    irk_fields(reference)
    if irk_fields(peer)!=irk_fields(reference):
        raise ValueError('Independent metadata disagrees about IRK field width')
    base_sha=sha(base_xml)
    base_root.append(copy.deepcopy(reference))
    out_dir.mkdir(parents=True,exist_ok=False,mode=0o700)
    out_file=out_dir/'merged_stage334_phase3_candidate.xml'
    tree=ET.ElementTree(base_root)
    ET.indent(tree,space='  ')
    tree.write(out_file,encoding='utf-8',xml_declaration=True)
    report={
        'kind':'stage334_irk_only_xml_candidate_requires_explicit_selection',
        'created_utc':datetime.now(timezone.utc).isoformat(),
        'original_xml':str(original),'original_sha256':sha(original),
        'stage2_base_xml':str(base_xml),'stage2_base_sha256':base_sha,
        'reference_metadata_xml':str(backup),'reference_sha256':sha(backup),
        'independent_metadata_xml':str(independent),'independent_sha256':sha(independent),
        'new_packet_layer':IRK_LAYER,'new_field':'irk','new_field_width_bits':128,
        'all_prior_stage2_metadata_preserved_semantically':True,
        'all_original_merged_xml_packet_nodes_preserved':True,
        'candidate_xml':str(out_file),'candidate_sha256':sha(out_file),
        'review_before_use':True,
        'note':'Adds metadata only. Not proof of packet construction, BLE compliance, RF delivery or a fault.',
    }
    (out_dir/'phase3_xml_provenance.json').write_text(json.dumps(report,indent=2)+'\n')
    print('PHASE 3 IRK METADATA CANDIDATE CREATED; ORIGINALS UNMODIFIED')
    print('CANDIDATE_XML='+str(out_file))
    print('SHA256='+report['candidate_sha256'])
    print('PROVENANCE='+str(out_dir/'phase3_xml_provenance.json'))
    return out_file


def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--stage2-xml',type=Path,required=True,
                    help='Existing reviewed Stage 2 merged_augmented_candidate.xml')
    ap.add_argument('--out',type=Path,required=True,
                    help='New, nonexisting directory outside repository')
    a=ap.parse_args(argv)
    build(base_xml=a.stage2_xml,out_dir=a.out)

if __name__=='__main__':main()
