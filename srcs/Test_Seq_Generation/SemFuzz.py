# Portable paths: independent of user name and checkout location.
from pathlib import Path as _RootPath
import sys as _root_sys
_root_sys.path.insert(0, str(_RootPath(__file__).resolve().parents[2]))
from project_paths import expand_project_paths


from scapy.compat import cast, raw
from scapy.layers.bluetooth4LE import *
from scapy.layers.bluetooth import *
import time
# from BSFuzz.libs.boofuzz.primitives import *
import logging



import json
# from BSFuzz.srcs.prompt.SemFieldRspPrompt import get_prompt
from BSFuzz.srcs.Send_Packet.Bluetooth_SUL import Bluetooth_SUL
from BSFuzz.srcs.llm_model.ModConf import ModelConfig
from BSFuzz.srcs.prompt.Packet_Description import PacketDescriptionGenerator
from BSFuzz.srcs.Test_Seq_Generation.mutation_execution import (
    validate_field_mutation, append_execution_event
)
from BSFuzz.srcs.Test_Seq_Generation.xml_metadata_selection import select_xml_metadata
from BSFuzz.srcs.Send_Packet.passkey_prefix import PasskeySetupError, replay_passkey_prefix, append_passkey_stage_event
import re


class Fuzz_Session:
    def __init__(self, sul:Bluetooth_SUL, logger_handle = None, config_file = None, block_packet = None, block_packet_truncated = None, block_packet_add = None, output_file_path = None, pairing_type = None, resume_from = 99, passkey_campaign=None):
        # Stage 3.3.8b: explicitly opted-in Passkey campaign is an execution
        # mode of the REAL Fuzz_Session.fuzz() loop. Cases are dispatched to
        # the existing reviewed packet/crypto executors; this constructor must
        # NOT create an LLM, a serial driver, or a legacy Passkey SUL.
        self.passkey_campaign = passkey_campaign
        if passkey_campaign is not None:
            if pairing_type != "sc_passkey" or sul is not None or config_file is not None:
                raise ValueError("Integrated Passkey requires sc_passkey, sul=None, config_file=None")
            if type(passkey_campaign) is not dict:
                raise ValueError("Integrated Passkey requires an explicit validated campaign dict")
            self.sul = None
            self.pairing_type = "sc_passkey"
            self.output_file_path = None  # campaign uses a private evidence directory
            return
        self.sul = sul
        self.resume_from = resume_from
        self.logger = logging.getLogger(logger_handle)
        config_file = config_file
        self.block_packet = block_packet
        self.block_packet_truncated = block_packet_truncated
        self.block_packet_add = block_packet_add
        self.output_file_path = output_file_path

        # 解析config.json
        if config_file != None:
            with open(config_file, "r") as file:
                config = expand_project_paths(json.load(file))
                model_config = ModelConfig(config.get("llm", {}).get("model_provider"))
                model_config.update_config({"model":config.get("llm", {}).get("model"),"temperature":config.get("llm", {}).get("temperature"),})
                self.llm = model_config.get_llm()
                # Default: original merged.xml. Development override: explicit
                # XML path + matching SHA-256; changes neither seed values nor
                # the inherited mutation field-width acceptance rule.
                xml_selection = select_xml_metadata(
                    config.get("semfuzz", {}).get("xml_file_path")
                )
                self.semfuzz_xml_path = xml_selection.path
                self.semfuzz_xml_sha256 = xml_selection.sha256
                self.semfuzz_xml_source = xml_selection.source
                print(
                    f"BSFUZZ_XML_SELECTION source={xml_selection.source} "
                    f"path={xml_selection.path} sha256={xml_selection.sha256}",
                    flush=True,
                )
                # self.semseed_file_path = config.get("semfuzz", {}).get("semseed_file_path")
                # self.semseed_parser = SeedPacketParser(self.semseed_file_path)

                self.field_semseed_file_path = config.get("semfuzz", {}).get("field_seed_file_path").replace("${model_provider}",config.get("llm", {}).get("model_provider"))
                self.inner_field_semseed_file_path = config.get("semfuzz", {}).get("inner_field_seed_file_path").replace("${model_provider}",config.get("llm", {}).get("model_provider"))
                self.state_semseed_file_path = config.get("semfuzz", {}).get("state_seed_file_path").replace("${model_provider}",config.get("llm", {}).get("model_provider"))
       
        # self.base_legency = ["ll_feature_req_pkt","ll_length_req_pkt","ll_version_ind_pkt","smp_pairing_request_pkt","smp_pairing_confirm_pkt","smp_pairing_random_pkt","ll_enc_req_pkt","ll_start_enc_rsp_pkt","smp_encryption_information_pkt","smp_master_identification_pkt","smp_identity_information_pkt","smp_identity_address_information_pkt","ll_pause_enc_req_pkt"] 
        # self.base_sc = ["ll_version_ind_pkt","ll_feature_req_pkt","ll_length_req_pkt","smp_pairing_request_pkt","smp_pairing_public_key_pkt","smp_pairing_random_pkt","smp_pairing_dhkey_check_pkt","ll_enc_req_pkt","ll_start_enc_rsp_pkt","smp_encryption_information_pkt","smp_master_identification_pkt","smp_identity_information_pkt","smp_identity_address_information_pkt","ll_pause_enc_req_pkt"] 

       
        self.base_legency = ["ll_feature_req_pkt","ll_length_req_pkt","ll_version_ind_pkt","smp_pairing_request_pkt","smp_pairing_confirm_pkt","smp_pairing_random_pkt","ll_enc_req_pkt","ll_start_enc_rsp_pkt","smp_encryption_information_pkt","smp_master_identification_pkt","smp_identity_information_pkt","smp_identity_address_information_pkt","ll_pause_enc_req_pkt"] 
        self.base_sc = ["ll_version_ind_pkt","ll_feature_req_pkt","ll_length_req_pkt","smp_pairing_request_pkt",] 
        # BSFuzzer-Extended: LE Secure Connections Passkey Entry (20 confirm/random rounds)
        self.base_sc_passkey = (["ll_version_ind_pkt","ll_feature_req_pkt","ll_length_req_pkt","smp_pairing_request_pkt","smp_pairing_public_key_pkt"]
                                + ["smp_pairing_confirm_pkt","smp_pairing_random_pkt"] * 20
                                + ["smp_pairing_dhkey_check_pkt","ll_enc_req_pkt","ll_start_enc_rsp_pkt","ll_pause_enc_req_pkt"])

        self.pairing_type = pairing_type

        if pairing_type == "legency":
            self.base_path = self.base_legency
        elif pairing_type == "sc":      
            self.base_path = self.base_sc
        elif pairing_type == "sc_passkey":
            self.base_path = self.base_sc_passkey
        else:
            raise ValueError("pairing_type must be legency, sc or sc_passkey")

    def fuzz(self):
        """Run the explicitly selected Passkey campaign or inherited loop.

        For legacy modes, retain per-candidate accounting and existing XML
        width validation; Passkey without an explicit reviewed manifest blocks.
        """
        # The integrated Passkey execution is owned by Fuzz_Session, not an
        # alternate CLI loop. The old Just Works / sc / legency branches below
        # remain byte-for-byte equivalent. No unreviewed fallback to Stage3.1.
        campaign = getattr(self, "passkey_campaign", None)
        if campaign is not None:
            return self._fuzz_integrated_passkey(campaign)
        if self.pairing_type == "sc_passkey":
            raise RuntimeError("sc_passkey requires a validated integrated manifest; legacy mutation loop is blocked")
        log = self.resume_from
        j = 0
        events_path = str(self.output_file_path) + ".execution.jsonl"
        with open(self.field_semseed_file_path, "r") as f:
            json_data = json.load(f)
        for i, mutation_packet in enumerate(self.base_path[::-1]):
            if "ll_" in mutation_packet:
                continue
            end = len(self.base_path) - i - 1
            mutation_packet = mutation_packet.replace("smp_", "")
            for packet_name in json_data.keys():
                if packet_name != mutation_packet:
                    continue
                for mutation in json_data[packet_name]:
                    j += 1
                    mutation_string = ",".join(mutation) if isinstance(mutation, (list, tuple)) and all(isinstance(v, str) for v in mutation) else str(mutation)
                    def record(status, reason, transmission="not_attempted", error=None):
                        return append_execution_event(
                            events_path, candidate_index=j, branch="field",
                            pairing_type=self.pairing_type, pairing_step=end,
                            mutation=mutation, status=status, reason=reason,
                            transmission=transmission, error=error)

                    if j < log:
                        record("excluded_by_resume", "before_resume_index")
                        continue
                    # Validate shape before calling the inherited block matcher.
                    if not (isinstance(mutation, (list, tuple)) and len(mutation) == 4
                            and all(isinstance(v, str) for v in mutation)):
                        record("skipped", "malformed_seed")
                        continue
                    if self.in_block_packet(mutation):
                        record("skipped", "blocked_by_original_configuration")
                        continue

                    # The original generator expects the XML to supply a bit
                    # width. Do NOT invent fallback metadata from Scapy here.
                    try:
                        packet_desc_gen = PacketDescriptionGenerator(self.semfuzz_xml_path)
                        field_bit_length = packet_desc_gen.get_field_bit_length(
                            mutation[1], mutation[2])
                    except Exception as exc:
                        record("failed", "xml_lookup_exception", error=exc)
                        raise
                    preflight = validate_field_mutation(mutation, field_bit_length)
                    if not preflight.ready:
                        record("skipped", preflight.reason)
                        continue

                    transmission = "not_attempted"
                    try:
                        outputs_pre = self.pre(self.base_path[:end])
                        if self.pairing_type == "sc_passkey":
                            append_passkey_stage_event(
                                str(self.output_file_path) + ".passkey_stages.jsonl",
                                candidate_index=j, prefix=self.base_path[:end],
                                progress=getattr(self.sul, "passkey_progress", {}),
                                status="setup_ready_for_mutation")
                        pkt = self.sul.get_packet(packet_name.replace("smp_", ""))
                        pkt.getlayer(mutation[1]).setfieldval(mutation[2], preflight.value_bytes)
                        transmission = "attempted"
                        result = self.sul.packet_send_received_fuzz(pkt)
                        outputs_pre.append(result[1])
                        if self.pairing_type == "sc_passkey":
                            # No unchecked suffix after an intentionally
                            # mutated authentication message. Stage 3.3 will
                            # handle state-aware continuation separately.
                            self.post()
                        elif end == len(self.base_path) - 1:
                            outputs_post = None
                            self.post()
                        else:
                            for pkt_name in self.base_path[end + 1:]:
                                outputs_post = self.sul.step(pkt_name.replace("smp_", ""))
                                outputs_pre.append(outputs_post)
                            self.post()

                        print("--------------base_path------------------")
                        bath_path = ",".join(f"({item.replace('smp_','')})" for item in self.base_path)
                        print(bath_path)
                        print("--------------outputs------------------")
                        outputs = ",".join(f"({item})" for item in outputs_pre)
                        print(outputs)
                        print("--------------mutation------------------")
                        print(mutation_string)
                        print("--------------fuzz_result------------------")
                        print(result[0])

                        # Keep legacy result-file schema intact, as required by
                        # existing validation and oracle adapters.
                        with open(self.output_file_path, "a") as f:
                            json.dump({
                                "base_path": bath_path,
                                "outputs": outputs,
                                "mutation": mutation_string,
                                "fuzz_result": result[0],
                                "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
                                "log": j,
                                "mutation_step": end,
                                "pairing_type": self.pairing_type
                            }, f)
                            f.write("\n")
                        record("executed", "result_recorded", transmission=transmission)
                    except PasskeySetupError as exc:
                        # The target mutation has NOT been sent. This is a
                        # prerequisite failure, not a Bluetooth verdict.
                        record("skipped", f"passkey_setup_{exc.reason}", error=exc)
                        append_passkey_stage_event(
                            str(self.output_file_path) + ".passkey_stages.jsonl",
                            candidate_index=j, prefix=self.base_path[:end],
                            progress=getattr(self.sul, "passkey_progress", {}),
                            status="setup_failed", reason=exc.reason)
                        self.post()
                        continue
                    except KeyboardInterrupt:
                        record("interrupted", "operator_or_timeout_interrupt", transmission=transmission)
                        raise
                    except Exception as exc:
                        # Unknown transport state: abort rather than silently
                        # continuing into a possibly desynchronized BLE link.
                        record("failed", "execution_exception", transmission=transmission, error=exc)
                        raise

        # # structure mutation
        # for i,mutation_packet in enumerate(self.base_path[::-1]):
        #     if "ll_" in mutation_packet:
        #         continue
        #     end = len(self.base_path)-i-1
        #     mutation_packet = mutation_packet.replace("smp_","")
        #     base_truncated = self.in_block_packet_truncated(mutation_packet)
        #     pkt = self.sul.get_packet(mutation_packet)
            
        #     for add_length in range(len(raw(pkt))-base_truncated):
        #         # print(range(len(raw(pkt))-base_truncated))
        #         j += 1
        #         if j < log:
                    
        #             continue
                
        #         outputs_pre = self.pre(self.base_path[:end])
        #         sub_pkt = raw(pkt)[0:base_truncated+add_length]
        #         send_pkt = BTLE(sub_pkt)
        #         mutation_str = f"{mutation_packet} truncated to {base_truncated+add_length} bytes"
        #         result = self.sul.packet_send_received_fuzz(send_pkt)
        #         outputs_pre.append(result[1])
        #         if end == len(self.base_path)-1:
        #             outputs_post = None
        #             self.post()
        #         else:
        #             for pkt_name in self.base_path[end+1:]:
        #                 outputs_post = self.sul.step(pkt_name.replace("smp_",""))
        #                 outputs_pre.append(outputs_post)
        #             self.post()
        #         base_path = ",".join(f"({item.replace('smp_','')})" for item in self.base_path)
        #         outputs= ",".join(f"({item})" for item in outputs_pre)
               
        #         with open(self.output_file_path, 'a') as f:
        #             json.dump({
        #                 "base_path": base_path,
        #                 "outputs": outputs,
        #                 "mutation": mutation_str,
        #                 "fuzz_result": result[0],
        #                 "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
        #                 "log": j
        #             }, f)
        #             f.write("\n")
                  
        # add length mutation
        # for i,mutation_packet in enumerate(self.base_path[::-1]):
        #     end = len(self.base_path)-i-1
        #     mutation_packet = mutation_packet.replace("smp_","")
        #     pkt = self.sul.get_packet(mutation_packet)
        #     for add_length in range(20):
        #         j += 1
        #         if j < log:
        #             continue
        #         if self.in_block_packet_add(mutation_packet):
        #             continue
        #         outputs_pre = self.pre(self.base_path[:end])
        #         send_pkt = pkt / Raw(os.urandom(random.randint(1,88)))
        #         mutation_str = f"{mutation_packet} add to {len(raw(send_pkt))} bytes"
        #         result = self.sul.packet_send_received_fuzz(send_pkt)
        #         outputs_pre.append(result[1])
        #         if end == len(self.base_path)-1:
        #             outputs_post = None
        #             self.post()
        #         else:
        #             for pkt in self.base_path[end+1:]:
        #                 outputs_post = self.sul.step(pkt.replace("smp_",""))
        #                 outputs_pre.append(outputs_post)
        #             self.post()
        #         base_path = ",".join(f"({item.replace('smp_','')})" for item in self.base_path)
        #         outputs= ",".join(f"({item})" for item in outputs_pre)
        #         with open(self.output_file_path, 'a') as f:
        #             json.dump({
        #                 "base_path": base_path,
        #                 "outputs": outputs,
        #                 "mutation": mutation_str,
        #                 "fuzz_result": result[0],
        #                 "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
        #                 "log": j
        #             }, f)
        #             f.write("\n")
                  
        # # inner field mutation
        # with open(self.inner_field_semseed_file_path, "r") as f:
        #     json_data = json.load(f)
        # print("inner_field_semseed_file_path")
        # for i,mutation_packet in enumerate(self.base_path[::-1]):
        #     mutation_packet = mutation_packet.replace("smp_","")
        #     end = len(self.base_path)-i-1
        #     #读取inner_field_semseed_parse.json 获取mutation 
        #     for packet_name in json_data.keys():
        #         if packet_name == mutation_packet:
        #             for mutation in json_data[packet_name]:
        #                 mutations = mutation.values()
        #                 for mutation_fields in mutations:
        #                     for mutation_field in mutation_fields:
        #                         # print(mutation_field)


        #                         pkt = self.sul.get_packet(packet_name.replace("smp_",""))
        #                         packet_desc_gen = PacketDescriptionGenerator(self.semfuzz_xml_path)
        #                         field_bit_length = packet_desc_gen.get_field_bit_length(mutation_field[1], mutation_field[2])
        #                         byte_mutation = bytes.fromhex(mutation_field[3])
        #                         if (int.from_bytes(byte_mutation, byteorder='big') > (2**int(field_bit_length)-1)):
        #                             continue
        #                         pkt.getlayer(mutation_field[1]).setfieldval(mutation_field[2], byte_mutation)
        #                 j += 1
        #                 if j < log:
                                    
        #                     continue       

        #                 outputs_pre = self.pre(self.base_path[:end])
        #                 result = self.sul.packet_send_received_fuzz(pkt)

        #                 outputs_pre.append(result[1])
        #                 if end == len(self.base_path)-1:
        #                     outputs_post = None
        #                     self.post()
        #                 else:
        #                     for pkt_name in self.base_path[end+1:]:
        #                         outputs_post = self.sul.step(pkt_name.replace("smp_",""))
        #                         outputs_pre.append(outputs_post)
        #                     self.post()
        #                 # 写入output_file_path  
        #                 print("--------------base_path------------------")
        #                 bath_path = ",".join(f"({item.replace('smp_','')})" for item in self.base_path)
        #                 print(bath_path)
        #                 print("--------------outputs------------------")
        #                 outputs= ",".join(f"({item})" for item in outputs_pre)
        #                 print(outputs)
                    
        #                 print("--------------mutation------------------")
        #                 mutations_list = list(mutations)
        #                 print(mutations_list)
        #                 mutation_str = ",".join(f"({item})" for item in mutations_list[0])
        #                 print(mutation_str)
                     
        #                 print("--------------fuzz_result------------------")
        #                 print(result[0])

        #                 with open(self.output_file_path, 'a') as f:
        #                     json.dump({
        #                         "base_path": bath_path,
        #                         "outputs": outputs,
        #                         "mutation": mutation_str,
        #                         "fuzz_result": result[0],
        #                         "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
        #                         "log": j
        #                     }, f)
        #                     f.write("\n")
                           
        # State mutation: preserve original sequence execution; add accounting.
        with open(self.state_semseed_file_path, "r") as f:
            json_data = json.load(f)
        packet_name = None
        for seqs in json_data:
            for key, value in seqs.items():
                if key == "packet_name":
                    packet_name = value
                if key == "path":
                    j += 1
                    mutation_path = value.split(",")
                    def record_state(status, reason, transmission="unknown", error=None):
                        return append_execution_event(
                            events_path, candidate_index=j, branch="state",
                            pairing_type=self.pairing_type, pairing_step=None,
                            mutation={"packet_name": packet_name, "path": value},
                            status=status, reason=reason,
                            transmission=transmission, error=error)
                    if j < log:
                        record_state("excluded_by_resume", "before_resume_index", "not_attempted")
                        continue
                    # sc_passkey is dispatched to the explicit integrated
                    # campaign ABOVE, with reviewed early-state paths; legacy
                    # state replay below is only for the inherited pairing modes.
                    try:
                        outputs_pre = self.pre(mutation_path)
                        if "ll_enc_req_pkt" not in mutation_path:
                            mutation_path.extend(self.base_path[6:])
                            for pkt in self.base_path[6:]:
                                outputs_post = self.sul.step(pkt.replace("smp_", ""))
                                outputs_pre.append(outputs_post)
                            self.post()
                        else:
                            outputs_post = None
                            self.post()
                        print("--------------mutations------------------")
                        mutations = ",".join(f"({item.replace('smp_','')})" for item in mutation_path)
                        print(mutations)
                        print("--------------outputs------------------")
                        fuzz_result = ",".join(f"({item})" for item in outputs_pre)
                        print(fuzz_result)
                        print("--------------packet_name------------------")
                        print(packet_name)
                        with open(self.output_file_path, "a") as f:
                            json.dump({
                                "base_path": mutations,
                                "outputs": fuzz_result,
                                "mutation": packet_name,
                                "fuzz_result": None,
                                "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
                                "log": j
                            }, f)
                            f.write("\n")
                        record_state("executed", "result_recorded", "attempted")
                    except KeyboardInterrupt:
                        record_state("interrupted", "operator_or_timeout_interrupt", "unknown")
                        raise
                    except Exception as exc:
                        # We cannot infer which state-step packets were aired.
                        record_state("failed", "execution_exception", "unknown", error=exc)
                        raise

    def _fuzz_integrated_passkey(self, campaign):
        """Real Fuzz_Session Passkey campaign loop, one reviewed seed per iteration.

        Each case uses a fresh child BLE session and the previously verified
        Stage3.2/3.3 cryptographic or state probe. This is intentional: the
        legacy Fuzz_Session owns the schedule/accounting, but NOT the packet
        crypto, oracle, or RF device. No implicit authenticated-state mapping,
        continuation, random generation, or specification/coverage claims.
        """
        from datetime import datetime, timezone
        import hashlib
        import os
        from pathlib import Path
        import time as clock
        from scripts import run_stage338_integrated as api

        required = {'manifest', 'manifest_path', 'manifest_sha', 'plan_dir',
                    'checked', 'stage_timeout', 'observe_seconds'}
        if type(campaign) is not dict or not required <= set(campaign):
            raise ValueError('Integrated Passkey campaign context incomplete: STOP before BLE')
        manifest = campaign['manifest']
        if type(manifest) is not dict or type(manifest.get('cases')) is not list:
            raise ValueError('Integrated Passkey manifest invalid: STOP before BLE')
        path, fresh, digest = api.load_manifest(campaign['manifest_path'])
        if digest != campaign['manifest_sha'] or fresh != manifest:
            raise ValueError('Manifest changed since preflight: STOP before BLE')
        checked = api.preflight_manifest(manifest, campaign['plan_dir'])
        if checked != campaign['checked']:
            raise ValueError('Preflight changed since initial approval: STOP before BLE')
        # Defensive environment verification even if invoked directly without
        # the main CLI. SUL creation occurs only in the subprocess probe.
        expected = {'BSFUZZ_PAIRING_TYPE': 'sc_passkey', 'BSFUZZ_PACKET_LAYER': '6',
                    'BSFUZZ_AUTO_DISCOVER': '1', 'BSFUZZ_TARGET_NAME': 'ESP_BLE_SECURITY'}
        for key, value in expected.items():
            if os.environ.get(key) != value:
                raise ValueError(f'{key} must equal {value}; STOP before BLE')
        # No user-provided HOME override from the manifest: every result stored
        # under its own timestamped private development directory.
        os.umask(0o077)
        output = Path.home() / 'bsfuzzer_verification' / (
            'stage338b_fuzz_loop_' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ'))
        output.mkdir(parents=True, exist_ok=False, mode=0o700)
        sha = lambda p: hashlib.sha256(Path(p).read_bytes()).hexdigest()
        plan_dir = Path(campaign['plan_dir']).resolve()
        snapshot = {
            'kind': 'stage338b_original_Fuzz_Session_fuzz_passkey_campaign',
            'schema_version': 1, 'entrypoint': 'srcs/ble_fuzzing.py',
            'dispatcher': 'Fuzz_Session.fuzz',
            'manifest_sha256': digest, 'manifest': manifest,
            'manifest_path': str(path), 'plan_dir': str(plan_dir),
            'plan_sha256': sha(plan_dir/'summary.json'),
            'xml_path': os.environ.get('BSFUZZ_XML_PATH'),
            'xml_sha256': os.environ.get('BSFUZZ_XML_SHA256'),
            'source_sha256': {
                str(p): sha(api.ROOT / p) for p in (
                    'srcs/ble_fuzzing.py', 'srcs/Test_Seq_Generation/SemFuzz.py',
                    'scripts/run_stage338_integrated.py')},
            'preflight': checked,
            'stage339_evidence_mode':campaign.get('evidence_mode','manual'),
            'stage339_unattended':bool(campaign.get('unattended',False)),
            'execution_model': 'Fuzz_Session_loop_selects_exact_manifest_cases; child_probes_own_fresh_BLE_connections',
            'policies': {'seed_mutation': 'EXACT_ORIGINAL', 'no_crypto_repair': True,
                         'continuation': 'EXPLICIT_TARGET_ONLY',
                         'auth_state_mutation': 'NOT_IMPLEMENTED',
                         'state_coverage': 'NOT_COMPUTED',
                         'LL_header_mutation': 'NOT_IMPLEMENTED',
                         'spec_verdict': 'NOT_EVALUATED',
                         'RF_delivery': 'NOT_PROVEN',
                         'LLM_oracle': 'NOT_INVOKED',
                         'final_stochastic_campaign': 'NOT_ENABLED',
                         'Just_Works': 'UNCHANGED'}}
        (output/'manifest_snapshot.json').write_text(json.dumps(snapshot,indent=2)+'\n')
        print('FUZZ_SESSION_LOOP=ACTIVE',flush=True)
        print('FUZZ_SESSION_CLASS=Fuzz_Session',flush=True)
        print('CAMPAIGN_DIR='+str(output),flush=True)
        summary = {'kind': snapshot['kind'], 'manifest_sha256': digest,
                   'total_requested': len(manifest['cases']), 'cases_started': 0,
                   'cases_host_pass': 0, 'cases_device_identity_correlated': 0,
                   'not_started': len(manifest['cases']), 'stopped': False,
                   'stop_reason': None, 'coverage': 'NOT_COMPUTED',
                   'spec_verdict': 'NOT_EVALUATED', 'air_delivery': 'NOT_PROVEN',
                   'fuzz_session_invoked': True}
        def write_summary():
            summary['completed_utc'] = datetime.now(timezone.utc).isoformat()
            (output/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
            print('CAMPAIGN_SUMMARY='+str(output/'summary.json'),flush=True)
        # Stage339: explicit evidence policy; normal/manual regression unchanged.
        evidence_mode=campaign.get('evidence_mode','manual')
        if evidence_mode not in ('manual','host_only','serial_file'):
            raise ValueError('Unreviewed evidence mode before BLE')
        serial_path=campaign.get('device_events_file')
        if evidence_mode=='serial_file':
            from scripts.stage339_esp32_evidence import beginning, matching_event
            beginning(serial_path)  # verified file, no silent fallback
        elif serial_path is not None:
            raise ValueError('Unused device evidence file supplied')
        summary['stage339_evidence_mode']=evidence_mode
        summary['cases_host_pass_identity_unverified']=0
        # The host-to-device evidence is still operator pasted; its source is
        # explicitly identified. A controller cleanup is NOT pairing success.
        ask = campaign.get('response_input', input)
        child = campaign.get('child_runner', api._run_case)
        with (output/'events.jsonl').open('w',encoding='utf-8') as log:
            for position, selected in enumerate(manifest['cases'],1):
                event = {'case_number': position, 'selected_case': selected,
                         'kind': selected['kind'], 'status': 'started',
                         'started_utc': datetime.now(timezone.utc).isoformat(),
                         'device_verdict': 'NOT_EVALUATED',
                         'air_delivery': 'NOT_PROVEN',
                         'coverage': 'NOT_COMPUTED'}
                summary['cases_started'] += 1
                summary['not_started'] -= 1
                api._write_event(log,event)
                try:
                    device_offset=beginning(serial_path) if evidence_mode=='serial_file' else None
                    # Re-check plan and original seed before EACH driver action,
                    # never reconstruct or substitute mutated cryptographic bytes.
                    selection = api.preflight_manifest({'schema_version': 2,
                        'cases': [selected]},plan_dir)
                    event['readiness'] = selection[0]
                    command = api.command_for(selected, plan_dir=plan_dir,
                            stage_timeout=campaign['stage_timeout'],
                            observe_seconds=campaign['observe_seconds'])
                    command = ['timeout','--foreground','--signal=INT','--kill-after=15s','240s'] + command
                    started = clock.monotonic()
                    exit_code, result_path = child(command,output/f'case_{position:03d}_PRIVATE.log')
                    event.update({'probe_exit_code': exit_code,
                                  'probe_duration_ms': round((clock.monotonic()-started)*1000,3),
                                  'probe_result_path': str(result_path)})
                    if exit_code != 0:
                        raise api.IntegrationError(f'Probe exited {exit_code}; stop before next case')
                    if selected['kind'] == 'original_state_early':
                        host = api.review_state_run(result_path.parent)
                    elif selected.get('continuation') == 'one_original_identity_address':
                        host = api.review_phase3_followup(result_path.parent)
                    else:
                        review = api.reviewer.inspect(plan_dir)
                        _, seeds = api.original_fields()
                        chosen, catalog = api.selected_field(selected,verified=review,seeds=seeds)
                        host = api.verify_saved_run(chosen,result_path.parent,catalog=catalog)
                    if host.get('host_mechanism') != 'PASS':
                        raise api.IntegrationError('Host evidence review failed')
                    summary['cases_host_pass'] += 1
                    event.update({'status':'host_pass_device_evidence_pending',
                                  'host_review':host,
                                  'probe_result_sha256':sha(result_path)})
                    api._write_event(log,event)
                    # A multi-hour campaign must never pause for operator-pasted
                    # evidence. Missing serial evidence stays UNKNOWN rather than
                    # being converted into a pass/fail or Bluetooth spec verdict.
                    if evidence_mode=='host_only':
                        event.update({'status':'host_pass_identity_unverified',
                                      'device_identity_evidence':None,
                                      'device_observation':'EXTERNAL_DEVICE_LOG_PENDING'})
                        summary['cases_host_pass_identity_unverified']+=1
                        api._write_event(log,event)
                        print(f'GATE: CASE {position} HOST PASS; DEVICE EVIDENCE NOT VERIFIED',flush=True)
                        continue
                    if evidence_mode=='serial_file':
                        trace=json.loads(result_path.read_text())
                        central=trace.get('central_address_for_esp32_correlation')
                        evidence=matching_event(serial_path,device_offset,central)
                        if evidence is None:
                            event.update({'status':'host_pass_identity_unverified',
                                          'device_identity_evidence':None,
                                          'device_observation':'NO_SAME_CASE_MATCH_IN_SERIAL_LOG'})
                            summary['cases_host_pass_identity_unverified']+=1
                            api._write_event(log,event)
                            print(f'GATE: CASE {position} HOST PASS; NO CORRELATED SERIAL EVIDENCE',flush=True)
                            continue
                        verified=api.review_one(selected,result_path,evidence,plan_dir=plan_dir)
                        event.update({'status':'host_pass_esp32_identity_correlated',
                                      'device_identity_evidence':evidence,'review':verified})
                        summary['cases_device_identity_correlated']+=1
                        api._write_event(log,event)
                        print(f'GATE: CASE {position} HOST PASS + SERIAL FILE IDENTITY CORRELATED',flush=True)
                        continue
                    print(f'CASE {position} HOST PASS; paste one actual ESP32 monitor event from THIS attempt.',flush=True)
                    print('For early state sequences, controller cleanup may be the only available event.',flush=True)
                    line = ask('ESP32 event line (not passkey; blank STOP): ')
                    if not line.strip():
                        raise api.IntegrationError('No ESP32 log evidence supplied')
                    evidence = api.parse_esp32_event_line(line)
                    verified = api.review_one(selected,result_path,evidence,plan_dir=plan_dir)
                    event.update({'status':'host_pass_esp32_identity_correlated',
                                  'device_identity_evidence':evidence,'review':verified})
                    summary['cases_device_identity_correlated'] += 1
                    api._write_event(log,event)
                    print(f'GATE: CASE {position} HOST PASS + ESP32 IDENTITY CORRELATED; NO SPEC VERDICT',flush=True)
                    if evidence['event_kind'] == 'controller_cleanup_only':
                        print('NOTE: controller cleanup ≠ GATT connected, accepted mutation, or authenticated state.',flush=True)
                except (Exception,KeyboardInterrupt) as exc:
                    event.update({'status':'STOP',
                                  'failure_reason':type(exc).__name__+': '+str(exc)})
                    api._write_event(log,event)
                    summary['stopped'] = True
                    summary['stop_reason'] = event['failure_reason']
                    write_summary()
                    print('GATE: STOP; remaining cases NOT RUN: '+event['failure_reason'],flush=True)
                    return 2
        write_summary()
        if evidence_mode!='manual':
            print('GATE: FUZZ_SESSION_CAMPAIGN_HOST_CHECKS_PASSED; DEVICE EVIDENCE MAY BE UNVERIFIED',flush=True)
        else:
            print('GATE: FUZZ_SESSION_CAMPAIGN_HOST_AND_ESP32_IDENTITY_CHECKS_PASSED',flush=True)
        print('No authenticated state coverage, RF delivery, specification compliance or vulnerability claim.',flush=True)
        return 0

    def fuzz_connect(self):
        # 写入output_file_path
        #从后往前 fuzz
        # field mutation
        self.base_path = ["scan_req","connect_req"]
        log = 0
        j = 0
        with open(self.field_semseed_file_path, 'r') as f:
            json_data = json.load(f)
        for i,mutation_packet in enumerate(self.base_path[::-1]):
            end = len(self.base_path)-i-1
           
            #读取field_semseed_parse.json 获取mutation 的依赖
            #json_data 获取每一个packet_name 的依赖
            for packet_name in json_data.keys():
             
                if packet_name == mutation_packet:
                    for mutation in json_data[packet_name]:
                        j += 1
                        if j < log:
                            continue
                            
                        if self.in_block_packet(mutation) :
                            continue
                        for i in range(2):
                        # 获取 megred xml中field_bit_length

                                # print("in block packet")
                                
                            
                            pkt = self.sul.get_packet(packet_name.replace("smp_",""))
                            packet_desc_gen = PacketDescriptionGenerator(self.semfuzz_xml_path)
                            field_bit_length = packet_desc_gen.get_field_bit_length(mutation[1], mutation[2])
                            byte_mutation = bytes.fromhex(mutation[3])
                            if (int.from_bytes(byte_mutation, byteorder='big') > (2**int(field_bit_length)-1)):
                                continue
                            outputs_pre = self.pre(self.base_path[:end])
                            print(mutation)
                            pkt.getlayer(mutation[1]).setfieldval(mutation[2], byte_mutation)
                            result = self.sul.packet_send_received_fuzz(pkt)
                            # length = len(result)
                            # print(length)
                            outputs_pre.append(result[1])
                            if end == len(self.base_path)-1:
                                outputs_post = None
                                self.post()
                            else:
                                for pkt in self.base_path[end+1:]:
                                    outputs_post = self.sul.step(pkt.replace("smp_",""))
                                    outputs_pre.append(outputs_post)
                                self.post()
                            
                            # 写入output_file_path
                        print("--------------base_path------------------")
                        bath_path = ",".join(f"({item.replace('smp_','')})" for item in self.base_path)
                        print(bath_path)
                        print("--------------outputs------------------")
                        outputs= ",".join(f"({item})" for item in outputs_pre)
                        print(outputs)
                    
                        print("--------------mutation------------------")
                        mutation_str = ",".join(mutation)
                        print(mutation_str)
                        print("--------------fuzz_result------------------")
                        print(result[0])
                        
                     
        
                        with open(self.output_file_path, 'a') as f:
                            json.dump({
                                "base_path": bath_path,
                                "outputs": outputs,
                                "mutation": mutation_str,
                                "fuzz_result": result[0],
                                "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
                                "log": j,
                                "mutation_step": end,
                                "pairing_type": self.pairing_type
                            }, f)
                            f.write("\n")
                            





                        # result = self.analyze_mutation_result(packet_name, mutation[2], mutation[3], fuzz_result)
                        # print(result)
        # structure mutation
        for i,mutation_packet in enumerate(self.base_path[::-1]):
            end = len(self.base_path)-i-1
            mutation_packet = mutation_packet.replace("smp_","")
            base_truncated = self.in_block_packet_truncated(mutation_packet)
            pkt = self.sul.get_packet(mutation_packet)
            
            for add_length in range(len(raw(pkt))-base_truncated):
                j += 1
                if j < log:
                    continue

                for i in range(2):
              
                    
                    outputs_pre = self.pre(self.base_path[:end])
                    sub_pkt = raw(pkt)[0:base_truncated+add_length]
                    send_pkt = BTLE(sub_pkt)
                    mutation_str = f"{mutation_packet} truncated to {base_truncated+add_length} bytes"
                    result = self.sul.packet_send_received_fuzz(send_pkt)
                    outputs_pre.append(result[1])
                    if end == len(self.base_path)-1:
                        outputs_post = None
                        self.post()
                    else:
                        for pkt_name in self.base_path[end+1:]:
                            outputs_post = self.sul.step(pkt_name.replace("smp_",""))
                            outputs_pre.append(outputs_post)
                        self.post()
                base_path = ",".join(f"({item.replace('smp_','')})" for item in self.base_path)
                outputs= ",".join(f"({item})" for item in outputs_pre)
               
                with open(self.output_file_path, 'a') as f:
                    json.dump({
                        "base_path": base_path,
                        "outputs": outputs,
                        "mutation": mutation_str,
                        "fuzz_result": result[0],
                        "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
                        "log": j
                    }, f)
                    f.write("\n")
                        
                    

    # def analyze_mutation_result(self,packet_name, field_name, mutated_value, response_desc):
    #     packet_desc_gen = PacketDescriptionGenerator(self.semfuzz_xml_path)
    #     field_desc = packet_desc_gen.get_field_description(packet_name, field_name)
    #     self.prompt = get_prompt(FIELD_DESC=field_desc, MUTATED_VALUE=mutated_value, RESPONSE_PACKET_DESC=response_desc)
    #     result = self.llm.invoke(prompt=self.prompt)
    #     return result.content
    
    def extract_judgment(result):

        try:
            # 使用正则表达式匹配 <Judgment> 标签中的内容
            judgment_match = re.search(r'<Judgment>(.*?)</Judgment>', result, re.DOTALL)
            if judgment_match:
                judgment = judgment_match.group(1).strip()
                return judgment
            return None
        except Exception as e:
            print(f"提取判断结果失败: {str(e)}")
            return None

   

    def pre(self, path):
        if self.pairing_type == "sc_passkey":
            return replay_passkey_prefix(self.sul, path, self.base_sc_passkey)
        self.sul.pre()
        outputs_list = []
        if len(path) != 0:
            for pkt in path:
                
                outputs = self.sul.step(pkt.replace("smp_",""))
                outputs_list.append(outputs)
        return outputs_list
    def post(self):
        self.sul.post()

    def in_block_packet(self,pkt):
        # print(pkt)
        # print(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())+"-------------block_packet-------------------")
        # print(self.block_packet)
        
        #先检查是否和block_packet中的packet_name 相同,如果都不同返回False，如果相同，检查是否和block_packet中的packet_layer 相同，如果相同，检查是否和block_packet中的field_name 相同，如果相同，返回True
        for block_pkt in self.block_packet:

            # print(block_pkt)
            if block_pkt["packet_name"] == pkt[0].replace("smp_",""):
                if block_pkt["packet_layer"] == pkt[1]:
                    if block_pkt["field_name"] == pkt[2]:
                            print(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())+"-------------block_packet-------------------")
                            return True
        return False
    
    def in_block_packet_truncated(self,pkt):
        base_truncated = 7
        for block_pkt in self.block_packet_truncated:
            if block_pkt["packet_name"] == pkt:
                if block_pkt["packet_layer"] == "BTLE_DATA":
                    print(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())+"-------------BTLE_DATA_truncated-------------------")
                    base_truncated = 9
                elif block_pkt["packet_layer"] == "BTLE_CTRL":
                    print(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())+"-------------BTLE_CTRL_truncated-------------------")
                    base_truncated = 13
                elif block_pkt["packet_layer"] == "33":
                    print(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())+"-------------33_truncated-------------------")
                    base_truncated = 33
                return base_truncated
        return base_truncated
    

    def in_block_packet_add(self,pkt):
        for block_pkt in self.block_packet_add:
            if block_pkt["packet_name"] == pkt:
                return True
        return False


if __name__ == "__main__":

    semfuzz = Fuzz_Session()
    print(semfuzz.in_block_packet_truncated(("ll_start_enc_rsp_pkt","BTLE_DATA")))