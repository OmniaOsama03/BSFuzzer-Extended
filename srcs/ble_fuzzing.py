# Portable paths: independent of user name and checkout location.
from pathlib import Path as _RootPath
import sys as _root_sys
_root_sys.path.insert(0, str(_RootPath(__file__).resolve().parents[1]))
from project_paths import project_path

# Stage 3.3.8: route explicit Passkey campaigns through BSFuzzer's MAIN entrypoint
# before any legacy Bluetooth driver or LLM is instantiated. The inherited
# Just Works path remains unchanged. Stage 3.3.8b --live reaches the REAL
# Fuzz_Session.fuzz() through the reviewed campaign runner (no new BLE stack).
if '--passkey-integrated' in _root_sys.argv[1:]:
    if _root_sys.argv[1:].count('--passkey-integrated') != 1:
        raise SystemExit('STOP: exactly one --passkey-integrated flag required')
    from scripts.run_stage338_integrated import main as _run_passkey_integrated
    raise SystemExit(_run_passkey_integrated([
        arg for arg in _root_sys.argv[1:] if arg != '--passkey-integrated'
    ]))

import resource
import os
import sys
import signal
import time

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+"/../")
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+"/libs/")
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+"/libs/boofuzz/")



from BSFuzz.srcs.Send_Packet.Bluetooth_SUL import Bluetooth_SUL
from BSFuzz.libs.driver.NRF52_dongle import NRF52Dongle
from BSFuzz.srcs.Log_Config.logger_config import *
from BSFuzz.srcs.Test_Seq_Generation.SemFuzz import Fuzz_Session
from scapy.layers.bluetooth4LE import *
from scapy.layers.bluetooth import *
from BSFuzz.srcs.Config_File.Esp32 import config
from BSFuzz.srcs.Send_Packet.AutoDiscovery import discover_target

rsrc = resource.RLIMIT_DATA
soft, hard = resource.getrlimit(rsrc)
resource.setrlimit(rsrc, (1024 * 1024 * 1024 * 12, hard))


# 获取log配置
Layers = {0:"adv_pkts", 1:"ll_pkts", 2:"l2cap_pkts", 3:"smp_pkts", 4:"att_pkts",5:"test_legency_pkts",6:"test_sc_pkts"}

advertiser_address = config.device["advertiser_address"]
iat = config.device["iat"]
rat = config.device["rat"]
role = config.device["role"]
rx_len = config.device["rx_len"]
tx_len = config.device["tx_len"]
test_layer = Layers[config.device["packet_layer"]]
config_file = config.device["config_file"]
logger_handle = config_file.split('/')[-1].split('.')[0]
logger = configure_logger( logger_handle, config.device["log_path"],logging.DEBUG)

return_handle_layer = [Layers[i] for i in config.device["return_handle_layer"]]
send_handle_layer = [Layers[i] for i in config.device["send_handle_layer"]]
port_name = config.device["port_name"]
logs_pcap = config.device["logs_pcap"]
pairing_type = config.device["pairing_type"]
pcap_filename = config.fuzz["fuzz_pcap_filename"]
key_path = config.device["key_path"]
block_packet=config.fuzz["block_packet"]
block_packet_truncated=config.fuzz["block_packet_truncated"]
block_packet_add=config.fuzz["block_packet_add"]
output_file_path = config.fuzz["output_file_path"]
fuzz_config_path = project_path("config/semfuzz_config.json")


# Fail closed instead of quietly executing the obsolete Stage 3.1 Passkey
# field-only loop. This is a deliberate change to the default sc_passkey
# entrypoint, NOT a change to original Just Works/LE SC behavior.
if pairing_type == 'sc_passkey':
    raise SystemExit('STOP: legacy Passkey prefix fuzz loop is incomplete. '
                     'Use python srcs/ble_fuzzing.py --passkey-integrated '
                     '--plan/--live --manifest ... --plan-dir ... --max-cases N')

# Use one serial connection for discovery and subsequent fuzzing.
driver = NRF52Dongle(port_name=port_name, logs_pcap=logs_pcap, pcap_filename=pcap_filename)


def refresh_target(previous_address, previous_rat):
    return discover_target(
        driver, target_name=config.device["target_name"],
        previous_address=previous_address, previous_rat=previous_rat,
        iat=iat, service_uuid=config.device["target_service_uuid16"],
        timeout=config.device["discovery_timeout"])


if config.device["auto_discover"]:
    try:
        advertiser_address, rat = refresh_target(advertiser_address, rat)
    except Exception:
        driver.close()
        raise
    config.device["advertiser_address"] = advertiser_address
    config.device["rat"] = rat

ble_sul = Bluetooth_SUL(
    driver, advertiser_address, iat, rat, role, rx_len, tx_len,
    logger_handle, key_path, test_layer, config_file,
    return_handle_layer=return_handle_layer,
    send_handle_layer=send_handle_layer,
    passkey_entry=(pairing_type == "sc_passkey"),
    auto_discover_fn=(refresh_target if config.device["auto_discover"] else None),
    refresh_interval=config.device["refresh_interval"])


ble_sul.data_processing()
signal.signal(signal.SIGTSTP, ble_sul.handle_sigtstp)
logger.info(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())+"start fuzzing")
fuzz_session = Fuzz_Session(sul=ble_sul,logger_handle=logger_handle,config_file=fuzz_config_path,block_packet=block_packet,block_packet_truncated=block_packet_truncated,block_packet_add=block_packet_add,output_file_path=output_file_path,pairing_type=pairing_type, resume_from=config.fuzz["resume_from"])

fuzz_session.fuzz()
# fuzz_session.fuzz_connect()



    

