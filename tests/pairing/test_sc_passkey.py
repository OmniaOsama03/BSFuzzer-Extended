"""Synthetic tests: LE Secure Connections Passkey Entry in the SM crypto class (milestone 3).

The responder below is a test-side simulation written directly from the spec formulas
(Vol 3 Part H 2.3.5.6.3 and Table 2.1: Cbi = f4(PKbx, PKax, Nbi, rbi), Z = 0x80 | bit),
using big-endian (MSB-first) values throughout. It shares the f4 primitive from kdf.py, so
these tests check BSFuzzer's protocol wiring and byte order -- NOT the f4 primitive itself
(that needs the spec's Appendix D sample data, which is not in this repository).

The passkey bit order (least-significant bit first) is an assumption shared by both sides
here; it must still be confirmed on real hardware.
"""

import os

import pytest

key = pytest.importorskip("BSFuzz.libs.ble_decrypter.utils.key",
                          reason="needs pycryptodome (pip install pycryptodome)")
kdf = pytest.importorskip("BSFuzz.libs.ble_decrypter.utils.kdf")

ROUNDS = 20


class SimulatedResponder(object):
    """Device B from Figure 2.4, in MSB-first values."""

    def __init__(self, passkey):
        self.passkey = passkey
        self.keys = kdf.ecc_generate_key(curve="P-256")
        self.pkx = self.keys["public_key_x"]
        self.nb = None
        self.rejected_at = None

    def bit(self, i):
        return (self.passkey >> i) & 1

    def confirm(self, i, pkax):
        self.nb = os.urandom(16)
        return kdf.bt_crypto_f4(self.pkx, pkax, self.nb, bytes([0x80 | self.bit(i)]))

    def check_initiator(self, i, pkax, cai, nai):
        ok = cai == kdf.bt_crypto_f4(pkax, self.pkx, nai, bytes([0x80 | self.bit(i)]))
        if not ok and self.rejected_at is None:
            self.rejected_at = i
        return ok


class StubLLEnc(object):
    """Stands in for LL_ENC, which BSFuzzer always passes to SM; records the LTK."""

    def __init__(self):
        self.ltk = None

    def set_ltk(self, ltk):
        self.ltk = ltk


def make_sm(passkey_inputs):
    """An SM in initiator role with Passkey Entry enabled and a scripted passkey source."""
    sm = key.SM(ll_enc=StubLLEnc())
    sm.initiate_security_manager_for_connection("11:22:33:44:55:66", 1, "e8:31:cd:73:f8:e2", 0, 1)
    inputs = iter(passkey_inputs)
    calls = []

    def provider():
        calls.append(1)
        return next(inputs)

    sm.enable_passkey_entry(provider)
    sm.ecckey_dict = kdf.ecc_generate_key(curve="P-256")
    return sm, calls


def run_rounds(sm, responder):
    """Drive the 20 rounds exactly as BLE_SMP_HANDLE does, with on-air byte order."""
    sm.device_public_key_x = responder.pkx[::-1]               # stored as received on air
    responder_ok = []
    for i in range(ROUNDS):
        sm.calculate_secure_confirm_value()                    # A: new Nai, Cai
        cbi = responder.confirm(i, sm.ecckey_dict["public_key_x"])
        sm.peer_confirm = cbi[::-1]                            # A receives Cbi (on air)
        nai = sm.mrnd[::-1]                                    # A sends Nai (on air -> MSB)
        responder_ok.append(responder.check_initiator(i, sm.ecckey_dict["public_key_x"],
                                                      sm.confirm[::-1], nai))
        sm.set_srnd_property(responder.nb[::-1])               # A receives Nbi (on air)
        sm.check_peer_confirm()                                # as in BLE_SMP receive 0x04
        sm.passkey_round += 1
    return responder_ok


def test_correct_passkey_all_20_rounds_verify_on_both_sides():
    sm, calls = make_sm(["123456"])
    responder = SimulatedResponder(123456)
    responder_ok = run_rounds(sm, responder)
    assert responder_ok == [True] * ROUNDS
    assert sm.peer_confirm_ok == [True] * ROUNDS
    assert sm.passkey_round == ROUNDS
    assert len(calls) == 1                                     # asked once per pairing


def test_wrong_passkey_detected_at_first_differing_bit():
    typed, shown = 123456, 123456 ^ (1 << 5)                   # differ only in bit 5
    sm, _ = make_sm([str(typed)])
    responder = SimulatedResponder(shown)
    responder_ok = run_rounds(sm, responder)
    assert responder.rejected_at == 5
    assert responder_ok[:5] == [True] * 5 and responder_ok[5] is False
    assert sm.peer_confirm_ok[5] is False


def test_confirm_is_sent_in_on_air_order_and_changes_every_round():
    sm, _ = make_sm(["1"])
    sm.device_public_key_x = SimulatedResponder(1).pkx[::-1]
    sm.calculate_secure_confirm_value()
    first = sm.confirm
    assert first is not None and first == sm.confirm_value[::-1]
    sm.passkey_round += 1
    sm.calculate_secure_confirm_value()
    assert sm.confirm != first                                  # fresh Nai each round


def test_passkey_sets_r_for_dhkey_check():
    sm, _ = make_sm(["131313"])
    assert sm.get_passkey() == 131313
    # spec example (2.2.8): 131313 -> 0x...0002 00f1 as a 128-bit integer
    assert sm.r == bytes.fromhex("000000000000000000000000000200f1")


def test_dhkey_check_uses_the_passkey():
    our_keys = kdf.ecc_generate_key(curve="P-256")
    peer_keys = kdf.ecc_generate_key(curve="P-256")

    def ea_for(passkey):
        # identical keys, nonces and addresses; only the passkey differs
        sm, _ = make_sm([str(passkey)])
        sm.ecckey_dict = our_keys
        sm.device_public_key_x = peer_keys["public_key_x"][::-1]
        sm.device_public_key_y = peer_keys["public_key_y"][::-1]
        sm.set_mrnd_property(b"\x01" * 16)
        sm.set_srnd_property(b"\x02" * 16)
        sm.preq = bytes.fromhex("0102002d100f0f")
        sm.get_passkey()
        return sm.calculate_DHKey_Check(), sm.ltk

    (ea1, ltk1), (ea1_again, _) = ea_for(111111), ea_for(111111)
    (ea2, ltk2) = ea_for(222222)
    assert ea1 == ea1_again                    # deterministic for fixed inputs
    assert ea1 != ea2                          # Ea depends on r = passkey (f6)
    assert ltk1 == ltk2                        # the LTK (f5) does not depend on the passkey


@pytest.mark.parametrize("inputs,expected,calls", [
    (["123456"], 123456, 1),
    (["000042"], 42, 1),
    (["abc", "1000000", "-1", " 999999 "], 999999, 4),
])
def test_passkey_input_validation(inputs, expected, calls):
    sm, called = make_sm(inputs)
    assert sm.get_passkey() == expected
    assert sm.get_passkey() == expected                        # not asked again
    assert len(called) == calls


def test_passkey_bit_order_is_lsb_first():
    sm, _ = make_sm(["10"])                                    # 0b1010
    assert [sm.passkey_bit(i) for i in range(4)] == [0, 1, 0, 1]


def test_just_works_branch_unchanged():
    sm = key.SM(ll_enc=StubLLEnc())
    sm.initiate_security_manager_for_connection("11:22:33:44:55:66", 1, "e8:31:cd:73:f8:e2", 0, 1)
    assert sm.security_authentication == "Just Works"
    sm.ecckey_dict = kdf.ecc_generate_key(curve="P-256")
    sm.device_public_key_x = os.urandom(32)
    value = sm.calculate_secure_confirm_value()
    # identical to the original code: f4(PKax, device_x as stored, mrnd as stored, 0x00)
    assert value == kdf.bt_crypto_f4(sm.ecckey_dict["public_key_x"], sm.device_public_key_x,
                                     sm.mrnd, b"\x00")
    assert sm.confirm is None                                  # Just Works never set it
    assert sm.passkey is None and sm.r == bytes(16)            # r untouched


@pytest.mark.skip(reason="Bluetooth Core v5.0 Vol 3 Part H Appendix D sample data is not in "
                         "this repository (data/Core_v5.0_SMP.pdf covers pages 2290-2356 only, "
                         "SMP.txt stops at section 3). Add the appendix to enable f4/f5/f6 "
                         "known-answer tests; values must not be typed from memory.")
def test_f4_f5_f6_against_spec_sample_data():
    pass
