"""Versioned, conservative BLE LE Secure Connections PAIRING coverage model.

This is a *measurement model*, not a Bluetooth specification oracle and not a
packet transmitter. It uses one COMMON denominator for SC Just Works and SC
Passkey Entry; 20 confirmation rounds are recorded with a counter, not 20
invented protocol-state names. No state is credited from driver.send alone.

Evidence classes:
  strict_host_rx  - host verified a peer response or cryptographic check
  esp32_serial   - identified remote application event from ESP32 monitor

The caller must independently associate evidence with the current connection.
The model does not authenticate user-supplied or serial log text.
"""
from __future__ import annotations
from collections import Counter
from dataclasses import dataclass, field
from typing import Mapping

MODEL_ID = 'LE_SC_pairing_union_v1'
MODES = frozenset({'sc', 'sc_passkey'})

# Fixed, common denominator. Explicitly shared for both modes, including the
# mode-specific branches that are not reachable by the other configuration.
STATES = (
    'disconnected', 'connected', 'pairing_negotiated', 'peer_public_key',
    'justworks_confirm_exchange', 'justworks_confirm_verified',
    'passkey_confirm_exchange', 'passkey_round_verified', 'passkey_20_verified',
    'responder_dhkey_verified', 'link_encrypted', 'phase3_key_distribution',
    'host_complete', 'device_auth_success', 'pairing_failed',
)

BASE_TRANSITIONS = (
    ('disconnected', 'connected'),
    ('connected', 'pairing_negotiated'),
    ('pairing_negotiated', 'peer_public_key'),
    ('peer_public_key', 'justworks_confirm_exchange'),
    ('justworks_confirm_exchange', 'justworks_confirm_verified'),
    ('justworks_confirm_verified', 'responder_dhkey_verified'),
    ('peer_public_key', 'passkey_confirm_exchange'),
    ('passkey_confirm_exchange', 'passkey_round_verified'),
    ('passkey_round_verified', 'passkey_confirm_exchange'),  # rounds 2..20
    ('passkey_round_verified', 'passkey_20_verified'),
    ('passkey_20_verified', 'responder_dhkey_verified'),
    ('responder_dhkey_verified', 'link_encrypted'),
    ('link_encrypted', 'phase3_key_distribution'),
    ('phase3_key_distribution', 'host_complete'),
    ('host_complete', 'device_auth_success'),
)
_FAILURE_ORIGINS = tuple(s for s in STATES if s not in ('disconnected', 'pairing_failed', 'device_auth_success'))
TRANSITIONS = BASE_TRANSITIONS + tuple((s, 'pairing_failed') for s in _FAILURE_ORIGINS)
_STATE_SET, _TRANSITION_SET = frozenset(STATES), frozenset(TRANSITIONS)
assert len(_STATE_SET) == len(STATES) and len(_TRANSITION_SET) == len(TRANSITIONS)

# A state/edge proof must say what was observed, not what the fuzzer tried to
# send. An arbitrary label supplied by a caller is never accepted as evidence.
SOURCES = frozenset({'strict_host_rx', 'esp32_serial'})

# A common union denominator preserves the agreed versioned reference graph,
# but cannot alone be interpreted as a FAIR cross-mode percentage: Just Works
# and Passkey have mutually exclusive branches. Publish mode-reachable and
# shared-core coverage alongside the union counts to avoid this bias.
MODE_STATES = {
    mode: frozenset(s for s in STATES if not (
        (mode == 'sc' and s.startswith('passkey_')) or
        (mode == 'sc_passkey' and s.startswith('justworks_'))))
    for mode in MODES
}
MODE_EDGES = {
    mode: frozenset((a, b) for a, b in TRANSITIONS
                    if a in MODE_STATES[mode] and b in MODE_STATES[mode])
    for mode in MODES
}
SHARED_STATES = MODE_STATES['sc'] & MODE_STATES['sc_passkey']
SHARED_EDGES = MODE_EDGES['sc'] & MODE_EDGES['sc_passkey']



class CoverageEvidenceError(ValueError):
    pass


@dataclass
class CoverageTracker:
    mode: str
    states: set[str] = field(default_factory=set)
    transitions: set[tuple[str, str]] = field(default_factory=set)
    verification_events: list[dict] = field(default_factory=list)
    rounds_verified: int = 0

    def __post_init__(self):
        if self.mode not in MODES:
            raise CoverageEvidenceError('mode must be sc or sc_passkey')

    def credit(self, state: str, *, source: str, artifact: str, observed: bool):
        """Mark only validated peer/target evidence; never a mere TX attempt.

        The model intentionally does not infer previous states or missing edges.
        A separate verifier must establish the observation from the artifact.
        """
        if state not in _STATE_SET or source not in SOURCES or not artifact:
            raise CoverageEvidenceError('Unknown state, evidence source, or missing artifact')
        if type(observed) is not bool or not observed:
            raise CoverageEvidenceError('Unverified/attempted state must not earn coverage')
        if self.mode == 'sc' and state.startswith('passkey_'):
            raise CoverageEvidenceError('Passkey-only state in Just Works trace')
        if self.mode == 'sc_passkey' and state.startswith('justworks_'):
            raise CoverageEvidenceError('Just Works-only state in Passkey trace')
        self.states.add(state)
        self.verification_events.append({'state':state,'source':source,'artifact':artifact})

    def edge(self, before: str, after: str, *, source: str, artifact: str, observed: bool):
        if (before, after) not in MODE_EDGES[self.mode]:
            raise CoverageEvidenceError('Transition outside frozen model or selected pairing mode')
        if before not in self.states or after not in self.states:
            raise CoverageEvidenceError('Endpoints must be independently evidenced before edge credit')
        if source not in SOURCES or not artifact or type(observed) is not bool or not observed:
            raise CoverageEvidenceError('Edge lacks qualifying observation')
        self.transitions.add((before,after))
        self.verification_events.append({'edge':[before,after],'source':source,'artifact':artifact})

    def strict_rounds(self, count: int, *, artifact: str, reviewed: bool):
        if self.mode != 'sc_passkey' or type(count) is not int or not 0 <= count <= 20:
            raise CoverageEvidenceError('Invalid Passkey round count')
        if not artifact or reviewed is not True:
            raise CoverageEvidenceError('Unreviewed round count must not earn credit')
        # No automatically inferred edges: only add diagnostic progress.
        self.rounds_verified = max(self.rounds_verified, count)

    def report(self) -> dict:
        return {'model_id':MODEL_ID,'pairing_mode':self.mode,
                'denominator_states':len(STATES),'denominator_transitions':len(TRANSITIONS),
                'covered_states':len(self.states),'covered_transitions':len(self.transitions),
                'mode_reachable_denominator_states':len(MODE_STATES[self.mode]),
                'mode_reachable_denominator_transitions':len(MODE_EDGES[self.mode]),
                'mode_reachable_state_fraction':len(self.states)/len(MODE_STATES[self.mode]),
                'mode_reachable_transition_fraction':len(self.transitions)/len(MODE_EDGES[self.mode]),
                'shared_core_denominator_states':len(SHARED_STATES),
                'shared_core_denominator_transitions':len(SHARED_EDGES),
                'shared_core_covered_states':len(self.states & SHARED_STATES),
                'shared_core_covered_transitions':len(self.transitions & SHARED_EDGES),
                'shared_core_state_fraction':len(self.states & SHARED_STATES)/len(SHARED_STATES),
                'shared_core_transition_fraction':len(self.transitions & SHARED_EDGES)/len(SHARED_EDGES),
                'state_fraction':len(self.states)/len(STATES),
                'transition_fraction':len(self.transitions)/len(TRANSITIONS),
                'state_ids':sorted(self.states),'transition_ids':[list(e) for e in sorted(self.transitions)],
                'strict_host_verified_passkey_rounds_max':self.rounds_verified,
                'source_policy':'verified_peer_or_device_evidence_only_no_TX_credit',
                'device_identity_independently_authenticated':False,
                'independent_RF_delivery_verified':False,
                'bluetooth_spec_verdict':'NOT_EVALUATED'}


def merge_reports(reports, *, mode):
    """Union within one configuration, same denominators and mode only."""
    if mode not in MODES:
        raise CoverageEvidenceError('Invalid mode')
    states,edges=set(),set()
    for report in reports:
        if report.get('model_id') != MODEL_ID or report.get('pairing_mode') != mode:
            raise CoverageEvidenceError('Cannot merge different model versions or pairing modes')
        one_states=set(report['state_ids'])
        one_edges=set(map(tuple,report['transition_ids']))
        if not one_states <= MODE_STATES[mode] or not one_edges <= MODE_EDGES[mode]:
            raise CoverageEvidenceError('Unknown or wrong-mode states/transitions in report')
        states.update(one_states);edges.update(one_edges)
    return {'model_id':MODEL_ID,'mode':mode,'denominator_states':len(STATES),
            'denominator_transitions':len(TRANSITIONS),'covered_states':len(states),
            'covered_transitions':len(edges),
            'state_ids':sorted(states),'transition_ids':[list(e) for e in sorted(edges)],
            'state_fraction':len(states)/len(STATES),'transition_fraction':len(edges)/len(TRANSITIONS),
            'mode_reachable_denominator_states':len(MODE_STATES[mode]),
            'mode_reachable_denominator_transitions':len(MODE_EDGES[mode]),
            'mode_reachable_state_fraction':len(states)/len(MODE_STATES[mode]),
            'mode_reachable_transition_fraction':len(edges)/len(MODE_EDGES[mode]),
            'shared_core_denominator_states':len(SHARED_STATES),
            'shared_core_denominator_transitions':len(SHARED_EDGES),
            'shared_core_state_fraction':len(states & SHARED_STATES)/len(SHARED_STATES),
            'shared_core_transition_fraction':len(edges & SHARED_EDGES)/len(SHARED_EDGES),
            'scope':'observed_evidence_only_no_RF_proof'}
