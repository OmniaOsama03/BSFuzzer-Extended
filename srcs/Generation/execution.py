"""Stage 5.3: development-only, generator-neutral execution records.

No BLE hardware imports. No response/specification verdicts. The actual legacy
Fuzz_Session is called by the CLI; this module verifies its inputs/observations.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import json
import re
import time

from . import candidates as c

PLAN_FORMAT = 'stage53-plan-1'
RUN_FORMAT = 'stage53-run-1'
MAX_CASES = 24
MAX_JOURNAL_EVENTS = 20000
MAX_SERIAL_BYTES = 2_000_000
MAC = re.compile(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\Z')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def utc():
    return datetime.now(timezone.utc).isoformat()


def read_json(path):
    return c.strict_json(Path(path).read_text(encoding='utf-8'))


def read_rows(path):
    text = Path(path).read_text(encoding='utf-8')
    if text:
        require(text.endswith('\n'), 'incomplete JSONL: ' + str(path))
    rows = [c.strict_json(line) for line in text.splitlines()]
    require(all(type(row) is dict for row in rows), 'non-object JSONL row')
    return rows


def write_json(path, value):
    with Path(path).open('x', encoding='utf-8', newline='\n') as f:
        json.dump(value, f, ensure_ascii=True, allow_nan=False, indent=2)
        f.write('\n')


def write_rows(path, rows):
    with Path(path).open('x', encoding='utf-8', newline='\n') as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=True, allow_nan=False) + '\n')


def identities(row):
    """Keep representation hash; add definition and executable-action hashes.

    Hex case is not a different byte. A state target label changes the stated
    objective, but not the ordered legacy sequence sent by the executor.
    Neither identity asserts identical physical execution or DUT behavior.
    """
    require(row['status'] == 'static_eligible', 'identity requires eligible candidate')
    require(c.preview_legacy([row])['included_candidate_ids'] == [row['candidate_id']],
            'candidate integrity failed')
    payload = dict(row['payload'])
    if row['branch'] == 'field':
        payload['value_hex'] = bytes.fromhex(payload['value_hex']).hex()
        action = {'prefix': list(c.BASE_PATH[:-1]), 'replacement': payload}
    else:
        action = {'steps': payload['steps']}
    return {'exact_case_sha256': row['case_sha256'],
            'normalized_definition_sha256': c.digest({'pairing': row['pairing'],
                                                        'branch': row['branch'], 'payload': payload}),
            'execution_actions_sha256': c.digest({'pairing': row['pairing'],
                                                   'branch': row['branch'], 'actions': action})}


def select(rows_by_generator, generators, field_count, state_count):
    """Small fixed smoke, NOT a final random schedule or equal-generation study.

    First eligible occurrences in source order, all field cases then all state
    cases, fixed generator order. No deduplication, oracle or verdict screening.
    """
    require(type(field_count) is int and type(state_count) is int and
            0 <= field_count <= 4 and 0 <= state_count <= 4 and field_count + state_count > 0,
            'smoke counts must be 0..4 per branch, at least one')
    require(generators and list(generators) == [g for g in c.GENERATORS if g in generators] and
            len(generators) == len(set(generators)), 'invalid generator order')
    require(set(rows_by_generator) == set(generators), 'generator inventory mismatch')
    selected = []
    for branch, count in [('field', field_count), ('state', state_count)]:
        for generator in generators:
            eligible = [r for r in rows_by_generator[generator]
                        if r['branch'] == branch and r['status'] == 'static_eligible']
            require(len(eligible) >= count, f'{generator}/{branch}: fewer than {count} eligible candidates')
            for row in eligible[:count]:
                selected.append({'number': len(selected) + 1, 'candidate': row, **identities(row)})
    require(0 < len(selected) <= MAX_CASES, 'invalid smoke size')
    return selected


def legacy_inputs(row):
    converted = c.preview_legacy([row])
    require(converted['included_candidate_ids'] == [row['candidate_id']], 'candidate is not eligible')
    return converted['field_preview'], converted['state_preview']


def expected_steps(row):
    return list(c.BASE_PATH) if row['branch'] == 'field' else list(row['payload']['steps'])


def expected_names(row):
    return [x.removeprefix('smp_') for x in expected_steps(row)]


def field_check(row, before, after):
    """Check all six serialized request payload bytes, not Scapy attribute types."""
    require(row['branch'] == 'field' and type(before) is bytes and type(after) is bytes and
            len(before) == len(after) == 6, 'expected six serialized request bytes')
    position = c.FIELDS.index(row['payload']['field'])
    value = bytes.fromhex(row['payload']['value_hex'])
    require(after == before[:position] + value + before[position+1:],
            'serialized field mutation differs from proposal or changes another field')
    return {'field': row['payload']['field'], 'before_hex': before.hex(), 'after_hex': after.hex(),
            'replacement_hex': value.hex(), 'changed': before != after}


class Journal:
    """Append-only, flushed diagnostic events; no raw crypto material retained.

    A process kill can leave a partial final line. The parent never treats that
    as a completed case. Timestamps are within this case's worker process.
    """
    def __init__(self, path):
        self.path = Path(path)
        self.stream = self.path.open('x', encoding='utf-8', newline='\n')
        self.start = time.monotonic_ns()
        self.count = 0

    def add(self, kind, **data):
        require(self.count < MAX_JOURNAL_EVENTS, 'journal limit reached; stop case')
        item = {'ordinal': self.count + 1, 'elapsed_ns': time.monotonic_ns() - self.start,
                'event': kind, **data}
        self.stream.write(json.dumps(item, ensure_ascii=True, allow_nan=False) + '\n')
        self.stream.flush()
        self.count += 1

    def close(self):
        self.stream.close()


class ObservedSession:
    """Instance-local observation of the actual legacy Fuzz_Session and SUL.

    The original methods receive the original inputs and return their original
    outputs. We stop on demonstrable instrumentation/mutation mismatches,
    explicit transport/termination or unexpected encryption, not on silence.
    Driver invocation is not serial-write success, LL ACK, or RF delivery.
    """
    def __init__(self, row, sul, driver, journal, *, packet_name, request_bytes, frame):
        self.row, self.sul, self.driver, self.journal = row, sul, driver, journal
        self.packet_name, self.request_bytes, self.frame = packet_name, request_bytes, frame
        self.names = expected_names(row)
        self.phase = 'initial'
        self.step_index = 0
        self.active_name = None
        self.active_tx = 0
        self.before = None
        self.mutation = None
        self.pre_seen = False
        self.post_seen = False
        self.previous_output = None

    def plaintext(self):
        pc = self.sul.packet_construction
        return pc.encrypted is False and pc.ll_enc.ll_encryption is False

    def install(self):
        """Only this disposable child process is instrumented."""
        sul, driver, j = self.sul, self.driver, self.journal
        original_pre, original_post = sul.pre, sul.post
        original_step, original_get = sul.step, sul.get_packet
        original_fuzz_send, original_send = sul.packet_send_received_fuzz, driver.raw_send
        original_receive = driver.raw_receive

        def pre(*args, **kwargs):
            require(not self.pre_seen and self.phase == 'initial', 'unexpected second setup')
            self.phase = 'setup'
            self.pre_seen = True
            j.add('setup_started')
            try:
                result = original_pre(*args, **kwargs)
            finally:
                # Even a failed setup may have made a connection attempt.
                central = getattr(sul, 'master_address', None)
                aa = getattr(sul, 'access_address', None)
                j.add('connection_context', central=central, access_address=aa)
            require(self.plaintext(), 'unexpected encrypted setup')
            self.phase = 'between_steps'
            j.add('setup_returned')
            return result

        def begin_step(name, kind):
            require(self.phase == 'between_steps' and self.step_index < len(self.names) and
                    self.names[self.step_index] == name, 'legacy step order differs from candidate')
            require(self.plaintext(), 'unexpected encryption before early step')
            require(self.previous_output not in ('error', 'exit') and
                    'll_terminate_ind_pkt' not in (self.previous_output or '').split(','),
                    'prior step reported termination or transport error')
            self.phase = kind
            self.active_name, self.active_tx = name, 0
            j.add('step_started', index=self.step_index, name=name, phase=kind)

        def end_step(output, result=None):
            require(type(output) is str, 'legacy response not a string')
            require(self.active_tx == 1, 'expected exactly one host driver invocation for early step')
            j.add('step_returned', index=self.step_index, name=self.active_name,
                  phase=self.phase, output=output, fuzz_result=result)
            self.previous_output = output
            self.step_index += 1
            self.phase = 'between_steps'
            self.active_name = None
            # Do not let an explicit transport error become a completed trace.
            require(output not in ('error', 'exit'), 'legacy transport error')

        def step(name):
            require(self.row['branch'] == 'state' or self.step_index < len(self.names)-1,
                    'field target must use the inherited mutation path')
            begin_step(name, 'sequence_step' if self.row['branch'] == 'state' else 'field_prefix')
            output = original_step(name)
            end_step(output)
            return output

        def get_packet(name):
            pkt = original_get(name)
            if self.row['branch'] == 'field':
                require(self.phase == 'between_steps' and self.step_index == len(self.names)-1 and
                        name == c.FIELD_PACKET and self.before is None, 'unexpected field target lookup')
                self.before = self.request_bytes(pkt)
                require(len(self.before) == 6, 'unexpected request payload width')
                j.add('field_original', payload_hex=self.before.hex())
            return pkt

        def fuzz_send(pkt, *args, **kwargs):
            require(self.row['branch'] == 'field' and self.before is not None,
                    'unexpected mutation send')
            self.mutation = field_check(self.row, self.before, self.request_bytes(pkt))
            j.add('field_constructed', **self.mutation)
            begin_step(c.FIELD_PACKET, 'field_target')
            result = original_fuzz_send(pkt, *args, **kwargs)
            require(isinstance(result, (tuple, list)) and len(result) == 2 and type(result[0]) is str,
                    'unexpected inherited field response format')
            end_step(result[1], result[0])
            return result

        def link_frame(data):
            data = bytes(data)
            aa = getattr(sul, 'access_address', None)
            if len(data) < 4 or int.from_bytes(data[:4], 'little') != aa:
                return None
            return self.frame(data, self.plaintext())

        def raw_send(data, *args, **kwargs):
            # The inherited driver passes the actual serialized bytes here,
            # after packet construction/handling. Setup/cleanup are separate.
            if self.phase in ('sequence_step', 'field_prefix', 'field_target'):
                require(self.active_tx == 0, 'multiple host sends in a single early step')
                require(self.plaintext() and self.packet_name(bytes(data)) == self.active_name,
                        'serialized packet differs from requested logical step')
                observation = link_frame(data)
                require(observation is not None, 'serialized packet has wrong access address')
                if self.phase == 'field_target':
                    # Complete plaintext L2CAP SMP Request; frame() retains only
                    # the safe six feature bytes plus opcode and L2CAP header.
                    safe = observation.get('safe_body')
                    require(observation.get('kind') == 'smp' and observation.get('code') == 1 and
                            isinstance(safe, str) and bytes.fromhex(safe)[5:].hex() == self.mutation['after_hex'],
                            'actual serialized target does not match constructed mutation')
                j.add('driver_send_invoked', phase=self.phase, index=self.step_index,
                      name=self.active_name, frame=observation)
                self.active_tx += 1
                result = original_send(data, *args, **kwargs)
                j.add('driver_send_returned', phase=self.phase, index=self.step_index)
                return result
            if self.phase in ('setup', 'cleanup'):
                observation = link_frame(data)
                if observation is not None:
                    j.add('setup_or_cleanup_send', phase=self.phase, frame=observation)
            return original_send(data, *args, **kwargs)

        def raw_receive(*args, **kwargs):
            data = original_receive(*args, **kwargs)
            if data and self.phase in ('setup', 'sequence_step', 'field_prefix', 'field_target', 'cleanup'):
                try:
                    observation = link_frame(data)
                except ValueError:
                    j.add('unparsed_link_rx', phase=self.phase, index=self.step_index,
                          frame_sha256=hashlib.sha256(bytes(data)).hexdigest())
                else:
                    if observation is not None:
                        j.add('host_rx', phase=self.phase, index=self.step_index, frame=observation,
                              driver_event_counter=getattr(driver, 'event_counter', None))
            return data

        def post(*args, **kwargs):
            require(not self.post_seen and self.step_index == len(self.names) and self.phase == 'between_steps',
                    'legacy cleanup before all requested steps returned')
            self.post_seen = True
            self.phase = 'cleanup'
            j.add('cleanup_started')
            result = original_post(*args, **kwargs)
            self.phase = 'finished'
            j.add('cleanup_returned')
            return result

        sul.pre, sul.post, sul.step, sul.get_packet = pre, post, step, get_packet
        sul.packet_send_received_fuzz = fuzz_send
        driver.raw_send, driver.raw_receive = raw_send, raw_receive


def inspect_journal(row, events):
    """Conservative positive facts from a (possibly incomplete) journal.

    The caller determines whether the file was complete and integrity-checked.
    An incomplete case can still have positive host-attempt observations.
    """
    names = expected_names(row)
    attempts, returned, outputs, contexts, fields = [], [], [], [], []
    starts, send_returns = [], []
    phase_by_index = {}
    allowed = {'worker_entered', 'target_discovered', 'setup_started', 'connection_context',
               'setup_returned', 'field_original', 'field_constructed', 'step_started',
               'driver_send_invoked', 'driver_send_returned', 'step_returned', 'host_rx',
               'unparsed_link_rx', 'setup_or_cleanup_send', 'cleanup_started',
               'cleanup_returned', 'worker_fuzz_returned', 'driver_closed'}
    originals = []
    lifecycle = []
    prior_ns = -1
    for number, event in enumerate(events, 1):
        require(event.get('ordinal') == number and type(event.get('elapsed_ns')) is int and
                event['elapsed_ns'] >= max(0, prior_ns), 'invalid journal order/time')
        prior_ns = event['elapsed_ns']
        kind = event['event']
        require(kind in allowed, 'unknown journal event')
        if kind in ('worker_entered', 'target_discovered', 'setup_started', 'connection_context',
                    'setup_returned', 'cleanup_started', 'cleanup_returned', 'worker_fuzz_returned', 'driver_closed'):
            lifecycle.append(kind)
        if kind == 'connection_context':
            contexts.append(event)
        elif kind == 'field_original':
            require(row['branch'] == 'field' and not originals and len(returned) == len(names)-1,
                    'unexpected original field observation')
            originals.append(event['payload_hex'])
        elif kind == 'field_constructed':
            require(not fields and originals == [event['before_hex']], 'missing or mismatched original field observation')
            before, after = bytes.fromhex(event['before_hex']), bytes.fromhex(event['after_hex'])
            checked = field_check(row, before, after)
            require(all(event[k] == v for k, v in checked.items()), 'field journal mismatch')
            fields.append(checked)
        elif kind == 'step_started':
            i = event['index']
            require('setup_returned' in lifecycle and 'cleanup_started' not in lifecycle, 'step outside setup/cleanup boundary')
            require(type(i) is int and i == len(starts) == len(returned) and 0 <= i < len(names) and
                    event['name'] == names[i], 'invalid started step order')
            phase = 'sequence_step' if row['branch'] == 'state' else ('field_target' if i == len(names)-1 else 'field_prefix')
            require(event['phase'] == phase, 'wrong step phase')
            phase_by_index[i] = phase
            starts.append(i)
        elif kind in ('driver_send_invoked', 'driver_send_returned', 'step_returned'):
            i = event['index']
            require(type(i) is int and i in phase_by_index and event['phase'] == phase_by_index[i] and
                    i == len(returned), 'journal event not in active step')
            if kind == 'driver_send_invoked':
                require(event['name'] == names[i] and i not in attempts, 'invalid send invocation')
                require(isinstance(event.get('frame'), dict), 'missing host frame')
                if event['phase'] == 'field_target':
                    require(len(fields) == 1 and event['frame'].get('kind') == 'smp' and
                            event['frame'].get('code') == 1 and
                            bytes.fromhex(event['frame']['safe_body'])[5:].hex() == fields[0]['after_hex'],
                            'field send evidence mismatch')
                attempts.append(i)
            elif kind == 'driver_send_returned':
                require(i in attempts and i not in send_returns, 'send returned without invocation')
                send_returns.append(i)
            else:
                require(i in send_returns and event['name'] == names[i] and type(event['output']) is str,
                        'step returned without driver return')
                returned.append(i)
                outputs.append(event)
    require(len(contexts) <= 1, 'ambiguous connection context')
    for event in events:
        if event['event'] in ('driver_send_invoked', 'host_rx', 'setup_or_cleanup_send'):
            if contexts and type(contexts[0].get('access_address')) is int:
                # Validate retained safe frame fields and the active link.
                from srcs.Oracle.adapters.campaign_timeline import checked_frame
                checked_frame(event['frame'], contexts[0]['access_address'])
    complete = (lifecycle == ['worker_entered', 'target_discovered', 'setup_started', 'connection_context',
                              'setup_returned', 'cleanup_started', 'cleanup_returned', 'worker_fuzz_returned', 'driver_closed'] and
                len(contexts) == 1 and type(contexts[0].get('access_address')) is int and
                isinstance(contexts[0].get('central'), str) and MAC.fullmatch(contexts[0]['central']) is not None and
                len(attempts) == len(returned) == len(names) and
                all(e['output'] not in ('error', 'exit') for e in outputs))
    target_attempt = ((len(names)-1 in attempts) if row['branch'] == 'field' else bool(attempts))
    return {'journal_mechanism_complete': complete, 'worker_entered': 'worker_entered' in lifecycle,
            'requested_steps': len(names),
            'started_steps': len(starts), 'driver_attempted_steps': len(attempts),
            'driver_returned_steps': len(send_returns), 'returned_steps': len(returned),
            'candidate_attempt_observed': target_attempt,
            'candidate_target_step_attempts': sum(names[i] == row['payload']['target'].removeprefix('smp_') for i in attempts)
                if row['branch'] == 'state' else int(target_attempt),
            'field_mutation': fields[0] if fields else None,
            'field_attempt_changed': fields[0]['changed'] if target_attempt and fields else None,
            'state_path_changed_from_base': list(row['payload']['steps']) != list(c.BASE_PATH) if row['branch'] == 'state' else None,
            'central': contexts[0].get('central') if contexts else None,
            'access_address': contexts[0].get('access_address') if contexts else None,
            'host_rx_records': sum(e['event'] == 'host_rx' for e in events),
            'unparsed_link_rx_records': sum(e['event'] == 'unparsed_link_rx' for e in events),
            'observation_complete': False, 'outputs': outputs}


def verify_legacy(row, record, native_event, evidence):
    """Cross-check actual legacy records, not generated previews or mock verdicts."""
    require(evidence['journal_mechanism_complete'], 'incomplete mechanism cannot export a completed trace')
    names = expected_names(row)
    require(record.get('log') == 1 and native_event.get('candidate_index') == 1 and
            native_event.get('status') == 'executed' and native_event.get('reason') == 'result_recorded' and
            native_event.get('branch') == row['branch'] and native_event.get('pairing_type') == 'sc' and
            native_event.get('mutation') == row['raw'] and native_event.get('transmission') == 'attempted',
            'native execution record mismatch')
    require(record.get('base_path') == ','.join(f'({name})' for name in names) and
            record.get('outputs') == ','.join(f"({x['output']})" for x in evidence['outputs']),
            'legacy record path or outputs mismatch')
    if row['branch'] == 'field':
        require(record.get('mutation') == ','.join(row['raw']) and
                record.get('fuzz_result') == evidence['outputs'][-1]['fuzz_result'] and
                record.get('mutation_step') == len(names)-1 and record.get('pairing_type') == 'sc' and
                native_event.get('pairing_step') == len(names)-1, 'field result identity mismatch')
    else:
        require(record.get('mutation') == row['raw']['packet_name'] and record.get('fuzz_result') is None and
                native_event.get('pairing_step') is None, 'state result identity mismatch')


def summarize(outcomes, schedule):
    """One outcome per scheduled occurrence, partitioned status counts.

    A None attempt is unknown, not a negative. Only positive evidence counts
    toward attempted. A field no-op is counted only at the target-send boundary.
    """
    require(len(outcomes) == len(schedule), 'scheduled/outcome count mismatch')
    require([o['number'] for o in outcomes] == [s['number'] for s in schedule], 'outcome order mismatch')
    for o, s in zip(outcomes, schedule):
        require(o['candidate_id'] == s['candidate']['candidate_id'] and
                o['generator'] == s['candidate']['generator'] and o['branch'] == s['candidate']['branch'],
                'outcome identity mismatch')
        require(o['status'] in ('completed', 'not_started', 'failed', 'timed_out', 'interrupted', 'evidence_error', 'runtime_skipped'),
                'unknown execution status')
        require(type(o['started']) is bool and (o['attempted'] is None or type(o['attempted']) is bool), 'bad accounting flags')
        require((o['status'] == 'not_started') == (not o['started']), 'start/status contradiction')
        require(o['started'] or o['attempted'] is False, 'unscheduled transmission claim')
        require(o['status'] != 'completed' or o['attempted'] is True, 'completed without attempt')
        require(o.get('field_attempt_changed') is None or (o['branch'] == 'field' and o['attempted'] is True and
                type(o['field_attempt_changed']) is bool), 'unattributed field change')
        require(not o.get('exported') or o['status'] == 'completed', 'exported incomplete case')
    def group(items):
        return {'scheduled': len(items), 'started': sum(x['started'] for x in items),
                'worker_entered': sum(bool((x.get('evidence') or {}).get('worker_entered')) for x in items),
                'attempted': sum(x['attempted'] is True for x in items),
                'not_attempted': sum(x['attempted'] is False for x in items),
                'attempt_unknown': sum(x['attempted'] is None for x in items),
                'started_not_attempted': sum(x['started'] and x['attempted'] is False for x in items),
                'status_counts': dict(Counter(x['status'] for x in items)),
                'completed': sum(x['status'] == 'completed' for x in items),
                'not_started': sum(not x['started'] for x in items),
                'field_attempts_changed': sum(x.get('field_attempt_changed') is True for x in items),
                'field_attempts_unchanged': sum(x.get('field_attempt_changed') is False for x in items),
                'field_attempts_change_unknown': sum(x['branch'] == 'field' and x['attempted'] is True and
                                                     x.get('field_attempt_changed') is None for x in items),
                'exported_legacy_records': sum(bool(x.get('exported')) for x in items),
                'device_state_evidence_available': sum(x.get('device_state_evidence') == 'reviewed_lower_bound' for x in items)}
    return {'total': group(outcomes),
            'by_generator': {g: {**group([x for x in outcomes if x['generator'] == g]),
                'by_branch': {b: group([x for x in outcomes if x['generator'] == g and x['branch'] == b]) for b in c.BRANCHES}}
                for g in c.GENERATORS if any(x['generator'] == g for x in outcomes)}}


def serial_start(path):
    """Record inode, size and a boundary digest to detect common truncation/replacement."""
    with Path(path).open('rb') as stream:
        import os
        s = os.fstat(stream.fileno())
        offset = s.st_size
        begin = max(0, offset-256)
        stream.seek(begin)
        tail = stream.read(offset-begin)
    require(len(tail) == offset-begin, 'serial log changed during start read')
    return {'device': s.st_dev, 'inode': s.st_ino, 'offset': offset,
            'tail_sha256': hashlib.sha256(tail).hexdigest(), 'at_line_boundary': not tail or tail.endswith(b'\n')}


def serial_delta(path, start):
    with Path(path).open('rb') as stream:
        import os
        s = os.fstat(stream.fileno())
        offset = start['offset']
        require((s.st_dev, s.st_ino) == (start['device'], start['inode']) and
                0 <= s.st_size-offset <= MAX_SERIAL_BYTES, 'serial log replaced/truncated or delta too large')
        begin = max(0, offset-256)
        stream.seek(begin)
        require(hashlib.sha256(stream.read(offset-begin)).hexdigest() == start['tail_sha256'], 'serial prefix changed')
        data = stream.read(s.st_size-offset)
        require(len(data) == s.st_size-offset, 'serial delta incomplete')
    return data


def complete_serial_lines(raw, at_boundary):
    """Never use a fragment spanning the previous case or unflushed line."""
    begin = 0 if at_boundary else raw.find(b'\n')+1
    if not at_boundary and begin == 0:
        return b''
    end = raw.rfind(b'\n')+1
    return raw[begin:end] if end >= begin else b''
