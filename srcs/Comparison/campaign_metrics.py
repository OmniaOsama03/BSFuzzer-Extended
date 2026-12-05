"""Campaign-level arithmetic on already reviewed evidence; no hardware/API.

Counts are occurrence counts, coverage is a union of evidenced model elements,
and clock values refer to the end of a case (not an inferred packet timestamp).
None means unavailable. A lower bound is not a completeness guarantee.
"""
from collections import defaultdict
import math
import random
import statistics

from srcs.Test_Seq_Generation.pairing_coverage_model import (
    MODEL_ID, STATES, TRANSITIONS, MODE_STATES, MODE_EDGES, SHARED_STATES, SHARED_EDGES,
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def ratio(n, d):
    return n / d if d else None


def nonnegative(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def coverage(mode, states, edges):
    states, edges = set(states), set(map(tuple, edges))
    require(mode in MODE_STATES, 'unknown pairing mode')
    require(states <= MODE_STATES[mode] and edges <= MODE_EDGES[mode], 'unknown or wrong-mode coverage element')
    require(all(a in states and b in states for a, b in edges), 'edge without evidenced endpoints')
    return {
        'model_id': MODEL_ID, 'mode': mode,
        'state_ids': sorted(states), 'transition_ids': [list(x) for x in sorted(edges)],
        'covered_states': len(states), 'covered_transitions': len(edges),
        'denominator_states': len(STATES), 'denominator_transitions': len(TRANSITIONS),
        'state_fraction': ratio(len(states), len(STATES)),
        'transition_fraction': ratio(len(edges), len(TRANSITIONS)),
        'mode_state_fraction': ratio(len(states), len(MODE_STATES[mode])),
        'mode_transition_fraction': ratio(len(edges), len(MODE_EDGES[mode])),
        'mode_denominator_states': len(MODE_STATES[mode]), 'mode_denominator_transitions': len(MODE_EDGES[mode]),
        'shared_state_fraction': ratio(len(states & SHARED_STATES), len(SHARED_STATES)),
        'shared_transition_fraction': ratio(len(edges & SHARED_EDGES), len(SHARED_EDGES)),
        'shared_denominator_states': len(SHARED_STATES), 'shared_denominator_transitions': len(SHARED_EDGES),
    }


def coverage_curve(rows, mode, *, elapsed_ns=None):
    """One point per scheduled occurrence; never infer edges across cases.

    Each row is an already reviewed case and contains a report or None.
    A started case can have unknown timing, particularly on legacy Passkey.
    Preserve the count-index curve even when a time curve cannot be established.
    Unstarted rows are retained but not timed or assigned observed states.
    """
    require(elapsed_ns is None or (type(elapsed_ns) is int and elapsed_ns >= 0), 'invalid campaign duration')
    states, edges, points, seen = set(), set(), [], set()
    available = started = 0
    previous_time = 0
    for number, row in enumerate(rows, 1):
        identity = row['execution_id']
        require(isinstance(identity, str) and identity and identity not in seen, 'duplicate execution identity')
        seen.add(identity)
        require(type(row['started']) is bool, 'invalid started flag')
        end = row['end_offset_ns']
        require(end is None or (type(end) is int and row['started'] and previous_time <= end and
                               (elapsed_ns is None or end <= elapsed_ns)), 'invalid case clock')
        if end is not None:
            previous_time = end
        started += row['started']
        report = row['coverage']
        new_s, new_e = set(), set()
        if report is not None:
            require(row['started'] and report['model_id'] == MODEL_ID and report['pairing_mode'] == mode,
                    'unattributed or incompatible coverage report')
            checked = coverage(mode, report['state_ids'], report['transition_ids'])
            one_s, one_e = set(checked['state_ids']), set(map(tuple, checked['transition_ids']))
            new_s, new_e = one_s - states, one_e - edges
            states.update(one_s); edges.update(one_e)
            available += 1
        points.append({'scheduled_index': number, 'started_so_far': started, 'execution_id': identity,
                       'elapsed_seconds': end / 1e9 if end is not None else None,
                       'evidence_available': report is not None,
                       'new_states': sorted(new_s), 'new_transitions': [list(x) for x in sorted(new_e)],
                       'covered_states': len(states), 'covered_transitions': len(edges),
                       'state_fraction': ratio(len(states), len(STATES)),
                       'transition_fraction': ratio(len(edges), len(TRANSITIONS))})
    return dict(coverage(mode, states, edges), scheduled=len(rows), started=started,
                evidence_available=available, evidence_missing_started=started-available,
                evidence_rate_started=ratio(available, started), points=points,
                time_curve_complete=bool(started) and all(p['elapsed_seconds'] is not None
                    for p, r in zip(points, rows) if r['started']),
                no_evidence_is_not_proof_of_unreachability=True)


def execution_rates(counts, *, elapsed_ns=None, time_budget_seconds=None):
    n, started, done = (counts[k] for k in ('scheduled', 'started', 'completed'))
    require(all(type(x) is int for x in (n, started, done)) and 0 <= done <= started <= n,
            'invalid execution denominator')
    require(counts['not_started'] == n-started, 'unstarted denominator mismatch')
    if counts.get('attempted') is not None:
        a, no, unknown = (counts[k] for k in ('attempted', 'not_attempted', 'attempt_unknown'))
        require(all(type(x) is int and x >= 0 for x in (a, no, unknown)) and a+no+unknown == n
                and a <= started and done <= a, 'attempt denominator mismatch')
    require(elapsed_ns is None or (type(elapsed_ns) is int and elapsed_ns >= 0), 'invalid execution clock')
    seconds = None if elapsed_ns is None else elapsed_ns/1e9
    require(time_budget_seconds is None or (nonnegative(time_budget_seconds) and time_budget_seconds > 0), 'invalid budget')
    return {'completion_rate_scheduled': ratio(done,n), 'completion_rate_started': ratio(done,started),
            'case_budget_utilization_started': ratio(started,n), 'attempt_rate_scheduled':
                ratio(counts['attempted'],n) if counts.get('attempted') is not None else None,
            'elapsed_seconds': seconds,
            'completed_per_second': ratio(done,seconds) if seconds is not None else None,
            'attempted_per_second': ratio(counts['attempted'],seconds) if seconds is not None and counts.get('attempted') is not None else None,
            'time_budget_seconds': time_budget_seconds,
            'time_budget_utilization': ratio(seconds,time_budget_seconds) if seconds is not None and time_budget_seconds else None,
            'time_budget_overrun_seconds': max(0,seconds-time_budget_seconds) if seconds is not None and time_budget_seconds else None}


def seed_stats(values, *, bootstrap_seed=723, resamples=4000):
    """Descriptive per-seed mean, sample SD and percentile bootstrap interval.

    No imputation, no treating individual traces as independent seeds. Missing
    seeds remain visible; the caller must not declare a five-seed experiment.
    """
    require(type(resamples) is int and resamples > 0, 'invalid bootstrap count')
    require(all(type(seed) is int for seed in values), 'seed keys must be integers')
    require(all(v is None or (type(v) in (float,int) and math.isfinite(v)) for v in values.values()), 'nonfinite metric')
    x = [values[k] for k in sorted(values) if values[k] is not None]
    ci = None
    if len(x) >= 2:
        rng = random.Random(bootstrap_seed)
        means = sorted(statistics.mean(rng.choices(x,k=len(x))) for _ in range(resamples))
        def quantile(p):
            index = (len(means)-1)*p
            lo = int(index); hi = min(lo+1,len(means)-1)
            return means[lo]+(means[hi]-means[lo])*(index-lo)
        ci = [quantile(.025),quantile(.975)]
    return {'n_seeds': len(x), 'missing_seeds': sorted(k for k,v in values.items() if v is None),
            'mean': statistics.mean(x) if x else None, 'sample_sd': statistics.stdev(x) if len(x)>1 else None,
            'ci95': ci, 'method': 'seed-level percentile bootstrap (descriptive; few seeds)', 'resamples': resamples}


def fault_curve(rows, clock_by_case, *, validator=None, elapsed_ns=None):
    """Deduplicate independently confirmed IDs, not verdicts or rule IDs.

    Clock is the campaign-end-of-case offset, supplied by verified execution
    records. Unknown time never becomes zero. Count an ID only once per
    campaign, at its first observed qualifying case. This is discovery-time
    evidence, not the time of retrospective human confirmation.
    """
    require(validator in (None,'oracle','llm','llm_guarded','llm_automatic'), 'unknown validator')
    require(elapsed_ns is None or (type(elapsed_ns) is int and elapsed_ns >= 0), 'invalid duration')
    ids = defaultdict(list); seen=set()
    for r in rows:
        key=r['case_id']; require(key not in seen, 'duplicate label case');seen.add(key)
        fault=r['confirmed_fault_id']
        require(fault is None or (isinstance(fault,str) and fault.strip() and r['label']=='FAIL'), 'unconfirmed fault ID')
        if not r['eligible'] or fault is None or (validator is not None and r[validator+'_verdict']!='FAIL'):
            continue
        t=clock_by_case.get(key)
        require(t is None or (type(t) is int and t>=0 and (elapsed_ns is None or t<=elapsed_ns)), 'invalid fault clock')
        ids[fault].append(t)
    known=[];unknown=[]
    for fault,times in ids.items():
        # A missing earlier case could precede the known time. Do not claim a
        # first discovery timestamp if any occurrence of that ID is untimed.
        if None in times:unknown.append(fault)
        else:known.append((min(times),fault))
    points=[]
    for t,fault in sorted(known):
        points.append({'elapsed_seconds':t/1e9,'fault_id':fault,'cumulative_timed_faults':len(points)+1})
    complete=not unknown and elapsed_ns is not None
    return {'confirmed_fault_count':len(ids),'confirmed_fault_ids':sorted(ids),
            'untimed_fault_ids':sorted(unknown),'points':points,'time_curve_complete':complete,
            'time_to_first_seconds':points[0]['elapsed_seconds'] if points and complete else None,
            'faults_per_second':ratio(len(ids),elapsed_ns/1e9) if complete else None,
            'clock_basis':'campaign start to end of observed case; confirmation is retrospective'}
