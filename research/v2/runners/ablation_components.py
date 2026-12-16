#!/usr/bin/env python3
"""Component ablation for the v2 detector (Amendment A7).

Three detectors see the same development traces at the frozen operating point
(W=300, T=5):

  frozen       the shipped detector, unchanged
  packet-count threshold on the number of qualifying probes in [t-W,t] instead
               of on the number of distinct values (so retransmissions and
               repeated probes to one port count)
  no-rearm     one alert per key for the lifetime of the trace: the rule that
               re-arms after a gap longer than W is removed

The two variants are subclasses of the frozen class with process() copied and
exactly one rule changed, so the difference between arms is the rule and
nothing else. A control run of the `frozen` arm must reproduce the committed
development numbers for (W=300, T=5) in results/raw/dev-selection-2026-11-18.json
(78 of 80 campaigns, 21 expected alert units, no zero-tolerance violation); if
it does not, this script refuses to write a record.

Development split only (seeds 0..9). No held-out seed is generated or read.
This file produces a record; it contains no measurements.
"""
import hashlib, importlib.util, json, struct, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
W, T = 300, 5


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


GEN = _load('synthetic_corpus', 'research/v2/generators/synthetic_corpus.py')
DET = _load('v2_detector', 'research/v2/detectors/v2_detector.py')
COMPAT = _load('compatibility', 'research/v2/adapters/compatibility.py')
MATCH = _load('matching', 'research/v2/adapters/matching.py')
DEV = _load('dev_selection', 'research/v2/runners/dev_selection.py')

ATTACK_SELECTION = DEV.ATTACK_SELECTION
STRESS_OUT_OF_SCOPE = DEV.STRESS_OUT_OF_SCOPE
ZERO_TOLERANCE_BOTH = DEV.ZERO_TOLERANCE_BOTH
ZERO_TOLERANCE_VERTICAL = DEV.ZERO_TOLERANCE_VERTICAL
EXPECTED_VERTICAL = DEV.EXPECTED_VERTICAL
DEV_SEEDS = range(10)


class PacketCountDetector(DET.V2Detector):
    """Frozen detector with one rule changed: the threshold counts probes, not
    distinct values. Everything else is copied from V2Detector.process."""

    def process(self, t_ns, number, src, dst, sport, dport, flags, af='ipv4'):
        fam = DET.classify(flags)
        if fam is None:
            return
        self.probes_seen += 1
        self._expire_globally(t_ns)
        for key in ((src, dst, fam, 'vertical'),
                    (src, dport, fam, 'horizontal')):
            value = dport if key[3] == 'vertical' else dst
            st = self.states.get(key)
            if st is None:
                if len(self.states) >= DET.MAX_ACTIVE_KEYS:
                    raise DET.StateCapExhausted('active_keys', DET.MAX_ACTIVE_KEYS)
                st = self.states[key] = DET.KeyState()
            if st.last_probe_ns is not None and t_ns < st.last_probe_ns:
                raise ValueError('unsorted input')
            if st.fired and st.last_probe_ns is not None and t_ns - st.last_probe_ns > self.window_ns:
                st.fired = False
            self._evict_window(st, t_ns)
            if self.retained >= DET.MAX_RETAINED_PROBES:
                raise DET.StateCapExhausted('retained_probes', DET.MAX_RETAINED_PROBES)
            st.entries.append((t_ns, value))
            st.refcounts[value] = st.refcounts.get(value, 0) + 1
            self.retained += 1
            self._expiry_cursor.append((t_ns, key))
            # ABLATION: probe count in the window, not distinct values
            if (not st.fired) and len(st.entries) >= self.threshold:
                st.fired = True
                st.fire_count += 1
                first_ns = st.entries[0][0]
                alert = {
                    'engine': 'v2-detector',
                    'family': fam,
                    'direction': key[3],
                    'scanner': src if isinstance(src, str) else DET._ip(src),
                    'event_time_ns': first_ns,
                    'decision_time_ns': t_ns,
                    'distinct_count': len(st.refcounts),
                    'window_s': self.window_ns // 1_000_000_000,
                    'threshold': self.threshold,
                    'evidence_packet': number,
                    'key_fire_index': st.fire_count,
                }
                if key[3] == 'vertical':
                    alert['target'] = DET._ip(key[1]) if not isinstance(key[1], str) else key[1]
                else:
                    alert['target_port'] = key[1]
                self.alerts.append(alert)
            st.last_probe_ns = t_ns


class NoRearmDetector(DET.V2Detector):
    """Frozen detector with the re-arm rule removed: a key fires once and stays
    fired for the whole trace, however long the gap before its next episode."""

    def process(self, t_ns, number, src, dst, sport, dport, flags, af='ipv4'):
        fam = DET.classify(flags)
        if fam is None:
            return
        self.probes_seen += 1
        self._expire_globally(t_ns)
        for key in ((src, dst, fam, 'vertical'),
                    (src, dport, fam, 'horizontal')):
            value = dport if key[3] == 'vertical' else dst
            st = self.states.get(key)
            if st is None:
                if len(self.states) >= DET.MAX_ACTIVE_KEYS:
                    raise DET.StateCapExhausted('active_keys', DET.MAX_ACTIVE_KEYS)
                st = self.states[key] = DET.KeyState()
            if st.last_probe_ns is not None and t_ns < st.last_probe_ns:
                raise ValueError('unsorted input')
            # ABLATION: the re-arm block is gone on purpose
            self._evict_window(st, t_ns)
            if self.retained >= DET.MAX_RETAINED_PROBES:
                raise DET.StateCapExhausted('retained_probes', DET.MAX_RETAINED_PROBES)
            st.entries.append((t_ns, value))
            st.refcounts[value] = st.refcounts.get(value, 0) + 1
            self.retained += 1
            self._expiry_cursor.append((t_ns, key))
            if (not st.fired) and len(st.refcounts) >= self.threshold:
                st.fired = True
                st.fire_count += 1
                first_ns = st.entries[0][0]
                alert = {
                    'engine': 'v2-detector',
                    'family': fam,
                    'direction': key[3],
                    'scanner': src if isinstance(src, str) else DET._ip(src),
                    'event_time_ns': first_ns,
                    'decision_time_ns': t_ns,
                    'distinct_count': len(st.refcounts),
                    'window_s': self.window_ns // 1_000_000_000,
                    'threshold': self.threshold,
                    'evidence_packet': number,
                    'key_fire_index': st.fire_count,
                }
                if key[3] == 'vertical':
                    alert['target'] = DET._ip(key[1]) if not isinstance(key[1], str) else key[1]
                else:
                    alert['target_port'] = key[1]
                self.alerts.append(alert)
            st.last_probe_ns = t_ns


def run_with(cls, capture):
    det = cls(W, T)
    stats = {}
    try:
        for ev in DET.read_pcap(str(capture), stats):
            det.process(*ev)
    except DET.StateCapExhausted as exc:
        s = det.summary()
        s['caps_exhausted'] = True
        s['exhausted_on'] = exc.which
        return det.alerts, s
    s = det.summary()
    return det.alerts, s


VARIANTS = {
    'frozen': lambda cap: DET.run(str(cap), W, T),
    'packet-count': lambda cap: run_with(PacketCountDetector, cap),
    'no-rearm': lambda cap: run_with(NoRearmDetector, cap),
}


def _emit(frames, path):
    """Byte-identical to generators/synthetic_corpus.write_pcap, without its
    quadratic incremental concatenation."""
    frames.sort(key=lambda x: x[0])
    parts = [struct.pack('<IHHIIII', 0xa1b23c4d, 2, 4, 0, 0, 65535, 1)]
    for tns, frame in frames:
        sec, nsec = divmod(tns, 1_000_000_000)
        parts.append(struct.pack('<IIII', sec, nsec, len(frame), len(frame)))
        parts.append(frame)
    Path(path).write_bytes(b''.join(parts))


def generate(out_dir):
    out_dir.mkdir(parents=True, exist_ok=True)
    made = 0
    for fam in GEN.FAMILIES:
        for seed in DEV_SEEDS:
            ev, labels = GEN.build(fam, seed)
            cid = labels['capture_id']
            pcap = out_dir / (cid + '.pcap')
            lab = out_dir / (cid + '.labels.json')
            if not pcap.exists():
                _emit(ev, pcap)
                made += 1
            if not lab.exists():
                lab.write_text(json.dumps(labels, sort_keys=True))
    return made


def evaluate(variant, traces):
    per = {'zero_tolerance_violations': [], 'expected_alert_units': 0,
           'expected_duplicate_burden': 0, 'campaigns_total': 0,
           'campaigns_matched': 0, 'stress_alerts': {}, 'cap_exhausted': False,
           'failed_traces': [], 'total_alerts': 0, 'episodes_total': 0,
           'episodes_matched': 0, 'violation_traces': []}
    run = VARIANTS[variant]
    for fam, seed, pcap, labels in traces:
        alerts, summary = run(pcap)
        per['total_alerts'] += len(alerts)
        if summary['caps_exhausted']:
            per['cap_exhausted'] = True
        preds = DEV.predictions_from_alerts(alerts, labels['capture_id'])
        eps = DEV.episodes_from_labels(labels)
        if fam in ZERO_TOLERANCE_BOTH:
            if alerts:
                per['zero_tolerance_violations'].append(labels['capture_id'])
                per['violation_traces'].append(labels['capture_id'])
        elif fam in ZERO_TOLERANCE_VERTICAL:
            va = [a for a in alerts if a['direction'] == 'vertical']
            if va:
                per['zero_tolerance_violations'].append(labels['capture_id'])
                per['violation_traces'].append(labels['capture_id'])
            if [a for a in alerts if a['direction'] == 'horizontal']:
                per['expected_alert_units'] += 1
        elif fam in EXPECTED_VERTICAL:
            va = [a for a in alerts if a['direction'] == 'vertical']
            if va:
                per['expected_alert_units'] += 1
                for e in eps:
                    segs = DEV.benign_segments(pcap, e['scanner'], e.get('target'), W) if e.get('target') else 1
                    per['expected_duplicate_burden'] += max(0, len(va) - segs)
        if fam in ATTACK_SELECTION or fam in STRESS_OUT_OF_SCOPE:
            built = COMPAT.build_candidates(eps, preds)
            triples = [(c['episode_id'], c['alert_id'], c['distance_ns'])
                       for c in built['candidates']]
            matched = MATCH.match_candidates([e['episode_id'] for e in eps],
                                             [p['alert_id'] for p in preds], triples)
            matched_eps = {pair[0] for pair in matched['pairs']}
            if fam in ATTACK_SELECTION:
                per['episodes_total'] += len(eps)
                per['episodes_matched'] += len([e for e in eps if e['episode_id'] in matched_eps])
            campaigns = {}
            for e in eps:
                campaigns.setdefault(e['campaign_id'], []).append(e)
            for cid, members in campaigns.items():
                if fam in ATTACK_SELECTION and members[0]['intent'] == 'attack':
                    per['campaigns_total'] += 1
                    if any(m['episode_id'] in matched_eps for m in members):
                        per['campaigns_matched'] += 1
            if fam in STRESS_OUT_OF_SCOPE:
                per['stress_alerts'][labels['capture_id']] = len(alerts)
    per['recall'] = (per['campaigns_matched'] / per['campaigns_total']
                     if per['campaigns_total'] else None)
    per['episode_recall'] = (per['episodes_matched'] / per['episodes_total']
                             if per['episodes_total'] else None)
    return per


def main(argv=None):
    argv = sys.argv if argv is None else argv
    work = Path(argv[1] if len(argv) > 1 else '/tmp/ablation-dev')
    out = Path(argv[2] if len(argv) > 2 else '/tmp/ablation-record.json')
    only = argv[3].split(',') if len(argv) > 3 else list(VARIANTS)

    made = generate(work)
    traces = []
    for fam, seed, pcap, lab in DEV.trace_paths(work):
        traces.append((fam, seed, pcap, json.loads(lab.read_text())))

    record = {'suite': 'v2 component ablation, Amendment A7',
              'operating_point': {'W': W, 'T': T},
              'split': 'development', 'seeds': '0..9',
              'detector_sha256': hashlib.sha256(Path(DET.__file__).read_bytes()).hexdigest(),
              'traces': len(traces), 'generated_now': made,
              'variants': {}}

    if out.exists() and len(only) < len(VARIANTS):
        record = json.loads(out.read_text())

    for v in only:
        record['variants'][v] = evaluate(v, traces)
        r = record['variants'][v]
        print('%-13s camp=%s (%d/%d) epi=%s (%d/%d) burden=%d viol=%d alerts=%d' % (
            v, r['recall'], r['campaigns_matched'], r['campaigns_total'],
            r['episode_recall'], r['episodes_matched'], r['episodes_total'],
            r['expected_alert_units'], len(r['zero_tolerance_violations']),
            r['total_alerts']), flush=True)

    # Control: the frozen arm must reproduce the committed development numbers
    # for (W=300, T=5) in results/raw/dev-selection-2026-11-18.json. If it does
    # not, the copied process() bodies are not faithful and no record is written.
    control = {'source': 'results/raw/dev-selection-2026-11-18.json', 'setting': '300,5'}
    frozen = record['variants'].get('frozen')
    if frozen is None:
        control['status'] = 'skipped: frozen arm not run in this invocation'
    else:
        ref = json.loads((ROOT / 'research/v2/results/raw/dev-selection-2026-11-18.json').read_text())
        row = [r for r in ref['per_setting'] if r['W'] == W and r['T'] == T][0]
        det_ref = ref['details']['%d,%d' % (W, T)]
        expected = {'campaigns_matched': det_ref['campaigns_matched'],
                    'campaigns_total': det_ref['campaigns_total'],
                    'expected_alert_units': row['expected_alert_units'],
                    'zero_tolerance_violations': len(row['zero_tolerance_violations'])}
        got = {'campaigns_matched': frozen['campaigns_matched'],
               'campaigns_total': frozen['campaigns_total'],
               'expected_alert_units': frozen['expected_alert_units'],
               'zero_tolerance_violations': len(frozen['zero_tolerance_violations'])}
        control['expected'] = expected
        control['observed'] = got
        control['status'] = 'pass' if expected == got else 'FAIL'
        if expected != got:
            print('CONTROL FAIL: frozen arm does not reproduce the committed record',
                  expected, got, file=sys.stderr)
            return 2
    record['control'] = control
    out.write_text(json.dumps(record, sort_keys=True, indent=1))
    print('wrote', out, '| control', control['status'])
    return 0


if __name__ == '__main__':
    sys.exit(main())
