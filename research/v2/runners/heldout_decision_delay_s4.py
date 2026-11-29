#!/usr/bin/env python3
"""A5-S4 post-hoc diagnostic: decision delay of the frozen v2 detector on the
held-out split. Re-runs the UNCHANGED frozen detector (W=300, T=5) and retains
per-alert decision_time_ns, which the frozen A4 harness discarded. For every
matched attack campaign, delay = earliest matched alert's decision_time_ns
minus the campaign's first_probe_ns from the labels. Missed campaigns are
reported as misses, never as zero delay. Detector, matching and scoring logic
are imported unchanged from the frozen modules; this runner only adds
bookkeeping. Frozen before the first held-out S4 run (protocol.md amendment
A5). Read-only on the corpus; captures stay local.

Usage: heldout_decision_delay_s4.py CORPUS OUT.json [families_csv]
"""
import hashlib, importlib.util, json, statistics, sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


GEN = _load('synthetic_corpus', 'research/v2/generators/synthetic_corpus.py')
SEL = _load('dev_selection', 'research/v2/runners/dev_selection.py')

W_FROZEN, T_FROZEN = 300, 5
HELD_OUT_SEEDS = range(10, 30)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def utcnow():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3] + 'Z'


def verify_corpus(corpus):
    manifest = json.loads((corpus / 'manifest.json').read_text())
    bad = []
    for fn, want in manifest['files'].items():
        p = corpus / fn
        if not p.exists() or sha256(p) != want:
            bad.append(fn)
    return bad


def pct(vals, q):
    if not vals:
        return None
    vals = sorted(vals)
    idx = min(len(vals) - 1, int(round((q / 100.0) * (len(vals) - 1))))
    return vals[idx]


def main(argv):
    corpus, out = Path(argv[1]), Path(argv[2])
    families = argv[3].split(',') if len(argv) > 3 else list(GEN.FAMILIES)
    bad = verify_corpus(corpus)
    if bad:
        print('corpus verification FAILED:', bad)
        return 2
    det_src = ROOT / 'research/v2/detectors/v2_detector.py'
    report = {'amendment': 'A5-S4',
              'corpus_manifest_sha256': sha256(corpus / 'manifest.json'),
              'detector_sha256': sha256(det_src),
              'binary_sha256': {'note': 'interpreted Python detector; no engine binary. '
                                        'detector_sha256 pins the exact frozen code.'},
              'engine_label': ('v2-detector frozen W=300 T=5 (unchanged); A5-S4 '
                               'decision-delay diagnostic retaining per-alert '
                               'decision_time_ns discarded by the A4 harness'),
              'run_window_utc': {'start': utcnow()},
              'per_family': {}, 'overall': {}, 'campaigns': []}
    all_delays = []
    tot_matched = tot_campaigns = 0
    for fam in families:
        if fam not in SEL.ATTACK_SELECTION:
            continue
        delays, matched, total = [], 0, 0
        for seed in HELD_OUT_SEEDS:
            cid = '%s-s%d' % (fam, seed)
            pcap = corpus / (cid + '.pcap')
            labels = json.loads((corpus / (cid + '.labels.json')).read_text())
            alerts, summary = SEL.DET.run(str(pcap), W_FROZEN, T_FROZEN)
            if summary.get('caps_exhausted'):
                print('STATE CAP EXHAUSTED on', cid)
                return 3
            preds = SEL.predictions_from_alerts(alerts, cid)
            eps = SEL.episodes_from_labels(labels)
            built = SEL.COMPAT.build_candidates(eps, preds)
            triples = [(c['episode_id'], c['alert_id'], c['distance_ns'])
                       for c in built['candidates']]
            m = SEL.MATCH.match_candidates([e['episode_id'] for e in eps],
                                           [p['alert_id'] for p in preds],
                                           triples)
            decision_by_alert = {p['alert_id']: p['decision_time_ns'] for p in preds}
            ep_by_id = {e['episode_id']: e for e in eps}
            campaigns = {}
            for e in eps:
                campaigns.setdefault(e['campaign_id'], []).append(e)
            for camp_id, members in sorted(campaigns.items()):
                if members[0]['intent'] != 'attack':
                    continue
                total += 1
                first_probe = min(e['first_probe_ns'] for e in members)
                member_ids = {e['episode_id'] for e in members}
                pair_delays = [decision_by_alert[a] - first_probe
                               for ep, a in m['pairs'] if ep in member_ids]
                row = {'capture_id': cid, 'campaign_id': camp_id,
                       'matched': bool(pair_delays)}
                if pair_delays:
                    matched += 1
                    d = min(pair_delays)
                    row['delay_ns'] = d
                    row['delay_s'] = round(d / 1e9, 6)
                    delays.append(d)
                    all_delays.append(d)
                report['campaigns'].append(row)
        report['per_family'][fam] = {
            'campaigns_total': total, 'campaigns_matched': matched,
            'delay_s': {'min': round(min(delays) / 1e9, 6) if delays else None,
                        'median': round(statistics.median(delays) / 1e9, 6) if delays else None,
                        'p90': round(pct(delays, 90) / 1e9, 6) if delays else None,
                        'max': round(max(delays) / 1e9, 6) if delays else None}}
        tot_matched += matched
        tot_campaigns += total
    report['overall'] = {
        'campaigns_total': tot_campaigns, 'campaigns_matched': tot_matched,
        'delay_s': {'min': round(min(all_delays) / 1e9, 6) if all_delays else None,
                    'median': round(statistics.median(all_delays) / 1e9, 6) if all_delays else None,
                    'p90': round(pct(all_delays, 90) / 1e9, 6) if all_delays else None,
                    'max': round(max(all_delays) / 1e9, 6) if all_delays else None}}
    report['run_window_utc']['end'] = utcnow()
    out.write_text(json.dumps(report, indent=2, sort_keys=True))
    o = report['overall']
    print('wrote', out)
    print('s4 campaigns', o['campaigns_matched'], '/', o['campaigns_total'],
          'delay_s', o['delay_s'])
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
