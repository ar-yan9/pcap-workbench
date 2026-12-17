#!/usr/bin/env python3
"""Target-aware matching of frozen-detector alerts against CIC-IDS2017 labels.

Episodes are derived from the labelled PortScan flows alone: maximal runs of
flows from the labelled scanner address with gaps not exceeding W, each
carrying the set of destination addresses and destination ports it touched.
An alert can only match an episode when the scanner agrees, the alert falls
inside the episode or within the allowance after it, and the alert's own target
carries information the episode actually contains: a vertical alert's target
address must be one the episode scanned, a horizontal alert's target port must
be one the episode touched. Matching is one-to-one and deterministic: episodes
are visited in time order and take the earliest unused compatible alert.

Usage: cic_match.py ALERTS.jsonl LABELS.parquet START_ISO END_ISO W ALLOWANCE_S
"""
import json, sys, datetime
import pyarrow.parquet as pq

SCANNER = '172.16.0.1'


def load_episodes(labels_path, W):
    df = pq.read_table(labels_path).to_pandas()
    ps = df[df['Label'] == 'PortScan'].sort_values('Timestamp')
    eps, cur = [], None
    for ts, dip, dp in zip(ps['Timestamp'], ps['Destination IP'], ps['Destination Port']):
        t = ts.timestamp()
        if cur is None or t - cur['end'] > W:
            cur = {'start': t, 'end': t, 'ips': set(), 'ports': set()}
            eps.append(cur)
        cur['end'] = t
        cur['ips'].add(str(dip)); cur['ports'].add(int(dp))
    return eps


def compatible(alert, ep, allowance):
    if alert['scanner'] != SCANNER:
        return False
    t = alert['decision_time_ns'] / 1e9
    if not (ep['start'] <= t <= ep['end'] + allowance):
        return False
    if alert['direction'] == 'vertical':
        return alert.get('target') in ep['ips']
    return alert.get('target_port') in ep['ports']


def main(argv):
    alerts_path, labels_path, start_iso, end_iso, W, allowance = argv[1:7]
    W, allowance = int(W), float(allowance)
    alerts = [json.loads(l) for l in open(alerts_path)]
    eps = load_episodes(labels_path, W)
    used = set(); matched = []
    for i, ep in enumerate(eps):
        cands = [(a['decision_time_ns'], j) for j, a in enumerate(alerts)
                 if j not in used and compatible(a, ep, allowance)]
        if cands:
            _, j = min(cands)
            used.add(j)
            matched.append({'episode': i, 'alert': j,
                            'start': datetime.datetime.utcfromtimestamp(ep['start']).strftime('%H:%M:%S'),
                            'end': datetime.datetime.utcfromtimestamp(ep['end']).strftime('%H:%M:%S'),
                            'ports': len(ep['ports']), 'alert_time': datetime.datetime.utcfromtimestamp(alerts[j]['decision_time_ns']/1e9).strftime('%H:%M:%S')})
    out = {
        'rule': 'target-aware, one-to-one, earliest compatible alert per episode; scanner must be %s' % SCANNER,
        'window_utc': [start_iso, end_iso], 'W': W, 'allowance_s': allowance,
        'alerts_total': len(alerts),
        'episodes_total': len(eps),
        'episodes_matched': len(matched),
        'episode_recall': round(len(matched) / len(eps), 4) if eps else None,
        'matched': matched,
        'unmatched_episodes': [
            {'start': datetime.datetime.utcfromtimestamp(e['start']).strftime('%H:%M:%S'),
             'end': datetime.datetime.utcfromtimestamp(e['end']).strftime('%H:%M:%S'),
             'ports': len(e['ports'])} for i, e in enumerate(eps) if i not in {m['episode'] for m in matched}],
        'alerts_used': len(used),
        'alerts_unmatched': len(alerts) - len(used),
    }
    print(json.dumps(out, indent=1, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
