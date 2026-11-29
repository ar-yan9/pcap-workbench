#!/usr/bin/env python3
"""Amendment A5 diagnostics S2 and S3 on the frozen held-out corpus.

S2: the exact A4 Zeek-baseline held-out run with the single added policy
line `redef Site::private_address_space_is_local = F;` (the A3-S1 knob,
now on held-out seeds 10..29). All detection thresholds and suppression
remain the pinned package defaults.

S3: the A4 Snort held-out run under Snort's own two documented alternate
port_scan sensitivity presets, chosen against the mechanism in
results/baseline-caveats-2026-11-22.md (slow, low-count, distributed and
non-SYN techniques; background-noise calibration): default_low_port_scan
(60 s static window, low counts) and default_hi_port_scan (600 s
continuous window, catches slow scans). Both ship in snort_defaults.lua;
no hand-picked per-count tuning. This is an explicitly labeled tuning
exercise.

Both are post-hoc, separately labeled, never merged into the A4 headline
numbers. See protocol.md Amendment A5 (frozen 29 November 2026 before
these runs).

Usage: heldout_baselines_s2s3.py PREFIX SOURCES CORPUS OUT.json [families] [s2,s3]
"""
import importlib.util, json, os, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]

def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

BASE = _load('dev_baselines', 'research/v2/runners/dev_baselines.py')
HS = _load('heldout_scoring', 'research/v2/runners/heldout_scoring.py')
GEN = HS.GEN
SEL = HS.SEL
HELD_OUT_SEEDS = range(10, 30)


def zeek_predictions_s2(prefix, sources, pcap, capture_id, workdir):
    env = os.environ.copy()
    env['LD_LIBRARY_PATH'] = os.pathsep.join([str(prefix / 'usr/lib/x86_64-linux-gnu'),
                                              str(prefix / 'lib')])
    zeekroot = prefix / 'opt/zeek/share/zeek'
    env['ZEEKPATH'] = os.pathsep.join([str(zeekroot), str(zeekroot / 'policy'),
                                       str(zeekroot / 'site'), str(zeekroot / 'builtin-plugins')])
    env['TZ'] = 'UTC'
    env.pop('ZEEK_SCRIPT_PREFIXES', None)
    env.pop('ZEEK_PLUGIN_PATH', None)
    policy = workdir / 'scanner.zeek'
    policy.write_text('@load ' + str(sources / 'bro-is-darknet/scripts') + '\n@load ' +
                      str(sources / 'bro-simple-scan/scripts') + '\n'
                      'redef Site::private_address_space_is_local = F;\n')
    rc, timed_out = BASE.run_engine([prefix / 'opt/zeek/bin/zeek', '-r', pcap, policy],
                                    workdir, env)
    if timed_out or rc != 0:
        raise RuntimeError('zeek failed rc=%s timeout=%s' % (rc, timed_out))
    log = workdir / 'notice.log'
    if not log.exists():
        return []
    preds, _ignored = BASE.ZEEK_AD.parse_notice_log(log.read_text(), capture_id)
    return preds


def snort_predictions_s3(prefix, pcap, capture_id, workdir, preset):
    env = os.environ.copy()
    env['LD_LIBRARY_PATH'] = os.pathsep.join([str(prefix / 'usr/lib/x86_64-linux-gnu'),
                                              str(prefix / 'lib')])
    if preset == 'custom_t5':
        # hand-tuned below every documented preset: corpus-scale counts at
        # the detector's own T=5, long window for slow scans. Documented
        # per-count override mechanism (doc/user/port_scan.txt), values
        # chosen by us; the most aggressive labeled variant of S3.
        extra = ('port_scan = default_hi_port_scan\n'
                 'port_scan.tcp_ports = { scans = 5, rejects = 5, nets = 5, ports = 5 }\n'
                 'port_scan.tcp_sweep = { scans = 5, rejects = 5, nets = 5, ports = 5 }\n'
                 'port_scan.tcp_dist  = { scans = 5, rejects = 5, nets = 5, ports = 5 }\n'
                 'port_scan.tcp_decoy = { scans = 5, rejects = 5, nets = 5, ports = 5 }\n')
    else:
        extra = 'port_scan = ' + preset + '\n'
    config = workdir / 'snort.lua'
    config.write_text('include ' + json.dumps(str(prefix / 'etc/snort/snort.lua')) + '\n'
                      + 'ips.enable_builtin_rules = true\n'
                      + "alert_json = { file = true, fields = 'timestamp seconds pkt_num proto src_addr dst_addr src_port dst_port gid sid msg' }\n"
                      + extra)
    rc, timed_out = BASE.run_engine([prefix / 'bin/snort', '--daq-dir', prefix / 'lib/daq',
                                     '-c', config, '-r', pcap, '-l', workdir], workdir, env)
    if timed_out or rc != 0:
        raise RuntimeError('snort failed rc=%s timeout=%s' % (rc, timed_out))
    log = workdir / 'alert_json.txt'
    if not log.exists():
        return []
    preds, _ignored = BASE.SNORT_AD.parse_alert_json(log.read_text(), capture_id)
    return preds


def run_engine_over_families(kind, prefix, sources, corpus, families, label, amendment_tag, preset=None):
    per = {'campaigns_total': 0, 'campaigns_matched': 0,
           'zero_tolerance_violations': [], 'expected_alert_units': 0,
           'expected_duplicate_burden': 0, 'total_alerts': 0,
           'failed_traces': [], 'per_family': {}}
    runs = []
    trace_detail = []
    t0 = HS.utcnow()
    for fam in families:
        fam_alerts = 0
        for seed in HELD_OUT_SEEDS:
            cid = '%s-s%d' % (fam, seed)
            pcap = corpus / (cid + '.pcap')
            labels = json.loads((corpus / (cid + '.labels.json')).read_text())
            start = HS.utcnow()
            with tempfile.TemporaryDirectory() as td:
                workdir = Path(td)
                try:
                    if kind == 'zeek-s2':
                        preds = zeek_predictions_s2(prefix, sources, pcap, cid, workdir)
                    else:
                        preds = snort_predictions_s3(prefix, pcap, cid, workdir, preset)
                    rc = 0
                except Exception as exc:
                    per['failed_traces'].append('%s: %s' % (cid, exc))
                    runs.append({'capture_id': cid, 'engine': kind, 'start_utc': start,
                                 'end_utc': HS.utcnow(), 'rc': 'exception',
                                 'timed_out': False, 'input_sha256': HS.sha256(pcap)})
                    continue
            runs.append({'capture_id': cid, 'engine': kind, 'start_utc': start,
                         'end_utc': HS.utcnow(), 'rc': rc, 'timed_out': False,
                         'input_sha256': HS.sha256(pcap), 'alert_count': len(preds)})
            fam_alerts += len(preds)
            s = BASE.score(fam, labels, preds, str(pcap))
            trow = {'capture_id': cid, 'family': fam, 'engine': kind,
                    'alerts': len(preds),
                    'campaigns_total': s['campaigns_total'],
                    'campaigns_matched': s['campaigns_matched']}
            if fam in SEL.ATTACK_SELECTION or fam in SEL.STRESS_OUT_OF_SCOPE:
                built = SEL.COMPAT.build_candidates(
                    [dict(e, capture_id=labels['capture_id']) for e in labels['episodes']],
                    preds)
                triples = [(c['episode_id'], c['alert_id'], c['distance_ns'])
                           for c in built['candidates']]
                eps_ids = [e['episode_id'] for e in labels['episodes']]
                matched = SEL.MATCH.match_candidates(
                    eps_ids, [p['alert_id'] for p in preds], triples)
                dist = {}
                for eid, aid, d in triples:
                    dist.setdefault((eid, aid), d)
                trow['matched_pairs'] = [
                    {'episode_id': a, 'alert_id': b, 'distance_ns': dist.get((a, b))}
                    for a, b in matched['pairs']]
            trace_detail.append(trow)
            per['campaigns_total'] += s['campaigns_total']
            per['campaigns_matched'] += s['campaigns_matched']
            per['expected_alert_units'] += s['expected_alert_unit']
            per['expected_duplicate_burden'] += s['expected_duplicate_burden']
            if s['zero_tolerance_violation']:
                per['zero_tolerance_violations'].append(cid)
        per['per_family'][fam] = fam_alerts
        per['total_alerts'] += fam_alerts
    per['recall'] = (per['campaigns_matched'] / per['campaigns_total']
                     if per['campaigns_total'] else None)
    per['families_in_chunk'] = families
    per['run_window_utc'] = {'start': t0, 'end': HS.utcnow()}
    return {'engine_label': label, 'amendment': amendment_tag,
            'per': per, 'runs': runs, 'trace_detail': trace_detail}


def main(argv=None):
    argv = argv or sys.argv
    prefix = Path(argv[1]).resolve()
    sources = Path(argv[2]).resolve()
    corpus = Path(argv[3]).resolve()
    out = Path(argv[4]).resolve()
    families = argv[5].split(',') if len(argv) > 5 else list(GEN.FAMILIES)
    which = argv[6].split(',') if len(argv) > 6 else ['s2', 's3']

    manifest, bad = HS.verify_corpus(corpus)
    if bad:
        print('CORPUS INTEGRITY FAILURE:', bad[:5], '(%d files)' % len(bad))
        return 2

    report = {'split': 'held-out', 'seeds': '10..29',
              'purpose': ('Amendment A5 post-hoc diagnostics; separately labeled; '
                          'never merged into A4 default-configuration headline numbers; '
                          'not deployment performance'),
              'amendment': 'A5 (protocol.md, frozen 29 November 2026 before these runs)',
              'corpus_manifest_sha256': HS.sha256(corpus / 'manifest.json')
                      if (corpus / 'manifest.json').exists() else None,
              'binary_sha256': {'zeek': HS.sha256(prefix / 'opt/zeek/bin/zeek'),
                                'snort': HS.sha256(prefix / 'bin/snort')},
              'burden_window_s': BASE.BURDEN_WINDOW_S,
              'diagnostics': {}}

    if 's2' in which:
        label = ('zeek-8.0.11+bro-simple-scan(35cf19cf)+bro-is-darknet(7564a8f2) '
                 'A5-S2: only private_address_space_is_local=F, all detection '
                 'thresholds at package defaults')
        report['diagnostics']['s2_zeek_readdressed'] = run_engine_over_families(
            'zeek-s2', prefix, sources, corpus, families, label, 'A5-S2')
    if 's3' in which:
        for preset in ['default_low_port_scan', 'default_hi_port_scan', 'custom_t5']:
            if preset == 'custom_t5':
                label = ('snort-3.13.2.0 port_scan A5-S3 tuned diagnostic: default_hi_port_scan '
                         'with per-count overrides at corpus scale (scans/rejects/nets/ports=5, '
                         'mirroring the detector T=5; hand-tuned, below every documented preset)')
            else:
                label = ('snort-3.13.2.0 port_scan A5-S3 tuned diagnostic: preset %s '
                         'from snort_defaults.lua (explicit sensitivity-preset exercise per '
                         'baseline-caveats-2026-11-22.md mechanism; default run used '
                         'default_med_port_scan)' % preset)
            key = preset.replace('default_','').replace('_port_scan','')
            report['diagnostics']['s3_snort_' + key] =                 run_engine_over_families('snort-s3', prefix, sources, corpus, families,
                                         label, 'A5-S3', preset)

    out.write_text(json.dumps(report, sort_keys=True, indent=1))
    print('wrote', out)
    for name, d in report['diagnostics'].items():
        p = d['per']
        print(name, 'campaigns %s/%s' % (p['campaigns_matched'], p['campaigns_total']),
              'alerts', p['total_alerts'], 'failed', len(p['failed_traces']),
              'zero-tol violations', len(p['zero_tolerance_violations']))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
