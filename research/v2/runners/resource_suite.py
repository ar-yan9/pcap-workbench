#!/usr/bin/env python3
"""v2 resource and limit-behaviour suite (Amendment A6).

Measures the frozen v2 detector as a fresh process on six synthetic workloads
at four input sizes: wall time, child CPU time, peak child RSS, exit status,
alert count and cap-exhaustion status. Workloads are generated here from
deterministic seeds; they are resource workloads, not labelled evaluation
traces, and no held-out corpus or baseline engine is touched.

The detector module is never imported for measurement, so the frozen file is
exercised exactly as shipped (its SHA-256 is recorded in the record).

This file produces a record; it does not contain measurements.
"""
import argparse, hashlib, json, os, random, struct, subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
V2 = HERE.parent
sys.path.insert(0, str(V2 / 'generators'))
import synthetic_corpus as gen  # noqa: E402  (pcap frame helpers only)

DETECTOR = V2 / 'detectors' / 'v2_detector.py'
CHILD = HERE / 'resource_probe_child.py'
WINDOW_S = 300
THRESHOLD = 5
SIZES = [10000, 25000, 50000, 100000]
SEEDS = [20261216, 20261217, 20261218]
WARMUP = 1
REPS = 10


def _ip_bytes(a, b, c, d):
    return bytes((a, b, c, d))


def _emit(frames, path):
    """Same byte layout as generators/synthetic_corpus.write_pcap, but built
    with a single join: the generator's incremental bytes concatenation is
    quadratic and makes 100k-packet workloads take over a minute to write."""
    frames.sort(key=lambda x: x[0])
    parts = [struct.pack('<IHHIIII', 0xa1b23c4d, 2, 4, 0, 0, 65535, 1)]
    for tns, frame in frames:
        sec, nsec = divmod(tns, 1_000_000_000)
        parts.append(struct.pack('<IIII', sec, nsec, len(frame), len(frame)))
        parts.append(frame)
    Path(path).write_bytes(b''.join(parts))


def w_benign_sessions(seed, n, path):
    """Complete sessions between 60 fixed host pairs, each source talking to one
    destination on one service port, so neither distinct-port nor
    distinct-destination counts approach T=5 and this workload stays a pure
    per-packet cost test."""
    rng = random.Random(seed ^ 0x1111)
    t = 1_700_000_000_000_000_000
    frames = []
    while len(frames) < n:
        si = rng.randrange(2, 62)
        src = _ip_bytes(203, 0, 113, si)
        dst = _ip_bytes(198, 51, 100, si)
        sport = rng.randrange(32768, 61000)
        dport = (80, 443)[si % 2]
        frames.extend(gen.session(t, src, dst, sport, dport, rng))
        t += rng.randrange(1, 50) * 1_000_000
    _emit(frames[:n], path)


def w_dense_syn_fanout(seed, n, path):
    src = _ip_bytes(192, 0, 2, 2)
    dst = _ip_bytes(198, 51, 100, 2)
    t0 = 1_700_000_000_000_000_000
    frames = []
    for i in range(n):
        t = t0 + i * 1_000_000
        frames.append((t, gen.tcp_frame(src, dst, 40000 + (i % 1000), 1 + (i % 1024), 0x02)))
    _emit(frames, path)


def w_many_keys(seed, n, path):
    dst = _ip_bytes(198, 51, 100, 2)
    t0 = 1_700_000_000_000_000_000
    frames = []
    for i in range(n):
        src = _ip_bytes(10, 0, (i >> 8) & 0xFF, i & 0xFF)
        t = t0 + i * 1_000_000
        frames.append((t, gen.tcp_frame(src, dst, 40000, 1 + (i % 1024), 0x02)))
    _emit(frames, path)


def w_horizontal_fanout(seed, n, path):
    src = _ip_bytes(192, 0, 2, 2)
    t0 = 1_700_000_000_000_000_000
    frames = []
    for i in range(n):
        dst = _ip_bytes(10, 1, (i >> 8) & 0xFF, i & 0xFF)
        t = t0 + i * 1_000_000
        frames.append((t, gen.tcp_frame(src, dst, 40000, 443, 0x02)))
    _emit(frames, path)


def w_slow_repeated(seed, n, path):
    src = _ip_bytes(192, 0, 2, 3)
    dst = _ip_bytes(198, 51, 100, 3)
    t0 = 1_700_000_000_000_000_000
    frames = []
    for i in range(n):
        t = t0 + i * 400_000_000_000
        frames.append((t, gen.tcp_frame(src, dst, 40000, 1 + (i % 16), 0x02)))
    _emit(frames, path)


def w_mixture(seed, n, path):
    rng = random.Random(seed ^ 0x5151)
    t0 = 1_700_000_000_000_000_000
    frames = []
    i = 0
    while len(frames) < n:
        block = i % 4
        for k in range(200):
            if len(frames) >= n:
                break
            t = t0 + len(frames) * 2_000_000
            if block == 0:
                src = _ip_bytes(192, 0, 2, 2 + (k % 60))
                dst = _ip_bytes(198, 51, 100, 2 + (k % 60))
                frames.append((t, gen.tcp_frame(src, dst, 40000 + (k % 500), 1 + (k % 1024), 0x02)))
            elif block == 1:
                src = _ip_bytes(203, 0, 113, 2 + (k % 60))
                dst = _ip_bytes(198, 51, 100, 40 + (k % 20))
                frames.append(gen.session(t, src, dst, rng.randrange(32768, 61000), 443, rng)[0])
            elif block == 2:
                src = _ip_bytes(192, 0, 2, 30)
                dst = _ip_bytes(10, 2, (k >> 8) & 0xFF, k & 0xFF)
                frames.append((t, gen.tcp_frame(src, dst, 40000, 443, 0x02)))
            else:
                src = _ip_bytes(192, 0, 2, 31)
                dst = _ip_bytes(198, 51, 100, 50)
                frames.append((t, gen.tcp_frame(src, dst, 40000, 1 + (k % 8), 0x29)))
        i += 1
    _emit(frames[:n], path)


WORKLOADS = {
    'benign-sessions': w_benign_sessions,
    'dense-syn-fanout': w_dense_syn_fanout,
    'many-keys': w_many_keys,
    'horizontal-fanout': w_horizontal_fanout,
    'slow-repeated': w_slow_repeated,
    'mixture': w_mixture,
}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def run_once(capture):
    """One fresh child process, measured from outside.

    Wall time comes from the parent clock and CPU from the child rusage. Peak
    memory is reported by the child itself (runners/resource_probe_child.py),
    because rusage ru_maxrss and an inherited /proc VmHWM both carry the
    measuring parent's resident set at fork time.
    """
    argv = [sys.executable, str(CHILD), str(DETECTOR), str(capture),
            str(WINDOW_S), str(THRESHOLD)]
    out_path = '/tmp/.rs-out-%d' % os.getpid()
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    t0 = time.perf_counter()
    pid = os.fork()
    if pid == 0:                                  # child
        try:
            os.dup2(fd, 1)
            os.dup2(fd, 2)
            os.close(fd)
            os.execv(sys.executable, argv)
        finally:
            os._exit(127)
    os.close(fd)
    _, status, ru = os.wait4(pid, 0)
    wall = time.perf_counter() - t0
    exit_code = os.waitstatus_to_exitcode(status)
    out = open(out_path, 'rb').read()
    os.unlink(out_path)
    summary, probe = None, None
    for line in out.decode('utf-8', 'replace').splitlines():
        line = line.strip()
        if not line.startswith('{'):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if 'peak_vmhwm_kb' in obj:
            probe = obj
        elif '"probes_seen"' in line:
            summary = obj
    probe = probe or {}
    return {
        'wall_s': round(wall, 6),
        'cpu_s': round(ru.ru_utime + ru.ru_stime, 6),
        'peak_vmhwm_kb': probe.get('peak_vmhwm_kb'),
        'base_vmhwm_kb': probe.get('base_vmhwm_kb'),
        'exit_code': exit_code,
        'stdout_bytes': len(out),
        'alerts': (summary or {}).get('alerts'),
        'probes_seen': (summary or {}).get('probes_seen'),
        'caps_exhausted': (summary or {}).get('caps_exhausted'),
        'exhausted_on': (summary or {}).get('exhausted_on'),
        'summary_parsed': summary is not None,
        'probe_parsed': bool(probe),
    }


def median(xs):
    s = sorted(xs)
    n = len(s)
    if n == 0:
        return None
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', required=True)
    ap.add_argument('--workdir', required=True)
    ap.add_argument('--sizes', default=','.join(str(s) for s in SIZES))
    ap.add_argument('--seeds', default=','.join(str(s) for s in SEEDS))
    ap.add_argument('--reps', type=int, default=REPS)
    ap.add_argument('--warmup', type=int, default=WARMUP)
    ap.add_argument('--workloads', default=','.join(WORKLOADS))
    args = ap.parse_args(argv)

    sizes = [int(s) for s in args.sizes.split(',') if s]
    seeds = [int(s) for s in args.seeds.split(',') if s]
    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)

    record = {
        'suite': 'v2 resource and limit behaviour, Amendment A6',
        'run_date_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'detector': str(DETECTOR.relative_to(V2.parent.parent)),
        'detector_sha256': sha256_file(DETECTOR),
        'generator_version': gen.GENERATOR_VERSION,
        'spec_version': gen.SPEC_VERSION,
        'operating_point': {'W': WINDOW_S, 'T': THRESHOLD},
        'sizes_packets': sizes,
        'seeds': seeds,
        'repetitions_measured': args.reps,
        'warmup_runs_per_cell': args.warmup,
        'thread_policy': 'single-threaded child per measurement, one measurement at a time, no concurrency',
        'python': sys.version.split()[0],
        'platform': os.uname().sysname + ' ' + os.uname().machine,
        'cpu_count': os.cpu_count(),
        'workloads': {},
        'cells': [],
        'notes': [
            'Each measurement is a fresh child process running the frozen detector unchanged.',
            'Peak memory is reported by the measured child itself (VmHWM after exec); rusage ru_maxrss and an inherited VmHWM both carry the parent resident set at fork time and are not used. detector_growth_kb = peak - interpreter baseline.',
            'Active-key and retained-probe peaks are not instrumented in the frozen detector; RSS covers memory and cap status is reported per run.',
            'Workloads are synthetic resource inputs, not labelled evaluation traces and not part of the held-out corpus.',
        ],
    }

    for wname in [w.strip() for w in args.workloads.split(',') if w.strip()]:
        builder = WORKLOADS[wname]
        record['workloads'][wname] = {'builder': builder.__name__, 'doc': (builder.__doc__ or '').strip()}
        for n in sizes:
            for seed in seeds:
                cap = workdir / ('%s-%d-%d.pcap' % (wname, n, seed))
                if not cap.exists():
                    builder(seed, n, cap)
                for _ in range(args.warmup):
                    run_once(cap)
                runs = [run_once(cap) for _ in range(args.reps)]
                walls = [r['wall_s'] for r in runs]
                rss = [r['peak_vmhwm_kb'] for r in runs if r['peak_vmhwm_kb']]
                grow = [r['peak_vmhwm_kb'] - r['base_vmhwm_kb'] for r in runs
                        if r['peak_vmhwm_kb'] and r['base_vmhwm_kb']]
                cell = {
                    'workload': wname,
                    'size_packets': n,
                    'seed': seed,
                    'capture': cap.name,
                    'capture_bytes': cap.stat().st_size,
                    'capture_sha256': sha256_file(cap),
                    'runs': runs,
                    'median_wall_s': round(median(walls), 6),
                    'min_wall_s': min(walls),
                    'max_wall_s': max(walls),
                    'median_cpu_s': round(median([r['cpu_s'] for r in runs]), 6),
                    'median_peak_vmhwm_kb': median(rss),
                    'max_peak_vmhwm_kb': max(rss) if rss else None,
                    'median_detector_growth_kb': median(grow),
                    'median_base_vmhwm_kb': median([r['base_vmhwm_kb'] for r in runs
                                                    if r['base_vmhwm_kb']]),
                    'median_packets_per_s': round(n / median(walls), 1) if median(walls) else None,
                    'exit_codes': sorted({r['exit_code'] for r in runs}),
                    'alerts': sorted({r['alerts'] for r in runs}),
                    'caps_exhausted': sorted({r['caps_exhausted'] for r in runs}),
                }
                record['cells'].append(cell)
                print('%-18s %6d %9d wall=%7.3f rss=%7d MB alerts=%s caps=%s' % (
                    wname, n, seed, cell['median_wall_s'],
                    int(cell['median_peak_vmhwm_kb'] / 1024), cell['alerts'], cell['caps_exhausted']),
                    flush=True)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, 'w') as fh:
        json.dump(record, fh, indent=1, sort_keys=True)
    print('wrote %s' % out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
