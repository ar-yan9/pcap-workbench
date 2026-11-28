#!/usr/bin/env python3
"""Verify the held-out corpus reproduces byte-identically.

Regenerates the held-out split (seeds 10-29, all families) into a fresh
directory and compares every file's SHA-256 against the published
generation manifest (results/raw/heldout-generation-2026-11-26.json).

Usage (from the repository root or anywhere else):

    python3 research/v2/runners/verify_heldout.py OUT

OUT must not exist or must be an empty directory. Exit status 0 means every manifest file
reproduced byte-identically; 1 means a mismatch or a missing/extra file.
The generator's own run manifest (OUT/manifest.json) is expected and is
not part of the comparison.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

V2_ROOT = Path(__file__).resolve().parent.parent
GENERATOR = V2_ROOT / 'generators' / 'synthetic_corpus.py'
MANIFEST = V2_ROOT / 'results' / 'raw' / 'heldout-generation-2026-11-26.json'


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 2
    out = Path(argv[1])
    if out.exists() and any(out.iterdir()):
        print(f'error: {out} is not empty; give a fresh output directory')
        return 2
    out.mkdir(parents=True, exist_ok=True)
    expected = json.loads(MANIFEST.read_text())['per_file_sha256']

    subprocess.run(
        [sys.executable, str(GENERATOR), '--out', str(out),
         '--family', 'all', '--seeds', '10-29'],
        check=True)

    produced = {}
    for path in sorted(out.rglob('*')):
        if path.is_file():
            produced[str(path.relative_to(out))] = sha256(path)
    produced.pop('manifest.json', None)  # the generator's own run manifest

    missing = sorted(set(expected) - set(produced))
    extra = sorted(set(produced) - set(expected))
    mismatched = sorted(k for k in expected.keys() & produced.keys()
                        if expected[k] != produced[k])

    total = len(expected)
    ok = len(expected.keys() & produced.keys()) - len(mismatched)
    print(f'compared {ok + len(mismatched)} of {total} manifest files: '
          f'{ok} byte-identical, {len(mismatched)} mismatched, '
          f'{len(missing)} missing, {len(extra)} extra')
    for label, names in (('MISMATCH', mismatched), ('MISSING', missing),
                         ('EXTRA', extra)):
        for name in names[:20]:
            print(f'{label}: {name}')
    if missing or extra or mismatched:
        print('FAIL')
        return 1
    print(f'PASS - all {total} files byte-identical')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
