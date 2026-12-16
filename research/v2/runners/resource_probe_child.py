#!/usr/bin/env python3
"""Measurement wrapper for the v2 resource suite (Amendment A6).

Runs the frozen detector inside this process through runpy, so the reported
peak is this process's own VmHWM and does not inherit the measuring parent's
resident set at fork time. The detector file is executed unmodified; nothing
here is imported by it, and it is not a detector change.

Prints one line of JSON after the detector's own summary:
  {"peak_vmhwm_kb": ..., "base_vmhwm_kb": ..., "detector_exit": ...}
base_vmhwm_kb is the interpreter plus this wrapper before the detector runs,
so peak minus base is the detector-attributable growth.
"""
import json, runpy, sys


def hwm_kb():
    with open('/proc/self/status') as fh:
        for line in fh:
            if line.startswith('VmHWM:'):
                return int(line.split()[1])
    return None


def main():
    detector, capture, window, threshold = sys.argv[1:5]
    base = hwm_kb()
    sys.argv = [detector, '--capture', capture, '--window', window,
                '--threshold', threshold]
    code = 0
    try:
        runpy.run_path(detector, run_name='__main__')
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 0
    peak = hwm_kb()
    print(json.dumps({'peak_vmhwm_kb': peak, 'base_vmhwm_kb': base,
                      'detector_exit': code}), flush=True)
    return code


if __name__ == '__main__':
    sys.exit(main())
