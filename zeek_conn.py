"""Zeek conn.log import: the same directional flows, read from a log.

Zeek writes one line per connection under a ``#fields`` header that names the
columns. This reader takes the names from that header instead of assuming an
order: column order differs between Zeek versions and site configs, so a
positional parser reads the wrong numbers on the next deployment without ever
failing loudly.

Addresses are kept in the returned flows so the caller can pseudonymize them
the same way it does for a capture; ``summary`` deliberately returns counts
only, so a summary can be shared without exposing who talked to whom.
"""
from __future__ import annotations

import collections

UNSET = '-'
DEFAULT_SEPARATOR = '\t'


def _number(value):
    """A Zeek numeric cell, or 0 when the field is unset or unreadable."""
    if value is None or value == UNSET or value == '':
        return 0
    try:
        return int(value)
    except ValueError:
        try:
            return int(float(value))
        except ValueError:
            return 0


def parse_conn_log(text):
    """Parse a conn.log into rows of dicts, keyed by the ``#fields`` header.

    Returns ``(rows, skipped)``. A line whose column count does not match the
    header is skipped and counted rather than half-read, and lines before the
    first ``#fields`` cannot be read at all, so they count as skipped too.
    """
    rows, skipped, fields = [], 0, None
    separator = DEFAULT_SEPARATOR
    for line in text.splitlines():
        if not line or line.startswith('#'):
            if line.startswith('#separator'):
                parts = line.split(' ', 1)
                if len(parts) == 2:
                    sep = parts[1].strip()
                    separator = '\t' if sep == '\\x09' else sep
            elif line.startswith('#fields'):
                fields = line.split(separator)[1:]
            continue
        if fields is None:
            skipped += 1
            continue
        cells = line.split(separator)
        if len(cells) != len(fields):
            skipped += 1
            continue
        rows.append(dict(zip(fields, cells)))
    return rows, skipped


def conn_flows(text):
    """Directional flows from a conn.log, in the shape the capture path builds.

    One connection is two flows: originator to responder, and the reverse. A
    connection with no reply still appears, with zero packets in that
    direction, because "nobody answered" is the interesting case.
    """
    rows, skipped = parse_conn_log(text)
    flows = {}
    for row in rows:
        proto = (row.get('proto') or '').upper()
        orig = (row.get('id.orig_h'), _number(row.get('id.orig_p')))
        resp = (row.get('id.resp_h'), _number(row.get('id.resp_p')))
        forward = (orig[0], resp[0], orig[1], resp[1], proto)
        reverse = (resp[0], orig[0], resp[1], orig[1], proto)
        for key, packets, octets in (
            (forward, _number(row.get('orig_pkts')), _number(row.get('orig_bytes'))),
            (reverse, _number(row.get('resp_pkts')), _number(row.get('resp_bytes'))),
        ):
            flow = flows.setdefault(key, {'packets': 0, 'ip_bytes': 0, 'connections': 0})
            flow['packets'] += packets
            flow['ip_bytes'] += octets
            flow['connections'] += 1
    return flows, skipped


def summary(text):
    """Counts only: no addresses, no ports, nothing that identifies a host."""
    rows, skipped = parse_conn_log(text)
    protocols = collections.Counter()
    packets = octets = 0
    for row in rows:
        protocols[(row.get('proto') or 'unknown').upper()] += 1
        packets += _number(row.get('orig_pkts')) + _number(row.get('resp_pkts'))
        octets += _number(row.get('orig_bytes')) + _number(row.get('resp_bytes'))
    return {
        'connections': len(rows),
        'protocols': dict(protocols),
        'packets': packets,
        'ip_bytes': octets,
        'unparsed_lines': skipped,
    }
