#!/usr/bin/env python3
"""Offline classic-PCAP/PCAPNG investigation. No sniffing, network calls or payload export."""
import argparse
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
import hashlib
import hmac
from html import escape
import ipaddress
import json
from pathlib import Path
import secrets
import struct
import sys

import zeek_conn

MAGIC = {b'\xd4\xc3\xb2\xa1': ('<', 1000000), b'\xa1\xb2\xc3\xd4': ('>', 1000000),
         b'\x4d\x3c\xb2\xa1': ('<', 1000000000), b'\xa1\xb2\x3c\x4d': ('>', 1000000000)}
PCAPNG_MAGIC = b'\x0a\x0d\x0d\x0a'
PCAPNG_ORDERS = {b'\x4d\x3c\x2b\x1a': '<', b'\x1a\x2b\x3c\x4d': '>'}
PCAPNG_MAX_BLOCK = 16*1024*1024 + 4096
PCAPNG_MAX_SECTIONS = 4096


def read_capture(path, max_packets=100000, max_bytes=64*1024*1024):
    """Bounded classic PCAP / multi-section PCAPNG reader; record numbers are the evidence references."""
    with Path(path).open('rb') as stream:
        magic = stream.read(4)
        if magic in MAGIC:
            return _read_classic(stream, magic, max_packets, max_bytes)
        if magic == PCAPNG_MAGIC:
            return _read_pcapng(stream, max_packets, max_bytes)
    raise ValueError('Expected classic PCAP or PCAPNG, not another format')


def _read_classic(stream, magic, max_packets, max_bytes):
    packets, notices = [], []
    header = stream.read(20)
    if len(header) != 20:
        raise ValueError('Expected classic PCAP or PCAPNG, not another format')
    order, resolution = MAGIC[magic]
    major, minor, _, _, snaplen, linktype = struct.unpack(order+'HHIIII', header)
    if (major, minor) != (2, 4) or linktype != 1 or not 0 < snaplen <= 16*1024*1024:
        raise ValueError('Requires PCAP 2.4, Ethernet link type 1 and a bounded snap length')
    consumed = 24
    while True:
        record = stream.read(16)
        if not record:
            break
        number = len(packets) + 1
        if number > max_packets:
            notices.append('Packet limit reached; remaining records not analyzed')
            break
        if len(record) != 16:
            notices.append('Truncated record header at packet %d' % number)
            break
        sec, fraction, captured, original = struct.unpack(order+'IIII', record)
        if fraction >= resolution or captured > snaplen or captured > original:
            notices.append('Invalid record metadata at packet %d' % number)
            break
        consumed += 16 + captured
        if consumed > max_bytes:
            notices.append('Byte limit reached; remaining records not analyzed')
            break
        data = stream.read(captured)
        if len(data) != captured:
            notices.append('Truncated record data at packet %d' % number)
            break
        packets.append({'number': number, 'time_ns': sec*1000000000 + fraction*(1000000000//resolution),
                        'data': data, 'captured': captured, 'original': original})
    return packets, notices, 'pcap'


def _pcapng_options(order, data):
    """Bounded option reader; yields (code, value) pairs."""
    cursor = 0
    while cursor + 4 <= len(data):
        code, length = struct.unpack(order+'HH', data[cursor:cursor+4])
        cursor += 4
        if code == 0:
            break
        if cursor + length > len(data):
            break
        yield code, data[cursor:cursor+length]
        cursor += length + (-length % 4)


def _read_pcapng(stream, max_packets, max_bytes):
    """All sections: Ethernet interfaces, Enhanced Packet Blocks, micro/nanosecond time."""
    packets, notices = [], []
    prologue = stream.read(8)
    if len(prologue) != 8 or prologue[4:] not in PCAPNG_ORDERS:
        raise ValueError('Expected classic PCAP or PCAPNG, not another format')
    order = PCAPNG_ORDERS[prologue[4:]]
    total = struct.unpack(order+'I', prologue[:4])[0]
    if total < 28 or total > PCAPNG_MAX_BLOCK:
        raise ValueError('Malformed PCAPNG section header')
    rest = stream.read(total-12)
    if len(rest) != total-12 or struct.unpack(order+'I', rest[-4:])[0] != total:
        raise ValueError('Malformed PCAPNG section header')
    if struct.unpack(order+'H', rest[0:2])[0] != 1:
        raise ValueError('Requires PCAPNG major version 1')
    consumed = total
    interfaces, skipped = [], Counter()
    sections = 1
    while True:
        head = stream.read(8)
        if not head:
            break
        if len(head) != 8:
            notices.append('Truncated PCAPNG block header')
            break
        block_type, total = struct.unpack(order+'II', head)
        if block_type == 0x0A0D0D0A:
            if sections >= PCAPNG_MAX_SECTIONS:
                notices.append('Section limit reached; remaining sections not analyzed')
                break
            # A new section restarts the interface table and may change byte order.
            bom = stream.read(4)
            if len(bom) != 4 or bom not in PCAPNG_ORDERS:
                notices.append('Malformed PCAPNG section header')
                break
            new_order = PCAPNG_ORDERS[bom]
            total = struct.unpack(new_order+'I', head[4:])[0]
            if total < 28 or total > PCAPNG_MAX_BLOCK:
                notices.append('Malformed PCAPNG section header')
                break
            body = stream.read(total-12)
            if len(body) != total-12 or struct.unpack(new_order+'I', body[-4:])[0] != total:
                notices.append('Malformed PCAPNG section header')
                break
            consumed += total
            if consumed > max_bytes:
                notices.append('Byte limit reached; remaining blocks not analyzed')
                break
            if struct.unpack(new_order+'H', body[:2])[0] != 1:
                notices.append('Unsupported PCAPNG major version in a later section; remaining data not analyzed')
                break
            order = new_order
            interfaces = []
            sections += 1
            continue
        if total < 12 or total > PCAPNG_MAX_BLOCK:
            notices.append('Malformed PCAPNG block length')
            break
        body = stream.read(total-8)
        if len(body) != total-8:
            notices.append('Truncated PCAPNG block data')
            break
        if struct.unpack(order+'I', body[-4:])[0] != total:
            notices.append('Malformed PCAPNG block length')
            break
        consumed += total
        if consumed > max_bytes:
            notices.append('Byte limit reached; remaining blocks not analyzed')
            break
        body = body[:-4]
        if block_type == 1:
            if len(body) < 8:
                notices.append('Malformed PCAPNG interface description')
                break
            linktype, _, snaplen = struct.unpack(order+'HHI', body[:8])
            if linktype != 1:
                interfaces.append(('skip', 'non-ethernet-interface'))
                continue
            if snaplen > 16*1024*1024:
                interfaces.append(('skip', 'unbounded-snap-length'))
                continue
            resolution, state = 1000000, 'ok'
            for code, value in _pcapng_options(order, body[8:]):
                if code == 9 and len(value) >= 1:
                    if value[0] in (6, 9):
                        resolution = 10**value[0]
                    else:
                        state = 'skip'
            if state == 'ok':
                interfaces.append(('ok', snaplen, resolution))
            else:
                interfaces.append(('skip', 'unsupported-timestamp-resolution'))
        elif block_type == 6:
            number = len(packets) + 1
            if number > max_packets:
                notices.append('Packet limit reached; remaining records not analyzed')
                break
            if len(body) < 20:
                notices.append('Malformed PCAPNG packet block at packet %d' % number)
                break
            interface, high, low, captured, original = struct.unpack(order+'IIIII', body[:20])
            if interface >= len(interfaces):
                skipped['unknown-interface'] += 1
                continue
            entry = interfaces[interface]
            if entry[0] == 'skip':
                skipped[entry[1]] += 1
                continue
            _, snaplen, resolution = entry
            if captured > original or (snaplen and captured > snaplen) or 20+captured > len(body):
                notices.append('Invalid record metadata at packet %d' % number)
                break
            timestamp = (high << 32) | low
            packets.append({'number': number, 'time_ns': timestamp*(1000000000//resolution),
                            'data': body[20:20+captured], 'captured': captured, 'original': original})
        elif block_type == 3:
            skipped['simple-packet-blocks'] += 1
        else:
            skipped['other-blocks'] += 1
    labels = {'non-ethernet-interface': 'Skipped %d enhanced packet block(s) on non-Ethernet interface(s)',
              'unbounded-snap-length': 'Skipped %d enhanced packet block(s) on interface(s) with an unbounded snap length',
              'unsupported-timestamp-resolution': 'Skipped %d enhanced packet block(s) with an unsupported timestamp resolution (only micro/nanosecond supported)',
              'unknown-interface': 'Skipped %d enhanced packet block(s) referencing an unknown interface',
              'simple-packet-blocks': 'Skipped %d simple packet block(s); they carry no timestamps',
              'other-blocks': 'Skipped %d other PCAPNG block(s) (name resolution, statistics or unknown types)'}
    for reason, count in skipped.items():
        if count:
            notices.append(labels[reason] % count)
    return packets, notices, 'pcapng'


def _dns_name(data, cursor, max_hops=16):
    """One RFC 1035 name at cursor, following compression pointers safely.

    Returns (lowercase name bytes, cursor after the wire form) or None.
    Pointer targets are visited at most once and hops are capped, so loops
    and pointer chains cannot hang decoding; the reassembled name keeps the
    253-byte wire limit. Extended labels (0x40/0x80) stay unsupported.
    """
    labels, seen, end = [], set(), None
    while True:
        if cursor >= len(data):
            return None
        size = data[cursor]
        if size & 0xC0 == 0xC0:
            if cursor+2 > len(data):
                return None
            target = ((size & 0x3F) << 8) | data[cursor+1]
            if target in seen or len(seen) >= max_hops:
                return None
            seen.add(target)
            if end is None:
                end = cursor+2
            cursor = target
            continue
        if size & 0xC0:
            return None
        cursor += 1
        if size == 0:
            break
        if cursor+size > len(data):
            return None
        labels.append(data[cursor:cursor+size])
        cursor += size
    name = b'.'.join(labels)
    if not name or len(name) > 253:
        return None
    return name.lower(), (cursor if end is None else end)


def dns_questions(data, max_questions=64):
    """All questions in one DNS query message. Never expose text in a report.

    Responses and messages whose questions run past max_questions or stop
    parsing mid-way still yield the questions decoded so far.
    """
    if len(data) < 12:
        return []
    _, flags, count, _, _, _ = struct.unpack('!6H', data[:12])
    if flags & 0x8000:
        return []
    found, cursor = [], 12
    for _ in range(min(count, max_questions)):
        decoded = _dns_name(data, cursor)
        if decoded is None or decoded[1]+4 > len(data):
            break
        name, cursor = decoded
        found.append((name, struct.unpack('!H', data[cursor:cursor+2])[0]))
        cursor += 4
    return found



ICMP_TYPES = {
    1: {0: 'echo-reply', 3: 'destination-unreachable', 8: 'echo-request', 11: 'time-exceeded'},
    58: {1: 'destination-unreachable', 2: 'packet-too-big', 3: 'time-exceeded',
         128: 'echo-request', 129: 'echo-reply'},
}


def icmp_type_name(protocol, icmp_type):
    """The message name for an ICMP type, or 'other' for the ones not listed."""
    return ICMP_TYPES[protocol].get(icmp_type, 'other')


def decode_packet(packet):
    data = packet['data']
    if len(data) < 14:
        return None, 'malformed-ethernet'
    kind = struct.unpack('!H', data[12:14])[0]
    offset = 14
    # Up to two VLAN tags; deeper nesting is intentionally unsupported.
    for _ in range(2):
        if kind not in (0x8100, 0x88a8):
            break
        if offset+4 > len(data):
            return None, 'malformed-vlan'
        kind = struct.unpack('!H', data[offset+2:offset+4])[0]
        offset += 4
    ip = data[offset:]
    if kind == 0x0800:
        if len(ip) < 20 or ip[0] >> 4 != 4:
            return None, 'malformed-ipv4'
        length = (ip[0] & 15)*4
        total = struct.unpack('!H', ip[2:4])[0]
        if length < 20 or total < length or len(ip) < total:
            return None, 'malformed-or-truncated-ipv4'
        fragment = struct.unpack('!H', ip[6:8])[0]
        if fragment & 0x3fff:
            return None, 'fragmented-ipv4'
        protocol = ip[9]
        src, dst = ip[12:16], ip[16:20]
        payload = ip[length:total]
    elif kind == 0x86dd:
        if len(ip) < 40 or ip[0] >> 4 != 6:
            return None, 'malformed-ipv6'
        payload_length = struct.unpack('!H', ip[4:6])[0]
        total = 40 + payload_length
        if len(ip) < total:
            return None, 'malformed-or-truncated-ipv6'
        protocol = ip[6]
        if protocol == 44:
            return None, 'fragmented-ipv6'
        if protocol not in (6, 17, 58):
            return None, 'unsupported-ipv6-next-header'
        src, dst = ip[8:24], ip[24:40]
        payload = ip[40:total]
    else:
        return None, 'unsupported-network-type'
    if protocol in (1, 58):
        # ICMP has no ports, so it makes no flow, but it is evidence: a scan is
        # often answered by unreachable or time-exceeded replies, and dropping
        # these into "unsupported-transport" hid that completely.
        if len(payload) < 8:
            return None, 'malformed-icmp'
        return {'number': packet['number'], 'time_ns': packet['time_ns'],
                'src': str(ipaddress.ip_address(src)), 'dst': str(ipaddress.ip_address(dst)),
                'bytes': total, 'protocol': 'ICMP' if protocol == 1 else 'ICMPv6',
                'icmp_type': icmp_type_name(protocol, payload[0])}, None
    event = {'number': packet['number'], 'time_ns': packet['time_ns'],
             'src': str(ipaddress.ip_address(src)), 'dst': str(ipaddress.ip_address(dst)),
             'bytes': total, 'protocol': 'TCP' if protocol == 6 else 'UDP' if protocol == 17 else str(protocol)}
    if protocol == 6:
        if len(payload) < 20:
            return None, 'malformed-tcp'
        tcp_length = (payload[12] >> 4)*4
        if tcp_length < 20 or tcp_length > len(payload):
            return None, 'malformed-tcp'
        event.update(sport=struct.unpack('!H',payload[:2])[0], dport=struct.unpack('!H',payload[2:4])[0],
                     syn=bool(payload[13] & 2), ack=bool(payload[13] & 16),
                     fin=bool(payload[13] & 1), rst=bool(payload[13] & 4),
                     psh=bool(payload[13] & 8), urg=bool(payload[13] & 32))
    elif protocol == 17:
        if len(payload) < 8:
            return None, 'malformed-udp'
        udp_length = struct.unpack('!H',payload[4:6])[0]
        if udp_length < 8 or udp_length > len(payload):
            return None, 'malformed-udp'
        event.update(sport=struct.unpack('!H',payload[:2])[0], dport=struct.unpack('!H',payload[2:4])[0])
        if event['dport'] == 53:
            found = dns_questions(payload[8:udp_length])
            if found:
                event['dns_questions'] = found
    else:
        return None, 'unsupported-transport'
    return event, None


def iso(time_ns):
    return datetime.fromtimestamp(time_ns/1000000000, timezone.utc).isoformat()


def iso_seconds(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat()


def _seconds(value):
    """A Zeek timestamp cell as a float, or None when it is unset or unreadable."""
    if value is None or value in ('', '-'):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _port(value):
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return 0


def zeek_scan_alerts(rows, window, ports, pseudonym):
    """The same sliding-window rule as the capture path, over connection records.

    A conn.log row is one connection with its own timestamp, so the rule counts
    distinct responder ports per originator/target pair inside the window. It
    cannot see SYN flags the way a capture can, so a pair that talks to many
    ports is reported whether or not those connections completed; that is a
    weaker signal, and the alert says so by naming the connections as evidence
    rather than packets.
    """
    queues, last_alert, alerts = defaultdict(deque), {}, []
    timed = [(ts, row) for ts, row in ((_seconds(row.get('ts')), row) for row in rows) if ts is not None]
    for ts, row in sorted(timed, key=lambda item: (item[0], str(item[1].get('uid', '')))):
        orig, resp = row.get('id.orig_h'), row.get('id.resp_h')
        if not orig or not resp:
            continue
        pair = (orig, resp)
        queue = queues[pair]
        while queue and ts - queue[0][0] > window:
            queue.popleft()
        queue.append((ts, _port(row.get('id.resp_p')), row.get('uid') or ''))
        distinct = {port for _, port, _ in queue}
        previous = last_alert.get(pair)
        if len(distinct) >= ports and (previous is None or queue[0][0] > previous):
            last_alert[pair] = ts
            alerts.append({'rule': 'possible-port-scan', 'severity': 'medium',
                           'source': pseudonym('ip', orig), 'target': pseudonym('ip', resp),
                           'distinct_destination_ports': len(distinct),
                           'detected_at': iso_seconds(ts),
                           'evidence_connections': [uid for _, _, uid in queue if uid]})
    return alerts


def pseudonymizer():
    """A per-report label maker: one address reads the same inside a report and
    differently in the next, and no raw address is ever exported."""
    key = secrets.token_bytes(32)
    def pseudonym(kind, value):
        raw = value if isinstance(value, bytes) else value.encode()
        return kind+'-'+hmac.new(key, kind.encode()+b'\0'+raw, hashlib.sha256).hexdigest()[:16]
    return pseudonym


def investigate(path, window=60, ports=10, max_packets=100000, max_bytes=64*1024*1024, top=20, sort_by='bytes'):
    if sort_by not in ('bytes', 'packets'):
        raise ValueError('Invalid analysis limits')
    if window <= 0 or ports < 2 or max_packets <= 0 or max_bytes < 24 or top < 1 or top > 100:
        raise ValueError('Invalid analysis limits')
    packets, notices, capture_format = read_capture(path, max_packets, max_bytes)
    skipped, protocols, icmp_types, tcp_flags = Counter(), Counter(), Counter(), Counter()
    events = []
    for packet in packets:
        event, reason = decode_packet(packet)
        if reason:
            skipped[reason] += 1
        else:
            events.append(event)
            protocols[event['protocol']] += 1
            if 'icmp_type' in event:
                icmp_types[event['icmp_type']] += 1
            if event['protocol'] == 'TCP':
                # Flags are counted, not inferred: a scan answered with resets
                # and a scan answered by nothing look the same in flow counts.
                for flag in ('syn', 'ack', 'fin', 'rst', 'psh', 'urg'):
                    if event[flag]:
                        tcp_flags[flag] += 1
                if event['syn'] and event['ack']:
                    tcp_flags['syn_ack'] += 1
    # How long the capture covers, and how fast it is: a 5-minute capture with
    # 40 packets and a 5-second one with 40 packets are different investigations.
    if events:
        first_ns = min(event['time_ns'] for event in events)
        last_ns = max(event['time_ns'] for event in events)
        span_seconds = (last_ns - first_ns) / 1_000_000_000
    else:
        first_ns = last_ns = None
        span_seconds = 0.0
    pseudonym = pseudonymizer()
    flows, queries = {}, Counter()
    queues, last_alert, alerts = defaultdict(deque), {}, []
    for event in sorted(events, key=lambda e:(e['time_ns'], e['number'])):
        if 'sport' not in event:
            continue  # ICMP has no ports, so it belongs in the counts but in no flow
        identity = (event['src'],event['dst'],event['sport'],event['dport'],event['protocol'])
        if identity not in flows:
            flows[identity] = {'packets':0, 'ip_bytes':0, 'first':event['time_ns'], 'last':event['time_ns']}
        flow = flows[identity]
        flow['packets'] += 1
        flow['ip_bytes'] += event['bytes']
        flow['last'] = event['time_ns']
        for name, query_type in event.get('dns_questions', ()):
            queries[(name,query_type)] += 1
        if event['protocol'] == 'TCP' and event['syn'] and not event['ack']:
            pair=(event['src'],event['dst'])
            queue=queues[pair]
            while queue and event['time_ns']-queue[0]['time_ns'] > window*1000000000:
                queue.popleft()
            queue.append(event)
            unique={e['dport'] for e in queue}
            # One alert per burst, not one per pair per report: once every
            # packet of the earlier burst has slid out of the window, what is
            # left is a new burst and it gets its own alert with its own
            # evidence, instead of being hidden behind the first one.
            previous = last_alert.get(pair)
            if len(unique) >= ports and (previous is None or queue[0]['time_ns'] > previous):
                last_alert[pair] = event['time_ns']
                alerts.append({'rule':'possible-port-scan', 'severity':'medium',
                               'source':pseudonym('ip',pair[0]), 'target':pseudonym('ip',pair[1]),
                               'distinct_destination_ports':len(unique), 'detected_at':iso(event['time_ns']),
                               'evidence_packets':[e['number'] for e in queue]})
    convs = {}
    for (a, b, sp, dp, protocol), f in flows.items():
        lo, hi = sorted([(a, sp), (b, dp)])
        conv_key = (protocol, lo, hi)
        conv = convs.setdefault(conv_key, {'forward': None, 'reverse': None})
        direction = 'forward' if (a, sp) == lo else 'reverse'
        conv[direction] = f
    conv_rows = []
    one_way = 0
    for (protocol, lo, hi), conv in convs.items():
        fwd, rev = conv['forward'], conv['reverse']
        answered = fwd is not None and rev is not None
        if not answered:
            one_way += 1
        if fwd and (not rev or fwd['first'] <= rev['first']):
            initiator = 'a'
        else:
            initiator = 'b'
        firsts = [s['first'] for s in (fwd, rev) if s]
        lasts = [s['last'] for s in (fwd, rev) if s]
        conv_rows.append({'peer_a': pseudonym('ip', lo[0]), 'port_a': lo[1],
                          'peer_b': pseudonym('ip', hi[0]), 'port_b': hi[1],
                          'protocol': protocol,
                          'packets_a_to_b': fwd['packets'] if fwd else 0,
                          'packets_b_to_a': rev['packets'] if rev else 0,
                          'bytes_a_to_b': fwd['ip_bytes'] if fwd else 0,
                          'bytes_b_to_a': rev['ip_bytes'] if rev else 0,
                          'first': iso(min(firsts)), 'last': iso(max(lasts)),
                          'initiator': initiator, 'answered': answered})
    conv_rows.sort(key=lambda r: (-(r['bytes_a_to_b'] + r['bytes_b_to_a']),
                                  r['peer_a'], r['port_a'], r['peer_b'], r['port_b']))
    if sort_by == 'packets':
        ranked = sorted(flows.items(), key=lambda item: (-item[1]['packets'], item[0]))[:top]
    else:
        ranked = sorted(flows.items(),key=lambda item:(-item[1]['ip_bytes'],item[0]))[:top]
    flow_rows=[{'source':pseudonym('ip',a),'target':pseudonym('ip',b), 'source_port':sp,'target_port':dp,
                'protocol':protocol,'packets':f['packets'],'ip_bytes':f['ip_bytes'],
                'first':iso(f['first']),'last':iso(f['last'])} for (a,b,sp,dp,protocol),f in ranked]
    dns_rows=[{'name':pseudonym('dns',name),'query_type':qt,'queries':count}
              for (name,qt),count in queries.most_common(top)]
    # Who moved the traffic. A flow list answers "what talked"; this answers
    # "who was busy", which is the first question about a capture nobody has
    # seen before. Ports are kept apart by direction: a host that contacts many
    # ports is not the same finding as a host that serves many.
    host_stats = {}
    for event in events:
        if 'sport' not in event:
            continue
        for addr, peer, contacted, served in (
                (event['src'], event['dst'], event['dport'], None),
                (event['dst'], event['src'], None, event['sport'])):
            host = host_stats.setdefault(addr, {'packets': 0, 'ip_bytes': 0,
                                                'contacted': set(), 'served': set(),
                                                'peers': set()})
            host['packets'] += 1
            host['ip_bytes'] += event['bytes']
            if contacted is not None:
                host['contacted'].add(contacted)
            if served is not None:
                host['served'].add(served)
            host['peers'].add(peer)
    host_rows = [{'host': pseudonym('ip', addr), 'packets': host['packets'],
                  'ip_bytes': host['ip_bytes'], 'ports_contacted': len(host['contacted']),
                  'ports_served': len(host['served']), 'peers': len(host['peers'])}
                 for addr, host in sorted(host_stats.items(),
                                          key=lambda kv: (-kv[1]['ip_bytes'], kv[0]))[:top]]
    report = {'stats':{'capture_records':len(packets),'capture_format':capture_format,'decoded_packets':len(events),
                     'protocol_packets':dict(protocols), 'icmp_types':dict(icmp_types),
                     'tcp_flags':dict(tcp_flags),
                     'first_packet':iso(first_ns) if first_ns is not None else None,
                     'last_packet':iso(last_ns) if last_ns is not None else None,
                     'duration_seconds':round(span_seconds, 3),
                     'packets_per_second':(round(len(events)/span_seconds, 2)
                                           if span_seconds > 0 else None),
                     'skipped_by_reason':dict(skipped),
                     'total_directional_flows':len(flows),'conversations':len(convs),
                     'one_way_conversations':one_way,'dns_questions':sum(queries.values()),
                     'snaplen_truncated_records':sum(p['captured']<p['original'] for p in packets)},
            'top_flows':flow_rows, 'hosts':host_rows, 'conversations':conv_rows[:top], 'dns_queries':dns_rows,
            'alerts':alerts,'notices':notices,
            'settings':{'window_seconds':window,'port_threshold':ports,'top':top,'sort_by':sort_by},
            'scope':'Classic PCAP and PCAPNG Ethernet IPv4/IPv6 TCP/UDP only. Conversations pair reversed five-tuples only; no stream reassembly or payload export. Per-report pseudonyms. Heuristics, not confirmed attacks.'}
    report['timeline'] = report_timeline(report)
    return report


ZEEK_SCOPE = ('Zeek conn.log only. Counts and pseudonymized directional flows; '
              'no payload, no addresses, no capture decoding. The scan rule runs '
              'on connections and their timestamps, so it cannot see SYN flags '
              'and cannot tell a refused connection from a completed one.')


def zeek_report(text, limit=20, window=60, ports=10):
    """A report built from a Zeek conn.log instead of a capture.

    The keys are named for what they are rather than borrowed from the capture
    report: a log gives connections, not decoded packets, and calling them
    decoded would be a lie a reader could not check. Flows are pseudonymized
    with the same per-report scheme, so a log report and a capture report can
    both be shared without leaking addresses.
    """
    summary = zeek_conn.summary(text)
    flows, skipped = zeek_conn.conn_flows(text)
    rows, _ = zeek_conn.parse_conn_log(text)
    pseudonym = pseudonymizer()
    alerts = zeek_scan_alerts(rows, window, ports, pseudonym)
    ranked = sorted(flows.items(), key=lambda kv: (-kv[1]['packets'], -kv[1]['ip_bytes']))[:limit]
    top_flows = [{'source': pseudonym('ip', key[0]), 'target': pseudonym('ip', key[1]),
                  'source_port': key[2], 'target_port': key[3], 'protocol': key[4],
                  'packets': flow['packets'], 'ip_bytes': flow['ip_bytes'],
                  'connections': flow['connections']}
                 for key, flow in ranked]
    report = {
        'stats': {'source': 'zeek-conn', 'connections': summary['connections'],
                  'protocols': summary['protocols'], 'packets': summary['packets'],
                  'ip_bytes': summary['ip_bytes'], 'directional_flows': len(flows),
                  'unparsed_lines': summary['unparsed_lines']},
        'top_flows': top_flows,
        'alerts': alerts,
        'notices': [],
        'settings': {'window_seconds': window, 'port_threshold': ports},
        'scope': ZEEK_SCOPE,
    }
    report['timeline'] = report_timeline(report)
    return report


def report_timeline(report):
    """The moments worth putting in order: when each alert fired and when each
    of the top flows first appeared, oldest first. A report split into tables
    makes a reader reconstruct the order by hand; this says it once."""
    if report.get('timeline') is not None:
        return report['timeline']
    events = []
    for alert in report['alerts']:
        if alert.get('detected_at'):
            events.append((alert['detected_at'], 'alert',
                           '%s %s -> %s' % (alert['rule'], alert['source'], alert['target'])))
    for flow in report['top_flows']:
        if flow.get('first'):
            events.append((flow['first'], 'flow',
                           '%s:%s -> %s:%s %s' % (flow['source'], flow['source_port'],
                                                  flow['target'], flow['target_port'],
                                                  flow['protocol'])))
    return sorted(events, key=lambda event: (event[0], event[1], event[2]))


def report_tables(report):
    """The facts every renderer shows, so the text, HTML and Markdown reports
    cannot drift apart: the summary rows, alerts, top flows and conversations."""
    stats = report['stats']
    if stats.get('source') == 'zeek-conn':
        summary = [('Source', 'Zeek conn.log'), ('Connections', stats['connections']),
                   ('Directional flows', stats['directional_flows']), ('Packets', stats['packets']),
                   ('Unparsed lines', stats['unparsed_lines'])]
    else:
        summary = [('Capture', stats['capture_format']), ('Decoded packets', stats['decoded_packets']),
                   ('Conversations', stats['conversations']),
                   ('One-way conversations', stats['one_way_conversations']),
                   ('DNS questions', stats['dns_questions']),
                   ('Capture span (s)', stats['duration_seconds'])]
        # The text report names the capture span, the TCP flags and the ICMP
        # types; every renderer carries the same facts so the outputs agree.
        if stats.get('first_packet'):
            summary.append(('Capture span', '%s to %s (%ss, %s packet/s)'
                            % (stats['first_packet'], stats['last_packet'],
                               stats['duration_seconds'], stats['packets_per_second'])))
        flags = stats.get('tcp_flags') or {}
        shown = [k for k in ('syn', 'syn_ack', 'fin', 'rst', 'psh', 'urg') if k in flags]
        if shown:
            summary.append(('TCP flags', ', '.join('%s=%d' % (k, flags[k]) for k in shown)))
        icmp = stats.get('icmp_types') or {}
        if icmp:
            summary.append(('ICMP types', ', '.join('%s=%d' % (k, icmp[k])
                                                    for k in sorted(icmp, key=lambda k: (-icmp[k], k)))))
    return {
        'summary': summary,
        'alerts': [(a['rule'], a['severity'], a['source'], a['target'],
                    a.get('distinct_destination_ports', ''), a.get('detected_at', ''))
                   for a in report['alerts']],
        'flows': [(f['source'], f['source_port'], f['target'], f['target_port'], f['protocol'],
                   f['packets'], f['ip_bytes']) for f in report['top_flows']],
        'conversations': [(c['peer_a'], c['port_a'], c['peer_b'], c['port_b'], c['protocol'],
                           c['packets_a_to_b'], c['packets_b_to_a'], 'yes' if c['answered'] else 'no')
                          for c in report.get('conversations', [])],
        'dns': [(d['name'], d['query_type'], d['queries']) for d in report.get('dns_queries', [])],
        'hosts': [(h['host'], h['packets'], h['ip_bytes'], h['ports_contacted'],
                   h['ports_served'], h['peers']) for h in report.get('hosts') or []],
    }


def render_html(report):
    """A single self-contained page: no assets, no external CSS, opens anywhere.

    Every value goes through escape() even though the report is already
    pseudonymized: the page is meant to be mailed to someone, and a report that
    trusts its own inputs is one bad detail string away from being a hole.
    """
    def rows(items, headers):
        head = ''.join('<th>%s</th>' % escape(h) for h in headers)
        body = ''.join('<tr>' + ''.join('<td>%s</td>' % escape(str(cell)) for cell in item) + '</tr>'
                       for item in items)
        return '<table><tr>%s</tr>%s</table>' % (head, body)

    tables = report_tables(report)
    summary = tables['summary']
    alert_rows = tables['alerts']
    flow_rows = tables['flows']
    conv_rows = tables['conversations']
    dns_rows = tables['dns']
    host_rows = tables['hosts']
    timeline_rows = report_timeline(report)
    notices = ''.join('<li>%s</li>' % escape(str(n)) for n in report['notices'])

    def section(title, table):
        return '<h2>%s</h2>%s' % (escape(title), table)

    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Capture report</title>
<style>
body { font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 56rem; line-height: 1.5; color: #1b1b1b; }
table { border-collapse: collapse; margin: 0.5rem 0 1.5rem; width: 100%%; }
td, th { border: 1px solid #ccc; padding: 0.25rem 0.6rem; text-align: left; }
th { background: #f4f4f4; }
.alert { color: #a11; }
small { color: #666; }
</style>
</head>
<body>
<h1>Capture report</h1>
<p><small>%s</small></p>
%s
%s
%s
%s
%s
%s
%s
%s
</body>
</html>
""" % (escape(report['scope']),
       section('Summary', rows(summary, ('Item', 'Value'))),
       section('Alerts', rows(alert_rows, ('Rule', 'Severity', 'Source', 'Target', 'Ports', 'Detected'))
               if alert_rows else '<p>None.</p>'),
       section('Top flows', rows(flow_rows, ('Source', 'Port', 'Target', 'Port', 'Protocol', 'Packets', 'Bytes'))
               if flow_rows else '<p>None.</p>'),
       section('Timeline', rows(timeline_rows, ('Time', 'Kind', 'Detail')))
       if timeline_rows else '',
       section('Hosts', rows(host_rows, ('Host', 'Packets', 'Bytes', 'Ports contacted',
                                         'Ports served', 'Peers'))
               if host_rows else '<p>None.</p>'),
       section('Conversations', rows(conv_rows, ('Peer A', 'Port', 'Peer B', 'Port', 'Protocol',
                                                 'A to B packets', 'B to A packets', 'Answered'))
               if conv_rows else '<p>None.</p>'),
       section('DNS queries', rows(dns_rows, ('Name', 'Type', 'Queries')))
       if dns_rows else '',
       ('<h2>Notices</h2><ul>%s</ul>' % notices) if notices else '')


def render_markdown(report):
    """The same report as GitHub-flavoured Markdown, for pasting into a ticket.

    A pipe inside a value would end the table cell and shift every later cell,
    so pipes are escaped and newlines become spaces.
    """
    def cell(value):
        return str(value).replace('|', '\\|').replace('\n', ' ')

    def table(headers, items):
        lines = ['| ' + ' | '.join(headers) + ' |',
                 '| ' + ' | '.join('---' for _ in headers) + ' |']
        lines += ['| ' + ' | '.join(cell(c) for c in item) + ' |' for item in items]
        return '\n'.join(lines)

    tables = report_tables(report)
    parts = ['# Capture report', '', '*%s*' % cell(report['scope']), '',
             '## Summary', table(['Item', 'Value'], tables['summary']), '',
             '## Alerts', table(['Rule', 'Severity', 'Source', 'Target', 'Ports', 'Detected'],
                                tables['alerts']) if tables['alerts'] else 'None.', '',
             '## Top flows', table(['Source', 'Port', 'Target', 'Port', 'Protocol', 'Packets', 'Bytes'],
                                   tables['flows']) if tables['flows'] else 'None.', '',
             '## Timeline', table(['Time', 'Kind', 'Detail'], report_timeline(report))
             if report_timeline(report) else 'None.', '',
             '## Hosts', table(['Host', 'Packets', 'Bytes', 'Ports contacted', 'Ports served', 'Peers'],
                               tables['hosts']) if tables['hosts'] else 'None.', '',
             '## Conversations', table(['Peer A', 'Port', 'Peer B', 'Port', 'Protocol',
                                        'A to B packets', 'B to A packets', 'Answered'],
                                       tables['conversations']) if tables['conversations'] else 'None.',
             '', '## DNS queries', table(['Name', 'Type', 'Queries'], tables['dns'])
             if tables['dns'] else 'None.']
    if report['notices']:
        parts += ['', '## Notices'] + ['- ' + cell(n) for n in report['notices']]
    return '\n'.join(parts)


SEVERITY_ORDER = ('low', 'medium', 'high', 'critical')


def alert_exit_code(report, fail_on='any'):
    """The exit code a finished report deserves: 1 when an alert clears the bar.

    A pipeline that runs the workbench over a batch of captures wants to pick
    its own bar. 'any' keeps the old behaviour of failing on the first alert,
    a severity name fails only from that level up, and 'none' never fails on
    alerts, so a noisy capture can still be turned into a report without the
    caller treating it as an error. A run that could not be read stays at 2,
    which main() decides before asking this.
    """
    alerts = report.get('alerts') or []
    if fail_on == 'none':
        return 0
    if fail_on == 'any':
        return 1 if alerts else 0
    if fail_on not in SEVERITY_ORDER:
        raise ValueError('Invalid failure threshold')
    bar = SEVERITY_ORDER.index(fail_on)
    for alert in alerts:
        severity = alert.get('severity')
        # An alert with a severity this code does not know is not evidence of
        # reaching the bar; it is a rule that needs its severity fixed.
        if severity in SEVERITY_ORDER and SEVERITY_ORDER.index(severity) >= bar:
            return 1
    return 0


def print_report(report, fmt):
    if fmt == 'json':
        print(json.dumps(report, indent=2))
        return
    if fmt == 'html':
        print(render_html(report))
        return
    if fmt == 'md':
        print(render_markdown(report))
        return
    stats = report['stats']
    if stats.get('source') == 'zeek-conn':
        print('Zeek conn.log: %d connection(s), %d directional flow(s), %d packet(s)'
              % (stats['connections'], stats['directional_flows'], stats['packets']))
    else:
        print('PCAP Workbench: %d decoded packet(s), %d review alert(s)'
              % (stats['decoded_packets'], len(report['alerts'])))
        print('Conversations: %d (%d one-way)'
              % (stats['conversations'], stats['one_way_conversations']))
        if stats.get('first_packet'):
            print('Capture span: %s to %s (%ss, %s packet/s)'
                  % (stats['first_packet'], stats['last_packet'],
                     stats['duration_seconds'], stats['packets_per_second']))
        flags = stats.get('tcp_flags') or {}
        shown = [k for k in ('syn', 'syn_ack', 'fin', 'rst', 'psh', 'urg') if k in flags]
        if shown:
            print('TCP flags: ' + ', '.join('%s=%d' % (k, flags[k]) for k in shown))
        icmp = stats.get('icmp_types') or {}
        if icmp:
            print('ICMP types: ' + ', '.join('%s=%d' % (k, icmp[k])
                                             for k in sorted(icmp, key=lambda k: (-icmp[k], k))))
        timeline = report_timeline(report)
        if timeline:
            print('Timeline:')
            for when, kind, detail in timeline[:10]:
                print('  %s %s %s' % (when, kind, detail))
        dns = report.get('dns_queries') or []
        if dns:
            print('Top DNS queries:')
            for row in dns:
                print('  %s %s queries=%d' % (row['name'], row['query_type'], row['queries']))
        hosts = report.get('hosts') or []
        if hosts:
            print('Top hosts:')
            for host in hosts[:5]:
                print('  %s packets=%d bytes=%d ports_contacted=%d ports_served=%d peers=%d'
                      % (host['host'], host['packets'], host['ip_bytes'],
                         host['ports_contacted'], host['ports_served'], host['peers']))
        conversations = report.get('conversations') or []
        if conversations:
            print('Top conversations:')
            for conv in conversations[:5]:
                one_way = '' if conv['answered'] else ' (one-way)'
                print('  %s:%s <-> %s:%s %s packets=%d/%d bytes=%d/%d%s'
                      % (conv['peer_a'], conv['port_a'], conv['peer_b'], conv['port_b'],
                         conv['protocol'], conv['packets_a_to_b'], conv['packets_b_to_a'],
                         conv['bytes_a_to_b'], conv['bytes_b_to_a'], one_way))
    # The same summary rows the HTML and Markdown reports print, in the same words,
    # instead of a raw dict dump. Labels the lines above already covered are skipped
    # so the terminal does not say the same thing twice.
    already_said = {'Capture span', 'Capture span (s)', 'TCP flags', 'ICMP types',
                    'Source', 'Connections'}
    for label, value in report_tables(report)['summary']:
        if label in already_said:
            continue
        print('%s: %s' % (label, value))
    for alert in report['alerts']:
        print('{rule} [{severity}] {source} -> {target}; ports={distinct_destination_ports}; packets={evidence_packets}'.format(**alert))
    for notice in report['notices']:
        print('NOTICE:', notice)
    print(report['scope'])


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', nargs='?')
    parser.add_argument('--zeek-conn', metavar='PATH',
                        help='read a Zeek conn.log instead of a capture')
    parser.add_argument('--window',type=int,default=60)
    parser.add_argument('--ports',type=int,default=10)
    parser.add_argument('--max-packets',type=int,default=100000)
    parser.add_argument('--max-bytes',type=int,default=64*1024*1024)
    parser.add_argument('--sort',choices=['bytes','packets'],default='bytes',
                        help='rank the top flows by IP bytes (default) or by packet count')
    parser.add_argument('--top',type=int,default=20,
                        help='how many flows, conversations and DNS names to list (1-100)')
    parser.add_argument('--format',choices=['text','json','html','md'],default='text')
    parser.add_argument('--fail-on',choices=['any']+list(SEVERITY_ORDER)+['none'],default='any',
                        help='which alerts make the exit code 1 (default any)')
    args=parser.parse_args(argv)
    if bool(args.capture) == bool(args.zeek_conn):
        print('Error: give one capture file or --zeek-conn PATH',file=sys.stderr)
        return 2
    if args.zeek_conn:
        try:
            text=Path(args.zeek_conn).read_text(encoding='utf-8',errors='replace')
        except OSError:
            print('Error: input unavailable',file=sys.stderr)
            return 2
        report=zeek_report(text,limit=args.top,window=args.window,ports=args.ports)
        print_report(report,args.format)
        return 2 if report['notices'] else alert_exit_code(report,args.fail_on)
    try:
        report=investigate(args.capture,args.window,args.ports,args.max_packets,args.max_bytes,args.top,args.sort)
    except (OSError,ValueError,OverflowError):
        print('Error: input unavailable, unsupported PCAP header or invalid limits',file=sys.stderr)
        return 2
    print_report(report,args.format)
    return 2 if report['notices'] else alert_exit_code(report,args.fail_on)


if __name__ == '__main__':
    sys.exit(main())
