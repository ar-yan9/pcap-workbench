"""Synthetic conn.log lines only; no real captures or addresses."""
import json
import unittest

import zeek_conn as zk

HEADER = '\t'.join(['#fields', 'ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h',
                    'id.resp_p', 'proto', 'orig_bytes', 'orig_pkts', 'resp_bytes', 'resp_pkts'])


def log(*rows, fields=None):
    lines = ['#separator \\x09']
    if fields:
        lines.append('\t'.join(['#fields'] + fields))
    else:
        lines.append(HEADER)
    lines.extend(rows)
    return '\n'.join(lines) + '\n'


def row(ts, orig_h, orig_p, resp_h, resp_p, proto, ob, op, rb, rp, uid='C1'):
    return '\t'.join([str(ts), uid, orig_h, str(orig_p), resp_h, str(resp_p),
                      proto, str(ob), str(op), str(rb), str(rp)])


class ParseTests(unittest.TestCase):
    def test_reads_the_field_names_not_the_positions(self):
        fields = ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p',
                  'proto', 'resp_pkts', 'resp_bytes', 'orig_pkts', 'orig_bytes']
        line = '\t'.join(['1.0', 'C1', '192.0.2.10', '50000', '198.51.100.20', '80',
                          'tcp', '5', '900', '2', '100'])
        flows, skipped = zk.conn_flows(log(line, fields=fields))
        self.assertEqual(skipped, 0)
        forward = flows[('192.0.2.10', '198.51.100.20', 50000, 80, 'TCP')]
        reverse = flows[('198.51.100.20', '192.0.2.10', 80, 50000, 'TCP')]
        self.assertEqual((forward['packets'], forward['ip_bytes']), (2, 100))
        self.assertEqual((reverse['packets'], reverse['ip_bytes']), (5, 900))

    def test_both_directions_of_one_connection(self):
        flows, _ = zk.conn_flows(log(row(1.0, '192.0.2.10', 50000, '198.51.100.20', 80,
                                       'tcp', 100, 2, 900, 5)))
        self.assertEqual(len(flows), 2)
        self.assertTrue(all(f['connections'] == 1 for f in flows.values()))

    def test_a_connection_nobody_answered_keeps_its_empty_direction(self):
        flows, _ = zk.conn_flows(log(row(1.0, '192.0.2.10', 50000, '198.51.100.20', 80,
                                       'tcp', '-', 1, '-', 0)))
        reverse = flows[('198.51.100.20', '192.0.2.10', 80, 50000, 'TCP')]
        self.assertEqual((reverse['packets'], reverse['ip_bytes']), (0, 0))

    def test_unset_numbers_are_zero_not_an_error(self):
        rows, skipped = zk.parse_conn_log(log(row(1.0, '192.0.2.10', 50000, '198.51.100.20',
                                                   53, 'udp', '-', '-', '-', '-')))
        self.assertEqual(skipped, 0)
        self.assertEqual(zk.summary(log(row(1.0, '192.0.2.10', 50000, '198.51.100.20',
                                            53, 'udp', '-', '-', '-', '-')))['packets'], 0)

    def test_a_row_with_the_wrong_column_count_is_skipped_and_counted(self):
        short = '\t'.join(['1.0', 'C1', '192.0.2.10'])
        flows, skipped = zk.conn_flows(log(row(1.0, '192.0.2.10', 50000, '198.51.100.20', 80,
                                              'tcp', 1, 1, 1, 1), short))
        self.assertEqual(skipped, 1)
        self.assertEqual(len(flows), 2)

    def test_lines_before_the_header_are_counted_as_skipped(self):
        text = row(1.0, '192.0.2.10', 50000, '198.51.100.20', 80, 'tcp', 1, 1, 1, 1) + '\n'
        rows, skipped = zk.parse_conn_log(text)
        self.assertEqual((rows, skipped), ([], 1))

    def test_protocols_are_grouped_case_insensitively(self):
        s = zk.summary(log(
            row(1.0, '192.0.2.10', 50000, '198.51.100.20', 80, 'tcp', 1, 1, 1, 1),
            row(2.0, '192.0.2.10', 50001, '198.51.100.20', 443, 'tcp', 1, 1, 1, 1),
            row(3.0, '192.0.2.10', 50002, '198.51.100.53', 53, 'udp', 1, 1, 1, 1),
        ))
        self.assertEqual(s['protocols'], {'TCP': 2, 'UDP': 1})
        self.assertEqual(s['connections'], 3)

    def test_summary_carries_no_addresses(self):
        text = log(row(1.0, '192.0.2.10', 50000, '198.51.100.20', 80, 'tcp', 100, 2, 900, 5))
        blob = json.dumps(zk.summary(text))
        for private in ('192.0.2.10', '198.51.100.20', '50000'):
            self.assertNotIn(private, blob)

    def test_empty_log_is_empty_not_an_error(self):
        self.assertEqual(zk.summary(''), {'connections': 0, 'protocols': {}, 'packets': 0,
                                          'ip_bytes': 0, 'unparsed_lines': 0})
        self.assertEqual(zk.conn_flows(''), ({}, 0))


if __name__ == '__main__':
    unittest.main()
