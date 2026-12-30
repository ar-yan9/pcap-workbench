"""Synthetic captures and malformed byte fixtures only."""
import contextlib
import io
import ipaddress
import json
from pathlib import Path
import struct
import tempfile
import unittest
import make_demo as demo
import workbench as wb


def ipv6_frame(protocol, payload, src='2001:db8::10', dst='2001:db8::20'):
    source = ipaddress.ip_address(src).packed
    target = ipaddress.ip_address(dst).packed
    header = struct.pack('!IHBB16s16s', 6 << 28, len(payload), protocol, 64, source, target)
    return bytes.fromhex('02000000000202000000000186dd') + header + payload


def tcp6_frame(port, flags=2):
    segment = struct.pack('!HHIIBBHHH', 45000, port, 1, 0, 0x50, flags, 4096, 0, 0)
    source = ipaddress.ip_address('2001:db8::10').packed
    target = ipaddress.ip_address('2001:db8::20').packed
    pseudo = source + target + struct.pack('!I3xB', len(segment), 6)
    segment = segment[:16] + struct.pack('!H', demo.checksum(pseudo + segment)) + segment[18:]
    return ipv6_frame(6, segment)


def dns6_frame():
    question = b'\x04demo\x04test\x00' + struct.pack('!HH', 1, 1)
    dns = struct.pack('!6H', 1, 0x0100, 1, 0, 0, 0) + question
    udp = struct.pack('!4H', 53000, 53, 8 + len(dns), 0) + dns
    source = ipaddress.ip_address('2001:db8::10').packed
    target = ipaddress.ip_address('2001:db8::53').packed
    pseudo = source + target + struct.pack('!I3xB', len(udp), 17)
    udp = udp[:6] + struct.pack('!H', demo.checksum(pseudo + udp)) + udp[8:]
    return ipv6_frame(17, udp, dst='2001:db8::53')




def compressed_dns_frame():
    # Two questions in one query: demo.test A, then www.demo.test AAAA using a
    # compression pointer back to the first name at message offset 12.
    q1 = b'\x04demo\x04test\x00' + struct.pack('!HH', 1, 1)
    q2 = b'\x03www\xc0\x0c' + struct.pack('!HH', 28, 1)
    dns = struct.pack('!6H', 1, 0x0100, 2, 0, 0, 0) + q1 + q2
    udp = struct.pack('!4H', 53000, 53, 8 + len(dns), 0) + dns
    return demo.frame(17, udp, dst='203.0.113.53')



def tcp6_reverse_frame(sport, flags=0x12):
    segment = struct.pack('!HHIIBBHHH', sport, 45000, 1, 0, 0x50, flags, 4096, 0, 0)
    source = ipaddress.ip_address('2001:db8::20').packed
    target = ipaddress.ip_address('2001:db8::10').packed
    pseudo = source + target + struct.pack('!I3xB', len(segment), 6)
    segment = segment[:16] + struct.pack('!H', demo.checksum(pseudo + segment)) + segment[18:]
    return ipv6_frame(6, segment, src='2001:db8::20', dst='2001:db8::10')

class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'test.pcap'
    def write(self,frames,**kw):
        self.path.write_bytes(demo.capture(frames,**kw))
    def run_report(self,**kw):
        return wb.investigate(self.path,**kw)
    def test_four_magic_variants(self):
        for order in ('<','>'):
            for nano in (False,True):
                self.write([demo.tcp_frame(443)],order=order,nano=nano)
                self.assertEqual(self.run_report()['stats']['decoded_packets'],1)
    def test_synthetic_demo(self):
        self.write([demo.tcp_frame(p) for p in range(20,32)]+[demo.dns_frame()])
        r=self.run_report()
        self.assertEqual(r['stats']['decoded_packets'],13)
        self.assertEqual(r['stats']['dns_questions'],1)
        self.assertEqual(len(r['alerts']),1)
        self.assertEqual(r['alerts'][0]['distinct_destination_ports'],10)
    def test_below_threshold(self):
        self.write([demo.tcp_frame(p) for p in range(9)])
        self.assertEqual(self.run_report()['alerts'],[])
    def test_repeated_port_not_scan(self):
        self.write([demo.tcp_frame(443)]*20)
        self.assertEqual(self.run_report()['alerts'],[])
        self.assertEqual(self.run_report()['top_flows'][0]['packets'],20)
    def test_syn_ack_not_scan(self):
        self.write([demo.tcp_frame(p,18) for p in range(12)])
        self.assertEqual(self.run_report()['alerts'],[])
    def test_a_later_burst_gets_its_own_alert(self):
        # Two bursts ten minutes apart: the first has slid out of the window
        # by the time the second arrives, so the second is its own finding.
        base = 1767225600
        frames = [demo.tcp_frame(p) for p in range(10)]
        frames += [demo.tcp_frame(p) for p in range(20, 30)]
        times = [base + i for i in range(10)] + [base + 600 + i for i in range(10)]
        self.write(frames, times=times)
        r = self.run_report()
        self.assertEqual(len(r['alerts']), 2)
        self.assertEqual(r['alerts'][0]['evidence_packets'], list(range(1, 11)))
        self.assertEqual(r['alerts'][1]['evidence_packets'], list(range(11, 21)))

    def test_one_burst_is_still_one_alert(self):
        # Twenty ports inside one window is one burst, however many ports it
        # reaches, and it must not read as two findings.
        self.write([demo.tcp_frame(p) for p in range(20)])
        self.assertEqual(len(self.run_report()['alerts']), 1)

    def test_window_expires(self):
        self.write([demo.tcp_frame(p) for p in range(12)])
        self.assertEqual(self.run_report(window=2)['alerts'],[])
    def test_inclusive_window(self):
        self.write([demo.tcp_frame(p) for p in range(10)])
        self.assertEqual(len(self.run_report(window=9)['alerts']),1)
    def test_redaction(self):
        self.write([demo.tcp_frame(p) for p in range(12)]+[demo.dns_frame()])
        r=self.run_report();text=json.dumps(r)
        for private in ('192.0.2.10','198.51.100.20','demo.test'):
            self.assertNotIn(private,text)
        self.assertEqual(r['alerts'][0]['source'],r['top_flows'][0]['source'])
        self.assertNotEqual(r['alerts'][0]['source'],self.run_report()['alerts'][0]['source'])
    def test_flow_sort(self):
        self.write([demo.tcp_frame(443)]*3+[demo.tcp_frame(80)])
        self.assertEqual(self.run_report()['top_flows'][0]['target_port'],443)
    def test_conversation_pairs_reversed_flows(self):
        self.write([tcp6_frame(80, flags=2), tcp6_reverse_frame(80, flags=0x12)])
        report = self.run_report()
        self.assertEqual(report['stats']['conversations'], 1)
        self.assertEqual(report['stats']['one_way_conversations'], 0)
        conv = report['conversations'][0]
        self.assertTrue(conv['answered'])
        self.assertEqual(conv['initiator'], 'a')
        self.assertEqual(conv['packets_a_to_b'], 1)
        self.assertEqual(conv['packets_b_to_a'], 1)
        self.assertEqual(conv['port_a'], 45000)
        self.assertEqual(conv['port_b'], 80)

    def test_conversation_one_way_udp(self):
        self.write([dns6_frame()])
        report = self.run_report()
        self.assertEqual(report['stats']['conversations'], 1)
        self.assertEqual(report['stats']['one_way_conversations'], 1)
        conv = report['conversations'][0]
        self.assertFalse(conv['answered'])
        self.assertEqual(conv['packets_b_to_a'], 0)

    def test_conversation_distinct_ports_stay_separate(self):
        self.write([tcp6_frame(80, flags=2), tcp6_frame(443, flags=2)])
        report = self.run_report()
        self.assertEqual(report['stats']['conversations'], 2)
        self.assertEqual(report['stats']['one_way_conversations'], 2)

    def test_conversation_initiator_is_earlier_side(self):
        # Server side speaks first: initiator is the lexically higher endpoint (b).
        self.write([tcp6_reverse_frame(80, flags=2), tcp6_frame(80, flags=0x10)])
        report = self.run_report()
        conv = report['conversations'][0]
        self.assertEqual(conv['initiator'], 'b')
        self.assertTrue(conv['answered'])

    def test_packet_limit(self):
        self.write([demo.tcp_frame(443)]*2)
        self.assertTrue(self.run_report(max_packets=1)['notices'])
        self.assertEqual(self.run_report(max_packets=2)['notices'],[])
    def test_byte_limit(self):
        self.write([demo.tcp_frame(443)])
        self.assertTrue(self.run_report(max_bytes=24)['notices'])
    def test_truncated_record(self):
        self.write([demo.tcp_frame(443)])
        self.path.write_bytes(self.path.read_bytes()[:-1])
        self.assertTrue(self.run_report()['notices'])
    def test_short_record_header(self):
        self.write([]);self.path.write_bytes(self.path.read_bytes()+b'\x00')
        self.assertTrue(self.run_report()['notices'])
    def test_invalid_record_metadata(self):
        self.write([])
        self.path.write_bytes(self.path.read_bytes()+struct.pack('<4I',0,1000000,1,1)+b'x')
        self.assertTrue(self.run_report()['notices'])
    def test_header_rejection(self):
        self.path.write_bytes(b'not a capture')
        with self.assertRaises(ValueError): self.run_report()
        self.write([]);data=bytearray(self.path.read_bytes());data[20:24]=struct.pack('<I',101);self.path.write_bytes(data)
        with self.assertRaises(ValueError): self.run_report()
    def test_invalid_limits(self):
        for kwargs in ({'window':0},{'ports':1},{'max_packets':0},{'max_bytes':1}):
            with self.assertRaises(ValueError): self.run_report(**kwargs)
    def test_skip_malformed_and_unsupported(self):
        # protocol 47 (GRE) is a real transport this workbench does not decode;
        # ICMP used to stand here, and ICMP is counted now
        self.write([b'x',b'\0'*14,demo.frame(47,b'\0'*8)])
        r=self.run_report()
        self.assertEqual(r['stats']['decoded_packets'],0)
        self.assertEqual(sum(r['stats']['skipped_by_reason'].values()),3)

    def test_ipv6_tcp_scan_and_redaction(self):
        self.write([tcp6_frame(p) for p in range(20,32)])
        r=self.run_report()
        self.assertEqual(r['stats']['decoded_packets'],12)
        self.assertEqual(len(r['alerts']),1)
        self.assertEqual(r['top_flows'][0]['target_port'],20)
        text=json.dumps(r)
        self.assertNotIn('2001:db8::10',text)
        self.assertNotIn('2001:db8::20',text)
    def test_ipv6_dns_question(self):
        self.write([dns6_frame()])
        r=self.run_report()
        self.assertEqual(r['stats']['decoded_packets'],1)
        self.assertEqual(r['stats']['protocol_packets'],{'UDP':1})
        self.assertEqual(r['stats']['dns_questions'],1)
        self.assertNotIn('demo.test',json.dumps(r))
    def test_ipv6_extension_header_skipped(self):
        self.write([ipv6_frame(0,b'')])
        self.assertEqual(self.run_report()['stats']['skipped_by_reason'],{'unsupported-ipv6-next-header':1})
    def test_ipv6_fragment_skipped(self):
        self.write([ipv6_frame(44,b'\0'*8)])
        self.assertEqual(self.run_report()['stats']['skipped_by_reason'],{'fragmented-ipv6':1})
    def test_malformed_ipv6(self):
        self.write([bytes.fromhex('02000000000202000000000186dd')+b'\x60'+b'\0'*38])
        self.assertEqual(self.run_report()['stats']['skipped_by_reason'],{'malformed-ipv6':1})
    def test_truncated_ipv6_payload(self):
        frame=bytearray(ipv6_frame(17,b'\0'*8))
        frame[18:20]=struct.pack('!H',20)
        self.write([bytes(frame)])
        self.assertEqual(self.run_report()['stats']['skipped_by_reason'],{'malformed-or-truncated-ipv6':1})
    def test_vlan(self):
        f=demo.tcp_frame(443);vlan=f[:12]+b'\x81\x00\x00\x01\x08\x00'+f[14:]
        self.write([vlan]);self.assertEqual(self.run_report()['stats']['decoded_packets'],1)
    def test_fragment_skipped(self):
        f=bytearray(demo.tcp_frame(443));f[20:22]=struct.pack('!H',0x2000)
        self.write([bytes(f)])
        self.assertEqual(self.run_report()['stats']['skipped_by_reason'],{'fragmented-ipv4':1})
    def test_bad_tcp_length(self):
        f=bytearray(demo.tcp_frame(443));f[46]=0xf0
        self.write([bytes(f)])
        self.assertEqual(self.run_report()['stats']['skipped_by_reason'],{'malformed-tcp':1})
    def test_dns_bounds(self):
        for data in (b'',b'\0'*12,b'\0'*4+b'\0\1'+b'\0'*6+b'\xc0\x00',b'\0'*4+b'\0\1'+b'\0'*6+b'\x40'+b'x'*64,b'\0'*4+b'\0\1'+b'\0'*6+b'\xc0'):
            self.assertEqual(wb.dns_questions(data),[])
    def test_dns_multi_question_and_compression(self):
        q1=b'\x04demo\x04test\x00'+struct.pack('!HH',1,1)
        q2=b'\x03www\xc0\x0c'+struct.pack('!HH',28,1)
        msg=struct.pack('!6H',1,0x0100,2,0,0,0)+q1+q2
        self.assertEqual(wb.dns_questions(msg),[(b'demo.test',1),(b'www.demo.test',28)])
    def test_dns_pointer_loop_and_hop_cap(self):
        loop=struct.pack('!6H',1,0x0100,1,0,0,0)+b'\xc0\x0c'+struct.pack('!HH',1,1)
        self.assertEqual(wb.dns_questions(loop),[])
        chain=struct.pack('!6H',1,0x0100,1,0,0,0)
        for i in range(20):
            chain+=bytes([0xc0,12+2*i+2])
        chain+=b'\x00'+struct.pack('!HH',1,1)
        self.assertEqual(wb.dns_questions(chain),[])
    def test_dns_pointer_out_of_bounds(self):
        msg=struct.pack('!6H',1,0x0100,1,0,0,0)+b'\x03www\xc0\xff'+struct.pack('!HH',1,1)
        self.assertEqual(wb.dns_questions(msg),[])
    def test_dns_partial_second_question(self):
        q1=b'\x04demo\x04test\x00'+struct.pack('!HH',1,1)
        msg=struct.pack('!6H',1,0x0100,2,0,0,0)+q1+b'\x03ww'
        self.assertEqual(wb.dns_questions(msg),[(b'demo.test',1)])
    def test_dns_response_not_counted(self):
        q=b'\x04demo\x04test\x00'+struct.pack('!HH',1,1)
        msg=struct.pack('!6H',1,0x8180,1,0,0,0)+q
        self.assertEqual(wb.dns_questions(msg),[])
    def test_dns_question_cap(self):
        q=b'\x04demo\x04test\x00'+struct.pack('!HH',1,1)
        msg=struct.pack('!6H',1,0x0100,100,0,0,0)+q*100
        self.assertEqual(len(wb.dns_questions(msg)),64)
    def test_compressed_dns_pipeline(self):
        self.write([compressed_dns_frame()])
        report=self.run_report()
        self.assertEqual(report['stats']['dns_questions'],2)
        self.assertEqual(sorted(row['query_type'] for row in report['dns_queries']),[1,28])
        self.assertTrue(all(row['queries']==1 for row in report['dns_queries']))
    def test_cli_exit_codes(self):
        self.write([])
        with contextlib.redirect_stdout(io.StringIO()):self.assertEqual(wb.main([str(self.path)]),0)
        self.write([demo.tcp_frame(p) for p in range(12)])
        out=io.StringIO()
        with contextlib.redirect_stdout(out):self.assertEqual(wb.main([str(self.path),'--format','json']),1)
        self.assertEqual(json.loads(out.getvalue())['stats']['capture_records'],12)
        with contextlib.redirect_stdout(io.StringIO()):self.assertEqual(wb.main([str(self.path),'--max-packets','1']),2)
        with contextlib.redirect_stderr(io.StringIO()):self.assertEqual(wb.main([str(self.path)+'missing']),2)
    def test_demo_refuses_overwrite(self):
        self.path.write_bytes(b'private-capture')
        with self.assertRaises(FileExistsError):demo.main([str(self.path)])
        self.assertEqual(self.path.read_bytes(),b'private-capture')
    def test_demo_generator(self):
        with contextlib.redirect_stdout(io.StringIO()):demo.main([str(self.path)])
        self.assertEqual(self.run_report()['stats']['capture_records'],13)


class PcapngTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'test.pcapng'
    def write(self,frames,**kw):
        self.path.write_bytes(demo.capture_pcapng(frames,**kw))
    def run_report(self,**kw):
        return wb.investigate(self.path,**kw)
    def shb_idb(self,linktype=1,tsresol=None):
        out=demo.block('<',0x0A0D0D0A,b'\x4d\x3c\x2b\x1a'+struct.pack('<HHq',1,0,-1))
        idb=struct.pack('<HHI',linktype,0,65535)
        if tsresol is not None:
            idb+=struct.pack('<HH',9,1)+bytes([tsresol])+b'\0'*3+struct.pack('<HH',0,0)
        return out+demo.block('<',1,idb)
    def epb(self,data):
        units=1767225600*1000000
        return demo.block('<',6,struct.pack('<IIIII',0,units>>32,units&0xffffffff,len(data),len(data))+data)
    def test_demo_both_orders(self):
        for order in ('<','>'):
            self.write([demo.tcp_frame(p) for p in range(20,32)]+[demo.dns_frame()],order=order)
            r=self.run_report()
            self.assertEqual(r['stats']['capture_format'],'pcapng')
            self.assertEqual(r['stats']['decoded_packets'],13)
            self.assertEqual(r['stats']['dns_questions'],1)
            self.assertEqual(len(r['alerts']),1)
    def test_timestamps_match_classic(self):
        frames=[demo.tcp_frame(p) for p in range(20,32)]
        self.write(frames)
        pcapng_alert=self.run_report()['alerts'][0]['detected_at']
        self.path.write_bytes(demo.capture(frames))
        classic_alert=self.run_report()['alerts'][0]['detected_at']
        self.assertEqual(pcapng_alert,classic_alert)
        self.write(frames,nano=True)
        self.assertEqual(self.run_report()['alerts'][0]['detected_at'],classic_alert)
    def shb(self,order='<'):
        bom=b'\x4d\x3c\x2b\x1a' if order=='<' else b'\x1a\x2b\x3c\x4d'
        return demo.block(order,0x0A0D0D0A,bom+struct.pack(order+'HHq',1,0,-1))
    def idb(self,order='<',nano=False):
        body=struct.pack(order+'HHI',1,0,65535)
        if nano:
            body+=struct.pack(order+'HH',9,1)+b'\x09'+b'\0'*3+struct.pack(order+'HH',0,0)
        return demo.block(order,1,body)
    def test_multiple_sections_decoded(self):
        first=demo.capture_pcapng([demo.tcp_frame(p) for p in range(2)])
        second=demo.capture_pcapng([demo.tcp_frame(p) for p in range(3)])
        self.path.write_bytes(first+second)
        r=self.run_report()
        self.assertEqual(r['stats']['decoded_packets'],5)
        self.assertEqual(r['stats']['capture_records'],5)
        self.assertFalse(any('section' in n.lower() for n in r['notices']))
    def test_section_order_change(self):
        first=demo.capture_pcapng([demo.tcp_frame(443)],order='<')
        second=demo.capture_pcapng([demo.tcp_frame(8443)],order='>')
        self.path.write_bytes(first+second)
        r=self.run_report()
        self.assertEqual(r['stats']['decoded_packets'],2)
        self.assertEqual(r['notices'],[])
    def test_section_interfaces_reset(self):
        first=demo.capture_pcapng([demo.tcp_frame(443)])
        units=1767225600*1000000
        epb=struct.pack('>IIIII',0,units>>32,units&0xffffffff,len(demo.tcp_frame(8443)),len(demo.tcp_frame(8443)))
        second=self.shb('>')+demo.block('>',6,epb+demo.tcp_frame(8443))
        self.path.write_bytes(first+second)
        r=self.run_report()
        self.assertEqual(r['stats']['decoded_packets'],1)
        self.assertTrue(any('unknown interface' in n for n in r['notices']))
    def test_malformed_later_section(self):
        first=demo.capture_pcapng([demo.tcp_frame(443)])
        bad=struct.pack('<II',0x0A0D0D0A,28)+b'\x4d\x3c\x2b\x1a'+struct.pack('<HHq',1,0,-1)+struct.pack('<I',99)
        self.path.write_bytes(first+bad)
        r=self.run_report()
        self.assertEqual(r['stats']['decoded_packets'],1)
        self.assertTrue(any('Malformed PCAPNG section header' in n for n in r['notices']))
    def test_later_section_major_version(self):
        first=demo.capture_pcapng([demo.tcp_frame(443)])
        body=b'\x4d\x3c\x2b\x1a'+struct.pack('<HHq',2,0,-1)
        second=demo.block('<',0x0A0D0D0A,body)
        self.path.write_bytes(first+second)
        r=self.run_report()
        self.assertEqual(r['stats']['decoded_packets'],1)
        self.assertTrue(any('major version' in n for n in r['notices']))
    def test_section_limit(self):
        data=self.shb()*(wb.PCAPNG_MAX_SECTIONS+1)
        self.path.write_bytes(data)
        r=self.run_report()
        self.assertEqual(r['stats']['decoded_packets'],0)
        self.assertTrue(any('Section limit' in n for n in r['notices']))
    def test_cross_section_scan_alert(self):
        frames=[demo.tcp_frame(p) for p in range(20,32)]
        classic=self.run_classic_alert(frames)
        first=demo.capture_pcapng(frames[:5])
        out=self.shb()+self.idb(nano=True)
        for i,data in enumerate(frames[5:],start=5):
            units=(1767225600+i)*1000000000
            epb=struct.pack('<IIIII',0,units>>32,units&0xffffffff,len(data),len(data))+data
            out+=demo.block('<',6,epb)
        self.path.write_bytes(first+out)
        r=self.run_report()
        self.assertEqual(r['stats']['decoded_packets'],12)
        self.assertEqual(r['alerts'][0]['detected_at'],classic)
    def run_classic_alert(self,frames):
        classic_path=Path(self.temp.name)/'classic.pcap'
        classic_path.write_bytes(demo.capture(frames))
        return wb.investigate(classic_path)['alerts'][0]['detected_at']
    def test_simple_packet_block_skipped(self):
        frame=demo.tcp_frame(443)
        spb=demo.block('<',3,struct.pack('<I',len(frame))+frame)
        self.path.write_bytes(self.shb_idb()+spb)
        r=self.run_report()
        self.assertEqual(r['stats']['decoded_packets'],0)
        self.assertTrue(any('simple packet block' in n for n in r['notices']))
    def test_other_blocks_skipped(self):
        nrb=demo.block('<',4,b'')
        self.path.write_bytes(self.shb_idb()+nrb+self.epb(demo.tcp_frame(443)))
        r=self.run_report()
        self.assertEqual(r['stats']['decoded_packets'],1)
        self.assertTrue(any('other PCAPNG block' in n for n in r['notices']))
    def test_mismatched_block_length(self):
        self.write([demo.tcp_frame(443)])
        data=bytearray(self.path.read_bytes());data[-1]^=0xff
        self.path.write_bytes(data)
        self.assertTrue(any('Malformed PCAPNG block length' in n for n in self.run_report()['notices']))
    def test_truncated_block(self):
        self.write([demo.tcp_frame(443)])
        self.path.write_bytes(self.path.read_bytes()[:-1])
        self.assertTrue(any('Truncated PCAPNG block data' in n for n in self.run_report()['notices']))
    def test_non_ethernet_interface(self):
        self.path.write_bytes(self.shb_idb(linktype=101)+self.epb(demo.tcp_frame(443)))
        r=self.run_report()
        self.assertEqual(r['stats']['decoded_packets'],0)
        self.assertTrue(any('non-Ethernet' in n for n in r['notices']))
    def test_unsupported_tsresol(self):
        self.path.write_bytes(self.shb_idb(tsresol=0x86)+self.epb(demo.tcp_frame(443)))
        r=self.run_report()
        self.assertEqual(r['stats']['decoded_packets'],0)
        self.assertTrue(any('unsupported timestamp resolution' in n for n in r['notices']))
    def test_limits(self):
        self.write([demo.tcp_frame(443)]*2)
        self.assertTrue(any('Packet limit' in n for n in self.run_report(max_packets=1)['notices']))
        self.assertTrue(any('Byte limit' in n for n in self.run_report(max_bytes=60)['notices']))
    def test_cli_json_and_generator(self):
        with contextlib.redirect_stdout(io.StringIO()):
            demo.main([str(self.path),'--pcapng'])
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(wb.main([str(self.path),'--format','json']),1)
        stats=json.loads(out.getvalue())['stats']
        self.assertEqual(stats['capture_format'],'pcapng')
        self.assertEqual(stats['capture_records'],13)


if __name__=='__main__':unittest.main()


def icmp4_frame(icmp_type=8, payload=b'\x00'*8):
    body = struct.pack('!BBHHH', icmp_type, 0, 0, 1, 1) + payload
    return demo.frame(1, body, dst='203.0.113.9')


def icmp6_frame(icmp_type=128):
    body = struct.pack('!BBHHH', icmp_type, 0, 0, 1, 1) + b'\x00'*8
    return ipv6_frame(58, body)


class IcmpTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'icmp.pcap'
    def write(self,frames,**kw):
        self.path.write_bytes(demo.capture(frames,**kw))
    def run_report(self,**kw):
        return wb.investigate(self.path,**kw)

    def test_icmp_is_counted_not_hidden(self):
        self.write([icmp4_frame(8), icmp4_frame(0), demo.tcp_frame(443)])
        r = self.run_report()
        self.assertEqual(r['stats']['decoded_packets'], 3)
        self.assertEqual(r['stats']['protocol_packets'], {'ICMP': 2, 'TCP': 1})
        self.assertEqual(r['stats']['icmp_types'], {'echo-request': 1, 'echo-reply': 1})
        self.assertEqual(r['stats']['total_directional_flows'], 1)
        self.assertEqual(r['stats']['conversations'], 1)
        self.assertEqual(r['stats']['skipped_by_reason'], {})

    def test_icmp_unreachable_is_named(self):
        self.write([icmp4_frame(3)])
        r = self.run_report()
        self.assertEqual(r['stats']['icmp_types'], {'destination-unreachable': 1})
        self.assertEqual(r['stats']['protocol_packets'], {'ICMP': 1})

    def test_icmp_unknown_type_is_other(self):
        self.write([icmp4_frame(42)])
        self.assertEqual(self.run_report()['stats']['icmp_types'], {'other': 1})

    def test_icmpv6_is_counted(self):
        self.write([icmp6_frame(128), icmp6_frame(1)])
        r = self.run_report()
        self.assertEqual(r['stats']['protocol_packets'], {'ICMPv6': 2})
        self.assertEqual(r['stats']['icmp_types'], {'echo-request': 1, 'destination-unreachable': 1})

    def test_short_icmp_is_malformed(self):
        body = struct.pack('!BBH', 8, 0, 0)
        self.write([demo.frame(1, body)])
        r = self.run_report()
        self.assertEqual(r['stats']['decoded_packets'], 0)
        self.assertEqual(r['stats']['skipped_by_reason'], {'malformed-icmp': 1})

    def test_icmp_scan_replies_do_not_make_a_flow(self):
        self.write([icmp4_frame(3) for _ in range(10)])
        r = self.run_report()
        self.assertEqual(r['stats']['protocol_packets'], {'ICMP': 10})
        self.assertEqual(r['stats']['total_directional_flows'], 0)
        self.assertEqual(r['stats']['conversations'], 0)
        self.assertEqual(r['alerts'], [])


CONN_HEADER = '\t'.join(['#fields', 'ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h',
                         'id.resp_p', 'proto', 'orig_bytes', 'orig_pkts', 'resp_bytes', 'resp_pkts'])


def conn_log(*rows):
    lines = ['#separator \\x09', CONN_HEADER]
    lines.extend(rows)
    return '\n'.join(lines) + '\n'


def conn_row(orig_h, orig_p, resp_h, resp_p, proto, ob, op, rb, rp, ts=1.0, uid='C1'):
    return '\t'.join([str(ts), uid, orig_h, str(orig_p), resp_h, str(resp_p),
                      proto, str(ob), str(op), str(rb), str(rp)])


class ZeekLogReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'conn.log'

    def write(self, text):
        self.path.write_text(text, encoding='utf-8')

    def test_report_counts_connections_and_packets(self):
        text = conn_log(
            conn_row('192.0.2.10', 50000, '198.51.100.20', 80, 'tcp', 100, 2, 900, 5),
            conn_row('192.0.2.10', 50001, '198.51.100.53', 53, 'udp', 60, 1, 120, 1),
        )
        report = wb.zeek_report(text)
        self.assertEqual(report['stats']['source'], 'zeek-conn')
        self.assertEqual(report['stats']['connections'], 2)
        self.assertEqual(report['stats']['directional_flows'], 4)
        self.assertEqual(report['stats']['packets'], 9)
        self.assertEqual(report['stats']['protocols'], {'TCP': 1, 'UDP': 1})
        self.assertEqual(report['alerts'], [])

    def test_report_pseudonymizes_every_address(self):
        text = conn_log(conn_row('192.0.2.10', 50000, '198.51.100.20', 80, 'tcp', 100, 2, 900, 5))
        blob = json.dumps(wb.zeek_report(text))
        for private in ('192.0.2.10', '198.51.100.20'):
            self.assertNotIn(private, blob)
        first = wb.zeek_report(text)['top_flows'][0]['source']
        second = wb.zeek_report(text)['top_flows'][0]['source']
        self.assertNotEqual(first, second)

    def test_cli_reads_a_log_and_exits_clean(self):
        self.write(conn_log(conn_row('192.0.2.10', 50000, '198.51.100.20', 80, 'tcp', 100, 2, 900, 5)))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(wb.main(['--zeek-conn', str(self.path), '--format', 'json']), 0)
        self.assertEqual(json.loads(out.getvalue())['stats']['connections'], 1)

    def test_cli_needs_exactly_one_input(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(wb.main([]), 2)
            self.assertEqual(wb.main(['capture.pcap', '--zeek-conn', 'conn.log']), 2)
            self.assertEqual(wb.main(['--zeek-conn', str(self.path) + 'missing']), 2)


class TcpFlagTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'flags.pcap'
    def write(self,frames,**kw):
        self.path.write_bytes(demo.capture(frames,**kw))
    def run_report(self,**kw):
        return wb.investigate(self.path,**kw)

    def test_flags_are_counted_per_packet(self):
        self.write([demo.tcp_frame(443), demo.tcp_frame(443, 0x12),
                    demo.tcp_frame(80, 0x04), demo.tcp_frame(80, 0x11)])
        flags = self.run_report()['stats']['tcp_flags']
        self.assertEqual(flags['syn'], 2)
        self.assertEqual(flags['syn_ack'], 1)
        self.assertEqual(flags['ack'], 2)
        self.assertEqual(flags['rst'], 1)
        self.assertEqual(flags['fin'], 1)
        self.assertNotIn('psh', flags)

    def test_a_reset_is_visible_next_to_a_fin(self):
        self.write([demo.tcp_frame(22, 0x14), demo.tcp_frame(22, 0x11)])
        flags = self.run_report()['stats']['tcp_flags']
        self.assertEqual(flags['rst'], 1)
        self.assertEqual(flags['fin'], 1)

    def test_no_tcp_packets_means_no_flags(self):
        self.write([demo.dns_frame()])
        self.assertEqual(self.run_report()['stats']['tcp_flags'], {})

    def test_text_report_prints_the_flag_line(self):
        self.write([demo.tcp_frame(443), demo.tcp_frame(443, 0x12)])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            wb.print_report(self.run_report(), 'text')
        text = out.getvalue()
        self.assertIn('TCP flags: syn=2, syn_ack=1', text)


class CaptureSpanTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'span.pcap'
    def write(self,frames,**kw):
        self.path.write_bytes(demo.capture(frames,**kw))
    def run_report(self,**kw):
        return wb.investigate(self.path,**kw)

    def test_span_and_rate_come_from_packet_times(self):
        self.write([demo.tcp_frame(443) for _ in range(4)])
        stats = self.run_report()['stats']
        self.assertEqual(stats['duration_seconds'], 3.0)
        self.assertEqual(stats['packets_per_second'], 1.33)
        self.assertTrue(stats['first_packet'] < stats['last_packet'])

    def test_a_single_packet_has_no_rate(self):
        self.write([demo.tcp_frame(443)])
        stats = self.run_report()['stats']
        self.assertEqual(stats['duration_seconds'], 0.0)
        self.assertIsNone(stats['packets_per_second'])

    def test_an_empty_capture_has_no_span(self):
        self.write([])
        stats = self.run_report()['stats']
        self.assertIsNone(stats['first_packet'])
        self.assertIsNone(stats['last_packet'])

    def test_text_report_prints_the_span(self):
        self.write([demo.tcp_frame(443) for _ in range(3)])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            wb.print_report(self.run_report(), 'text')
        self.assertIn('Capture span:', out.getvalue())
        self.assertIn('(2.0s, 1.5 packet/s)', out.getvalue())


class TopLimitTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'top.pcap'
    def write(self,frames,**kw):
        self.path.write_bytes(demo.capture(frames,**kw))
    def run_report(self,**kw):
        return wb.investigate(self.path,**kw)

    def test_top_limits_the_listed_flows(self):
        self.write([demo.tcp_frame(port) for port in range(4000, 4006)])
        report = self.run_report(top=2)
        self.assertEqual(len(report['top_flows']), 2)
        self.assertEqual(report['settings']['top'], 2)
        self.assertEqual(len(self.run_report()['top_flows']), 6)

    def test_top_limits_the_listed_conversations(self):
        self.write([demo.tcp_frame(port) for port in range(4000, 4006)])
        self.assertEqual(len(self.run_report(top=3)['conversations']), 3)

    def test_top_outside_the_range_is_rejected(self):
        self.write([demo.tcp_frame(443)])
        with self.assertRaises(ValueError):
            self.run_report(top=0)
        with self.assertRaises(ValueError):
            self.run_report(top=101)

    def test_cli_passes_top_through(self):
        self.write([demo.tcp_frame(port) for port in range(4000, 4006)])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = wb.main([str(self.path), '--top', '2', '--format', 'json'])
        report = json.loads(out.getvalue())
        self.assertEqual(len(report['top_flows']), 2)
        self.assertEqual(code, 0)


class SortOrderTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'sort.pcap'
    def write(self,frames,**kw):
        self.path.write_bytes(demo.capture(frames,**kw))
    def run_report(self,**kw):
        return wb.investigate(self.path,**kw)

    def test_bytes_is_the_default_order(self):
        # one big packet to 443 and three small ones to 80
        self.write([demo.tcp_frame(443, payload=b'x'*900)] + [demo.tcp_frame(80) for _ in range(3)])
        report = self.run_report()
        self.assertEqual(report['settings']['sort_by'], 'bytes')
        self.assertEqual(report['top_flows'][0]['target_port'], 443)

    def test_packets_order_puts_the_busiest_flow_first(self):
        self.write([demo.tcp_frame(443, payload=b'x'*900)] + [demo.tcp_frame(80) for _ in range(3)])
        report = self.run_report(sort_by='packets')
        self.assertEqual(report['settings']['sort_by'], 'packets')
        self.assertEqual(report['top_flows'][0]['target_port'], 80)
        self.assertEqual(report['top_flows'][0]['packets'], 3)

    def test_an_unknown_order_is_rejected(self):
        self.write([demo.tcp_frame(443)])
        with self.assertRaises(ValueError):
            self.run_report(sort_by='weight')


class TextConversationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'convs.pcap'
    def write(self,frames,**kw):
        self.path.write_bytes(demo.capture(frames,**kw))
    def text(self,**kw):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            wb.print_report(wb.investigate(self.path,**kw), 'text')
        return out.getvalue()

    def test_text_report_lists_top_conversations(self):
        self.write([demo.tcp_frame(443) for _ in range(3)])
        text = self.text()
        self.assertIn('Top conversations:', text)
        self.assertIn('packets=3/0', text)
        self.assertIn('(one-way)', text)

    def test_text_report_lists_at_most_five(self):
        self.write([demo.tcp_frame(port) for port in range(4100, 4110)])
        text = self.text()
        listed = [line for line in text.splitlines() if line.startswith('  ') and '<->' in line]
        self.assertEqual(len(listed), 5)

    def test_no_conversations_means_no_heading(self):
        self.write([icmp4_frame(8)])
        self.assertNotIn('Top conversations:', self.text())


class IcmpTextLineTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'icmp.pcap'
    def text(self,frames):
        self.path.write_bytes(demo.capture(frames))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            wb.print_report(wb.investigate(self.path), 'text')
        return out.getvalue()

    def test_text_report_names_the_icmp_types(self):
        text = self.text([icmp4_frame(8), icmp4_frame(8), icmp4_frame(3)])
        self.assertIn('ICMP types: echo-request=2, destination-unreachable=1', text)

    def test_no_icmp_means_no_line(self):
        self.assertNotIn('ICMP types:', self.text([demo.tcp_frame(443)]))


class HtmlReportTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'report.pcap'
    def write(self,frames,**kw):
        self.path.write_bytes(demo.capture(frames,**kw))
    def html(self,**kw):
        return wb.render_html(wb.investigate(self.path,**kw))

    def test_html_is_one_self_contained_page(self):
        self.write([demo.tcp_frame(port) for port in range(20, 32)] + [demo.dns_frame()])
        page = self.html()
        self.assertTrue(page.startswith('<!DOCTYPE html>'))
        self.assertIn('<title>Capture report</title>', page)
        self.assertIn('<h2>Summary</h2>', page)
        self.assertNotIn('http://', page.split('</style>')[1])
        self.assertNotIn('<script', page)

    def test_html_shows_the_alert_and_the_counts(self):
        self.write([demo.tcp_frame(port) for port in range(20, 32)])
        page = self.html()
        self.assertIn('possible-port-scan', page)
        self.assertIn('<h2>Alerts</h2>', page)
        self.assertIn('12', page)

    def test_html_carries_no_raw_addresses(self):
        self.write([demo.tcp_frame(port) for port in range(20, 32)] + [demo.dns_frame()])
        page = self.html()
        for private in ('192.0.2.10', '198.51.100.20', 'demo.test'):
            self.assertNotIn(private, page)

    def test_cli_prints_html(self):
        self.write([demo.tcp_frame(443)])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = wb.main([str(self.path), '--format', 'html'])
        self.assertEqual(code, 0)
        self.assertIn('<!DOCTYPE html>', out.getvalue())

    def test_html_shows_the_protocol_lines_the_text_report_shows(self):
        self.write([demo.tcp_frame(443, flags=2), icmp4_frame(8)])
        page = self.html()
        self.assertIn('Capture span', page)
        self.assertIn('TCP flags', page)
        self.assertIn('syn=1', page)
        self.assertIn('ICMP types', page)
        self.assertIn('echo-request=1', page)

    def test_html_for_a_zeek_report(self):
        text = conn_log(conn_row('192.0.2.10', 50000, '198.51.100.20', 80, 'tcp', 100, 2, 900, 5))
        page = wb.render_html(wb.zeek_report(text))
        self.assertIn('Zeek conn.log', page)
        self.assertNotIn('192.0.2.10', page)


class DnsQueryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'dns.pcap'
    def write(self,frames,**kw):
        self.path.write_bytes(demo.capture(frames,**kw))

    def test_text_report_lists_the_dns_names_it_counts(self):
        self.write([demo.dns_frame(), demo.dns_frame()])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = wb.main([str(self.path)])
        self.assertEqual(code, 0)
        self.assertIn('Top DNS queries:', out.getvalue())
        self.assertIn('queries=2', out.getvalue())
        self.assertNotIn('demo.test', out.getvalue())

    def test_html_and_markdown_carry_the_dns_table(self):
        self.write([demo.dns_frame()])
        report = wb.investigate(self.path)
        page = wb.render_html(report)
        self.assertIn('<h2>DNS queries</h2>', page)
        self.assertIn('<th>Queries</th>', page)
        md = wb.render_markdown(report)
        self.assertIn('## DNS queries', md)
        self.assertIn('| Name | Type | Queries |', md)

    def test_a_capture_without_dns_shows_no_dns_section(self):
        self.write([demo.tcp_frame(443)])
        report = wb.investigate(self.path)
        self.assertNotIn('<h2>DNS queries</h2>', wb.render_html(report))
        self.assertIn('## DNS queries\nNone.', wb.render_markdown(report))


class TimelineTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'scan.pcap'
    def write(self,frames,**kw):
        self.path.write_bytes(demo.capture(frames,**kw))

    def test_timeline_is_oldest_first_and_holds_the_alert(self):
        self.write([demo.tcp_frame(port) for port in range(20, 32)])
        timeline = wb.report_timeline(wb.investigate(self.path))
        self.assertTrue(timeline)
        self.assertEqual([row[0] for row in timeline], sorted(row[0] for row in timeline))
        self.assertIn('alert', [row[1] for row in timeline])
        self.assertTrue(any('possible-port-scan' in row[2] for row in timeline))

    def test_text_html_and_markdown_show_the_timeline(self):
        self.write([demo.tcp_frame(port) for port in range(20, 32)])
        report = wb.investigate(self.path)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            wb.print_report(report, 'text')
        self.assertIn('Timeline:', out.getvalue())
        self.assertIn('<h2>Timeline</h2>', wb.render_html(report))
        self.assertIn('## Timeline', wb.render_markdown(report))
        self.assertNotIn('192.0.2.10', wb.render_html(report))


class TimelineInJsonTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'scan.pcap'
    def write(self,frames,**kw):
        self.path.write_bytes(demo.capture(frames,**kw))

    def test_json_carries_the_timeline_the_other_reports_show(self):
        self.write([demo.tcp_frame(port) for port in range(20, 32)])
        report = wb.investigate(self.path)
        self.assertIn('timeline', report)
        self.assertTrue(report['timeline'])
        self.assertEqual([row[0] for row in report['timeline']],
                         sorted(row[0] for row in report['timeline']))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            wb.print_report(report, 'json')
        self.assertIn('"timeline"', out.getvalue())

    def test_a_zeek_report_has_one_too(self):
        text = conn_log(conn_row('192.0.2.10', 50000, '198.51.100.20', 80, 'tcp', 100, 2, 900, 5))
        report = wb.zeek_report(text)
        self.assertIn('timeline', report)
        self.assertNotIn('192.0.2.10', json.dumps(report['timeline']))


class MarkdownReportTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'report.pcap'
    def write(self,frames,**kw):
        self.path.write_bytes(demo.capture(frames,**kw))
    def md(self,**kw):
        return wb.render_markdown(wb.investigate(self.path,**kw))

    def test_markdown_is_a_report_with_tables(self):
        self.write([demo.tcp_frame(port) for port in range(20, 32)])
        page = self.md()
        self.assertTrue(page.startswith('# Capture report'))
        self.assertIn('## Summary', page)
        self.assertIn('## Alerts', page)
        self.assertIn('| Rule | Severity | Source | Target | Ports | Detected |', page)
        self.assertIn('possible-port-scan', page)

    def test_markdown_escapes_a_pipe_inside_a_cell(self):
        self.write([demo.tcp_frame(443)])
        report = wb.investigate(self.path)
        report['notices'].append('a|b')
        page = wb.render_markdown(report)
        self.assertIn('a\\|b', page)
        self.assertNotIn('a|b', page)

    def test_markdown_carries_no_raw_addresses(self):
        self.write([demo.tcp_frame(port) for port in range(20, 32)] + [demo.dns_frame()])
        page = self.md()
        for private in ('192.0.2.10', '198.51.100.20', 'demo.test'):
            self.assertNotIn(private, page)

    def test_markdown_for_a_zeek_report(self):
        text = conn_log(conn_row('192.0.2.10', 50000, '198.51.100.20', 80, 'tcp', 100, 2, 900, 5))
        page = wb.render_markdown(wb.zeek_report(text))
        self.assertIn('Zeek conn.log', page)
        self.assertNotIn('192.0.2.10', page)

    def test_cli_prints_markdown(self):
        self.write([demo.tcp_frame(443)])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = wb.main([str(self.path), '--format', 'md'])
        self.assertEqual(code, 0)
        self.assertTrue(out.getvalue().startswith('# Capture report'))


class ZeekScanRuleTests(unittest.TestCase):
    def scan(self, rows, **kw):
        return wb.zeek_report(conn_log(*rows), **kw)['alerts']

    def test_a_later_burst_gets_its_own_alert_too(self):
        rows = [conn_row('192.0.2.10', 50000 + i, '198.51.100.20', 20 + i, 'tcp', 100, 2, 0, 0,
                         ts=1.0 + i, uid='A%d' % i) for i in range(10)]
        rows += [conn_row('192.0.2.10', 50000 + i, '198.51.100.20', 40 + i, 'tcp', 100, 2, 0, 0,
                          ts=600.0 + i, uid='B%d' % i) for i in range(10)]
        alerts = self.scan(rows)
        self.assertEqual(len(alerts), 2)
        self.assertEqual(alerts[1]['evidence_connections'][0], 'B0')

    def test_ten_ports_from_one_source_raise_the_alert(self):
        rows = [conn_row('192.0.2.10', 50000 + i, '198.51.100.20', 20 + i, 'tcp', 100, 2, 0, 0,
                         ts=1.0 + i, uid='C%d' % i) for i in range(10)]
        alerts = self.scan(rows)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]['rule'], 'possible-port-scan')
        self.assertEqual(alerts[0]['distinct_destination_ports'], 10)
        self.assertEqual(len(alerts[0]['evidence_connections']), 10)
        self.assertNotIn('192.0.2.10', json.dumps(alerts))

    def test_nine_ports_are_below_the_threshold(self):
        rows = [conn_row('192.0.2.10', 50000 + i, '198.51.100.20', 20 + i, 'tcp', 100, 2, 0, 0,
                         ts=1.0 + i) for i in range(9)]
        self.assertEqual(self.scan(rows), [])

    def test_connections_spread_beyond_the_window_do_not_count(self):
        rows = [conn_row('192.0.2.10', 50000 + i, '198.51.100.20', 20 + i, 'tcp', 100, 2, 0, 0,
                         ts=1.0 + i * 10) for i in range(10)]
        self.assertEqual(self.scan(rows, window=60), [])
        self.assertEqual(len(self.scan(rows, window=200)), 1)

    def test_repeated_port_does_not_count_twice(self):
        rows = [conn_row('192.0.2.10', 50000 + i, '198.51.100.20', 443, 'tcp', 100, 2, 0, 0,
                         ts=1.0 + i) for i in range(12)]
        self.assertEqual(self.scan(rows), [])

    def test_scope_text_no_longer_promises_no_alerts(self):
        report = wb.zeek_report(conn_log())
        self.assertNotIn('not applied to logs', report['scope'])
        self.assertEqual(report['settings']['port_threshold'], 10)


class AlertExitCodeTests(unittest.TestCase):
    def report(self, *severities):
        return {'alerts': [{'rule': 'test-rule', 'severity': s} for s in severities]}

    def test_any_is_the_default_bar(self):
        self.assertEqual(wb.alert_exit_code(self.report()), 0)
        self.assertEqual(wb.alert_exit_code(self.report('low')), 1)
        self.assertEqual(wb.alert_exit_code(self.report('critical')), 1)

    def test_a_level_fails_from_that_level_up_only(self):
        self.assertEqual(wb.alert_exit_code(self.report('medium'), 'medium'), 1)
        self.assertEqual(wb.alert_exit_code(self.report('medium'), 'high'), 0)
        self.assertEqual(wb.alert_exit_code(self.report('critical'), 'high'), 1)

    def test_none_never_fails_on_alerts(self):
        self.assertEqual(wb.alert_exit_code(self.report('critical'), 'none'), 0)

    def test_an_unknown_severity_does_not_clear_a_bar(self):
        self.assertEqual(wb.alert_exit_code(self.report('urgent'), 'low'), 0)

    def test_an_unknown_threshold_is_refused(self):
        with self.assertRaises(ValueError):
            wb.alert_exit_code(self.report('medium'), 'severe')


class FailOnCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'test.pcap'

    def write(self, frames):
        self.path.write_bytes(demo.capture(frames))

    def test_the_default_bar_still_fails_on_an_alert(self):
        self.write([demo.tcp_frame(p) for p in range(12)])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(wb.main([str(self.path)]), 1)

    def test_a_higher_bar_lets_the_medium_scan_through(self):
        self.write([demo.tcp_frame(p) for p in range(12)])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(wb.main([str(self.path), '--fail-on', 'high']), 0)

    def test_none_reports_a_noisy_capture_without_failing(self):
        self.write([demo.tcp_frame(p) for p in range(12)])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(wb.main([str(self.path), '--fail-on', 'none']), 0)
        self.assertIn('possible-port-scan', out.getvalue())

    def test_an_unreadable_capture_still_exits_two(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(wb.main([str(self.path), '--fail-on', 'none']), 2)


class HostSummaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'test.pcap'

    def write(self, frames):
        self.path.write_bytes(demo.capture(frames))

    def test_hosts_say_who_was_busy(self):
        self.write([demo.tcp_frame(p) for p in range(12)])
        report = wb.investigate(self.path)
        hosts = report['hosts']
        self.assertEqual(len(hosts), 2)
        scanner = hosts[0]
        self.assertEqual(scanner['ports_contacted'], 12)
        self.assertEqual(scanner['ports_served'], 0)
        self.assertEqual(scanner['packets'], 12)
        self.assertEqual(scanner['peers'], 1)
        target = hosts[1]
        self.assertEqual(target['ports_contacted'], 0)
        self.assertEqual(target['ports_served'], 1)

    def test_hosts_are_pseudonymized_like_the_rest(self):
        self.write([demo.tcp_frame(443)])
        hosts = wb.investigate(self.path)['hosts']
        self.assertTrue(all(h['host'].startswith('ip-') for h in hosts))
        self.assertNotIn('10.', str(hosts))

    def test_every_renderer_shows_the_hosts(self):
        self.write([demo.tcp_frame(p) for p in range(12)])
        report = wb.investigate(self.path)
        self.assertIn('## Hosts', wb.render_markdown(report))
        self.assertIn('<h2>Hosts</h2>', wb.render_html(report))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            wb.main([str(self.path)])
        self.assertIn('Top hosts:', out.getvalue())

    def test_a_zeek_report_says_none_instead_of_breaking(self):
        report = wb.zeek_report(conn_log())
        self.assertNotIn('hosts', report)
        self.assertIn('<h2>Hosts</h2><p>None.</p>', wb.render_html(report))
        self.assertIn('## Hosts\nNone.', wb.render_markdown(report))


class TextSummaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'test.pcap'
        self.path.write_bytes(demo.capture([demo.tcp_frame(443), demo.dns_frame()]))

    def text(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            wb.main([str(self.path), *args])
        return out.getvalue()

    def test_text_report_prints_the_summary_rows_not_a_raw_dict(self):
        text = self.text()
        self.assertIn('Decoded packets: 2', text)
        self.assertIn('DNS questions: 1', text)
        self.assertNotIn("Stats: {", text)
        # the rows the lines above already carry are not printed twice
        self.assertEqual(text.count('Capture span'), 1)
