"""python3 -m unittest"""
import io
import os
import struct
import tempfile
import unittest

import demo
from capture import CaptureError, decode, read
from demo import ACK, SYN, SYNACK, arp, dns, tcp, udp
from detect import Detector, Settings
from report import clean, html_report


def run(packets, **settings):
    d = Detector(Settings(**settings))
    for ts, data in sorted(packets, key=lambda p: p[0]):
        d.feed(decode(ts, data, 1, demo.wire_size(data)))
    d.finish()
    return d


def kinds(packets, **settings):
    return {a.kind for a in run(packets, **settings).alerts}


def pcap_bytes(packets, link=1):
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, 'x.pcap')
        demo.write_pcap(path, packets, link)
        with open(path, 'rb') as f:
            return f.read()


class Reading(unittest.TestCase):
    def test_tcp_fields(self):
        p = decode(5.0, tcp('192.168.1.2', 1234, '10.0.0.9', 80, SYN), 1, 54)
        self.assertEqual((p.src, p.sport, p.dst, p.dport, p.proto, p.flags), ('192.168.1.2', 1234, '10.0.0.9', 80, 'tcp', SYN))

    def test_ipv6(self):
        p = decode(5.0, tcp('fe80::1', 1, 'fe80::2', 22, SYN), 1, 74)
        self.assertEqual((p.src, p.dst, p.dport), ('fe80::1', 'fe80::2', 22))

    def test_dns_name(self):
        self.assertEqual(decode(0, dns('192.168.1.2', 'www.example.com'), 1, 80).query, 'www.example.com')

    def test_arp_owner(self):
        self.assertEqual(decode(0, arp('192.168.1.1', 7), 1, 42).arp, ('192.168.1.1', '02:00:00:00:00:07'))

    def test_vlan_tag_is_skipped(self):
        raw = tcp('192.168.1.2', 1, '192.168.1.3', 80)
        self.assertEqual(decode(0, raw[:12] + b'\x81\0\0\5' + raw[12:], 1, 58).dport, 80)

    def test_linux_any_interface(self):
        packet = tcp('192.168.1.2', 1, '192.168.1.3', 80)[14:]
        self.assertEqual(decode(0, b'\0' * 14 + b'\x08\0' + packet, 113, 60).dport, 80)

    def test_later_fragments_have_no_ports(self):
        raw = bytearray(tcp('192.168.1.2', 1, '192.168.1.3', 80))
        raw[20:22] = struct.pack('!H', 100)
        self.assertIsNone(decode(0, bytes(raw), 1, 54).dport)

    def test_reads_pcap(self):
        packets = list(read(io.BytesIO(pcap_bytes([(1.5, tcp('192.168.1.2', 1, '192.168.1.3', 80))]))))
        self.assertEqual((len(packets), packets[0].ts), (1, 1.5))

    def test_reads_pcapng(self):
        data = tcp('192.168.1.2', 1, '192.168.1.3', 80)
        pad = data + b'\0' * (-len(data) % 4)
        block = lambda kind, body: struct.pack('<II', kind, len(body) + 12) + body + struct.pack('<I', len(body) + 12)
        ticks = 2_500_000
        raw = (block(0x0A0D0D0A, struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack('<HHI', 1, 0, 0))
               + block(6, struct.pack('<IIIII', 0, ticks >> 32, ticks & 0xFFFFFFFF, len(data), len(data)) + pad))
        packets = list(read(io.BytesIO(raw)))
        self.assertEqual((packets[0].ts, packets[0].dport), (2.5, 80))

    def test_cut_off_file_keeps_what_came_before(self):
        raw = pcap_bytes([(1, tcp('192.168.1.2', 1, '192.168.1.3', 80)), (2, tcp('192.168.1.2', 1, '192.168.1.3', 81))])
        self.assertEqual(len(list(read(io.BytesIO(raw[:-10])))), 1)

    def test_other_files_are_refused(self):
        with self.assertRaises(CaptureError):
            list(read(io.BytesIO(b'hello, this is not a capture')))

    def test_broken_packets_never_crash(self):
        for good in (tcp('192.168.1.2', 1, '192.168.1.3', 80), dns('192.168.1.2', 'a.example'), arp('192.168.1.1', 1), tcp('fe80::1', 1, 'fe80::2', 22)):
            for cut in range(len(good)):
                decode(0, good[:cut], 1, len(good))
                decode(0, good[:cut] + b'\xff' * (len(good) - cut), 1, len(good))


class Finding(unittest.TestCase):
    def test_every_planted_problem_is_found(self):
        for kind, packets in demo.problems().items():
            with self.subTest(kind):
                self.assertIn(kind, kinds(demo.normal() + packets))

    def test_ordinary_traffic_is_quiet(self):
        for seed in range(1, 9):
            with self.subTest(seed=seed):
                self.assertEqual([a.title for a in run(demo.normal(seed)).alerts], [])

    def test_flood_from_many_addresses(self):
        flood = [(i * .01, tcp(f'198.51.{i % 200}.{i % 250 + 1}', 1000 + i, '192.168.1.20', 80)) for i in range(600)]
        self.assertEqual(kinds(flood), {'syn-flood'})

    def test_busy_server_is_not_a_flood(self):
        busy = [p for i in range(600) for p in ((i * .01, tcp(f'198.51.{i % 200}.9', 1000 + i, '192.168.1.20', 80)), (i * .01 + .001, tcp(f'198.51.{i % 200}.9', 1000 + i, '192.168.1.20', 80, ACK)))]
        self.assertEqual(kinds(busy), set())

    def test_replies_to_many_ports_are_not_a_scan(self):
        self.assertEqual(kinds([(i * .1, tcp('192.168.1.20', 80, '192.168.1.5', 30000 + i, SYNACK)) for i in range(200)]), set())

    def test_slow_scan_is_missed_by_default_and_found_when_asked(self):
        slow = [(i * 20, tcp('192.168.1.66', 4, '192.168.1.40', i + 1)) for i in range(60)]
        self.assertEqual(kinds(slow), set())
        self.assertEqual(kinds(slow, window=900), {'port-scan'})

    def test_uneven_connections_are_not_a_beacon(self):
        times, t = [], 0
        for gap in (30, 200, 45, 90, 400, 60, 20, 150, 80, 33, 250, 70):
            t += gap
            times.append((t, tcp('192.168.1.5', 1, '203.0.113.9', 443)))
        self.assertEqual(kinds(times), set())

    def test_new_device_taking_an_old_address_is_fine(self):
        self.assertEqual(kinds([(0, arp('192.168.1.30', 5)), (7200, arp('192.168.1.30', 6))]), set())

    def test_one_long_attack_is_one_alert(self):
        scan = [(i * .2, tcp('192.168.1.66', 4, '192.168.1.40', i + 1)) for i in range(1000)]
        alerts = run(scan).alerts
        self.assertEqual(len(alerts), 1)
        self.assertGreater(alerts[0].last - alerts[0].first, 150)

    def test_ignored_address_is_skipped(self):
        self.assertEqual(kinds(demo.problems()['port-scan'], ignore=('192.168.1.66',)), set())

    def test_memory_stays_bounded(self):
        d = Detector()
        for i in range(60000):
            d.feed(decode(i * .1, tcp(f'10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}', 1, '192.168.1.1', 80), 1, 54))
        self.assertLess(d.tracked(), 5000)


class Reporting(unittest.TestCase):
    def test_names_from_the_network_cannot_inject_html_or_terminal_codes(self):
        evil = [(i * .5, dns('192.168.1.12', f'{"<script>x" * 4}{i:04d}abcdefghij.\x1b[31m<b>.example')) for i in range(60)]
        d = run(evil)
        self.assertTrue(d.alerts)
        self.assertNotIn('<script>', html_report(d, 'x'))
        self.assertNotIn('\x1b', clean(d.alerts[0].title + d.alerts[0].evidence))

    def test_devices_that_were_only_scanned_are_left_out(self):
        page = html_report(run(demo.normal() + demo.problems()['host-sweep']), 'x')
        self.assertNotIn('<span>192.168.1.99<', page)
        self.assertIn('<span>192.168.1.66<', page)

    def test_report_for_empty_capture(self):
        self.assertIn('Nothing', html_report(Detector(), 'empty.pcap'))


if __name__ == '__main__':
    unittest.main()
