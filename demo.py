"""Builds practice captures. It only writes files and never sends a packet.

python3 demo.py            writes demo.pcap, 45 minutes of made-up traffic with 7 problems in it
"""
import ipaddress
import random
import struct
import sys

SYN, ACK, SYNACK, FIN = 0x02, 0x10, 0x12, 0x11


def mac(n):
    return bytes([2, 0, 0, 0, n >> 8 & 255, n & 255])


def ether(payload, kind=0x0800, src=1, dst=2):
    return mac(dst) + mac(src) + struct.pack('!H', kind) + payload


def ip(src, dst, proto, payload, size=None):
    """size lets a packet claim to be bigger than what was captured, as with tcpdump -s."""
    a, b = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    if a.version == 6:
        return struct.pack('!IHBB', 6 << 28, len(payload), proto, 64) + a.packed + b.packed + payload
    return struct.pack('!BBHHHBBH', 0x45, 0, size or 20 + len(payload), 0, 0, 64, proto, 0) + a.packed + b.packed + payload


def tcp(src, sport, dst, dport, flags=SYN, size=None):
    kind = 0x86DD if ':' in src else 0x0800
    return ether(ip(src, dst, 6, struct.pack('!HHIIBBHHH', sport, dport, 0, 0, 0x50, flags, 8192, 0, 0), size), kind)


def udp(src, sport, dst, dport, data=b''):
    return ether(ip(src, dst, 17, struct.pack('!HHHH', sport, dport, 8 + len(data), 0) + data), 0x86DD if ':' in src else 0x0800)


def dns(src, name, server='192.168.1.1'):
    labels = b''.join(bytes([len(p)]) + p.encode() for p in name.split('.')) + b'\0'
    return udp(src, 40000, server, 53, struct.pack('!HHHHHH', 1, 0x100, 1, 0, 0, 0) + labels + b'\0\1\0\1')


def arp(address, owner):
    body = struct.pack('!HHBBH', 1, 0x0800, 6, 4, 2) + mac(owner) + ipaddress.ip_address(address).packed + mac(9) + ipaddress.ip_address('192.168.1.9').packed
    return ether(body, 0x0806, src=owner)


def wire_size(data):
    """How big the packet really was, even if only its start was kept."""
    return max(len(data), 14 + struct.unpack('!H', data[16:18])[0]) if data[12:14] == b'\x08\0' else len(data)


def write_pcap(path, packets, link=1):
    with open(path, 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, link))
        for ts, data in packets:
            micros = round(ts * 1e6)
            f.write(struct.pack('<IIII', micros // 10**6, micros % 10**6, len(data), wire_size(data)) + data)


def session(rng, t, src, dst, port, up=3, down=8):
    """One ordinary connection: handshake, some data, goodbye."""
    sport = rng.randint(32768, 60999)
    out = [(t, tcp(src, sport, dst, port, SYN)), (t + .02, tcp(dst, port, src, sport, SYNACK)), (t + .03, tcp(src, sport, dst, port, ACK))]
    at = t + .04
    for _ in range(up):
        at += rng.uniform(.01, .3)
        out.append((at, tcp(src, sport, dst, port, ACK, rng.randint(80, 900))))
    for _ in range(down):
        at += rng.uniform(.01, .2)
        out.append((at, tcp(dst, port, src, sport, ACK, rng.randint(400, 1500))))
    return out + [(at + .05, tcp(src, sport, dst, port, FIN))]


def normal(seed=1, start=1_767_000_000, minutes=45, people=6):
    """Browsing, name lookups, video, a printer and time checks, with uneven busy and quiet spells."""
    rng, out = random.Random(seed), []
    sites = [f'{rng.choice([93, 104, 142, 151])}.{rng.randint(1, 250)}.{rng.randint(1, 250)}.{rng.randint(1, 250)}' for _ in range(60)]
    names = ['www.example.com', 'mail.example.org', 'cdn.assets-static.example.net', 'api.example.com', 'updates.example.org']
    end = start + minutes * 60
    for person in range(people):
        me, t = f'192.168.1.{10 + person}', start + rng.uniform(0, 30)
        while t < end:
            for _ in range(rng.randint(2, 14)):  # one page opens many connections
                t += rng.uniform(.01, .4)
                out.append((t, dns(me, rng.choice(names))))
                out += session(rng, t + .05, me, rng.choice(sites), rng.choice([443, 443, 443, 80]), rng.randint(1, 6), rng.randint(3, 20))
            t += rng.expovariate(1 / 25)
        for _ in range(3):
            out += session(rng, rng.uniform(start, end - 60), me, '192.168.1.40', 631, 12, 2)
        at = start + rng.uniform(0, 60)
        while at < end:
            out.append((at, udp(me, 123, '192.168.1.1', 123, b'x' * 48)))
            at += 64
    for n in range(0, minutes * 60, 60):
        out += [(start + n + i, arp(f'192.168.1.{10 + i}', 10 + i)) for i in range(people)] + [(start + n + 7, arp('192.168.1.1', 1))]
    return [p for p in out if p[0] < end]


def problems(seed=1, start=1_767_000_000):
    """The seven planted problems. Returns {kind: packets}."""
    rng = random.Random(seed + 1000)
    at = lambda minute: start + minute * 60
    ports = rng.sample(range(1, 10000), 300)
    blob = lambda n: ''.join(rng.choice('abcdefghijklmnopqrstuvwxyz234567') for _ in range(n))
    return {
        'port-scan': [(at(6) + i * .05, tcp('192.168.1.66', 45000, '192.168.1.40', p)) for i, p in enumerate(ports)],
        'host-sweep': [(at(9) + i * .1, tcp('192.168.1.66', 45001, f'192.168.1.{i + 1}', 445)) for i in range(120)],
        'login-guessing': [p for i in range(40) for p in session(rng, at(14) + i * 1.5, '192.168.1.66', '192.168.1.20', 22, 4, 4)],
        'arp-change': [(at(19) + i * 2, arp('192.168.1.1', 66)) for i in range(20)],
        'beacon': [p for i in range(25) for p in session(rng, at(3) + i * 90 + rng.uniform(-1.5, 1.5), '192.168.1.13', '203.0.113.77', 8443, 1, 1)],
        'dns-tunnel': [(at(27) + i * .6, dns('192.168.1.12', f'{blob(48)}.{blob(20)}.t.badzone.example')) for i in range(150)],
        'big-upload': [(at(34) + i * .012, tcp('192.168.1.11', 50555, '198.51.100.200', 443, ACK, 1500)) for i in range(12000)],
    }


if __name__ == '__main__':
    path = sys.argv[1] if len(sys.argv) > 1 else 'demo.pcap'
    traffic = sorted(normal() + [p for group in problems().values() for p in group], key=lambda p: p[0])
    write_pcap(path, traffic)
    print(f'Wrote {len(traffic):,} packets to {path}')
