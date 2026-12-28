"""Reads .pcap and .pcapng captures and pulls out the few fields the detectors need."""
import socket
import struct
from collections import namedtuple

Packet = namedtuple('Packet', 'ts src dst proto sport dport flags length query arp')
MAX_PACKET = 1 << 20


class CaptureError(Exception):
    pass


def _mac(raw):
    return ':'.join(f'{b:02x}' for b in raw)


def _query(data):
    """The name asked for in a DNS packet."""
    if len(data) < 17 or not struct.unpack_from('!H', data, 4)[0]:
        return None
    labels, at = [], 12
    while at < len(data) and len(labels) < 128:
        size = data[at]
        if size == 0:
            return '.'.join(labels) or None
        if size > 63 or at + 1 + size > len(data):
            return None
        labels.append(data[at + 1:at + 1 + size].decode('latin-1'))
        at += 1 + size
    return None


def _network(ts, data, kind, length):
    if kind == 0x0806:  # ARP: which hardware address claims which IP
        if len(data) < 28 or data[:6] != b'\0\1\x08\0\6\4':
            return None
        ip = socket.inet_ntoa(data[14:18])
        return Packet(ts, ip, socket.inet_ntoa(data[24:28]), 'arp', None, None, 0, length, None, (ip, _mac(data[8:14])))
    first = True
    if kind == 0x0800:
        if len(data) < 20 or data[0] >> 4 != 4:
            return None
        head = (data[0] & 15) * 4
        if head < 20:
            return None
        proto, src, dst = data[9], socket.inet_ntoa(data[12:16]), socket.inet_ntoa(data[16:20])
        first = not struct.unpack_from('!H', data, 6)[0] & 0x1FFF
    elif kind == 0x86DD:
        if len(data) < 40 or data[0] >> 4 != 6:
            return None
        head, proto = 40, data[6]
        src, dst = socket.inet_ntop(socket.AF_INET6, data[8:24]), socket.inet_ntop(socket.AF_INET6, data[24:40])
        while proto in (0, 43, 60) and len(data) >= head + 8:  # step over extension headers
            proto, head = data[head], head + (data[head + 1] + 1) * 8
        if proto == 44 and len(data) >= head + 8:
            first = not struct.unpack_from('!H', data, head + 2)[0] >> 3
            proto, head = data[head], head + 8
    else:
        return None
    name = {6: 'tcp', 17: 'udp', 1: 'icmp', 58: 'icmp'}.get(proto, str(proto))
    sport = dport = query = None
    flags = 0
    if first and proto == 6 and len(data) >= head + 14:
        sport, dport = struct.unpack_from('!HH', data, head)
        flags = data[head + 13]
    elif first and proto == 17 and len(data) >= head + 8:
        sport, dport = struct.unpack_from('!HH', data, head)
        if dport == 53:
            query = _query(data[head + 8:])
    return Packet(ts, src, dst, name, sport, dport, flags, length, query, None)


def decode(ts, data, link, length):
    """Turns one captured frame into a Packet, or None if it isn't IP or ARP."""
    if link == 1:  # Ethernet
        if len(data) < 14:
            return None
        kind, at = struct.unpack_from('!H', data, 12)[0], 14
        while kind in (0x8100, 0x88A8) and len(data) >= at + 4:
            kind, at = struct.unpack_from('!H', data, at + 2)[0], at + 4
    elif link == 113 and len(data) >= 16:  # tcpdump -i any
        kind, at = struct.unpack_from('!H', data, 14)[0], 16
    elif link == 276 and len(data) >= 20:  # newer tcpdump -i any
        kind, at = struct.unpack_from('!H', data, 0)[0], 20
    elif link in (12, 14, 101) and data:  # bare IP, as on a VPN
        kind, at = {4: 0x0800, 6: 0x86DD}.get(data[0] >> 4, 0), 0
    else:
        return None
    return _network(ts, data[at:], kind, length)


def _take(f, size):
    """Reads exactly size bytes, or returns None at the end of the capture."""
    parts = []
    while size:
        part = f.read(size)
        if not part:
            return None
        parts.append(part)
        size -= len(part)
    return b''.join(parts)


LINKS = {1, 12, 14, 101, 113, 276}


def _check_link(link):
    if link not in LINKS:
        raise CaptureError(f'This capture uses link type {link}, which Chowki cannot read. Wi-Fi monitor mode is one example.')
    return link


def _pcap(f, magic):
    order = '<' if magic[0] in (0xD4, 0x4D) else '>'
    scale = 1e-9 if magic in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d') else 1e-6
    head = _take(f, 20)
    if head is None:
        return
    link = _check_link(struct.unpack(order + 'I', head[16:])[0] & 0xFFFF)
    while (head := _take(f, 16)) is not None:
        seconds, part, size, length = struct.unpack(order + 'IIII', head)
        if size > MAX_PACKET:
            raise CaptureError('The capture is damaged: a packet claims an impossible size.')
        if (data := _take(f, size)) is None:
            return
        if packet := decode(seconds + part * scale, data, link, length):
            yield packet


def _pcapng(f):
    order, interfaces, start = '<', [], True
    while True:
        if start:
            kind = b'\x0a\x0d\x0d\x0a'
        elif (kind := _take(f, 4)) is None:
            return
        size = _take(f, 4)
        if size is None:
            return
        if kind == b'\x0a\x0d\x0d\x0a':
            mark = _take(f, 4)
            if mark is None:
                return
            order, interfaces = '<' if mark == b'\x4d\x3c\x2b\x1a' else '>', []
            left = struct.unpack(order + 'I', size)[0] - 12
        else:
            left = struct.unpack(order + 'I', size)[0] - 8
        start = False
        if not 4 <= left <= MAX_PACKET * 16:
            raise CaptureError('The capture is damaged: a block claims an impossible size.')
        if (body := _take(f, left)) is None:
            return
        body, number = body[:-4], struct.unpack(order + 'I', kind)[0]
        if number == 1 and len(body) >= 8:  # interface description
            tick, at = 1e-6, 8
            while at + 4 <= len(body):
                option, n = struct.unpack_from(order + 'HH', body, at)
                if option == 9 and n and at + 4 < len(body):
                    raw = body[at + 4]
                    tick = 2.0 ** -(raw & 127) if raw & 128 else 10.0 ** -raw
                if option == 0:
                    break
                at += 4 + n + -n % 4
            interfaces.append((struct.unpack_from(order + 'H', body)[0], tick))
        elif number == 6 and len(body) >= 20:  # packet
            which, high, low, size, length = struct.unpack_from(order + 'IIIII', body)
            if which < len(interfaces):
                link, tick = interfaces[which]
                if packet := decode((high << 32 | low) * tick, body[20:20 + size], link, length):
                    yield packet


def read(f):
    """Yields packets from an open binary file or pipe."""
    magic = _take(f, 4)
    if magic in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d'):
        yield from _pcap(f, magic)
    elif magic == b'\x0a\x0d\x0d\x0a':
        yield from _pcapng(f)
    elif magic is None:
        raise CaptureError('The capture is empty. If you are piping from tcpdump, check that it started.')
    else:
        raise CaptureError('This is not a .pcap or .pcapng capture.')
