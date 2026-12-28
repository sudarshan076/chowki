"""Watches packets one at a time and raises alerts. Memory use stays small, so it can run for days."""
import ipaddress
from collections import Counter, deque
from dataclasses import dataclass
from functools import lru_cache
from statistics import median

SYN, ACK = 0x02, 0x10
LOGIN_PORTS = {21: 'FTP', 22: 'SSH', 23: 'Telnet', 445: 'Windows sharing', 1433: 'SQL Server', 3306: 'MySQL', 3389: 'Remote Desktop', 5432: 'PostgreSQL', 5900: 'VNC'}
HOME = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '169.254.0.0/16', '100.64.0.0/10', 'fc00::/7', 'fe80::/10', '::1/128')]


@lru_cache(maxsize=8192)
def is_local(address):
    ip = ipaddress.ip_address(address)
    return any(ip in net for net in HOME if net.version == ip.version)


@dataclass
class Settings:
    window: float = 60        # seconds looked at for scans, sweeps, logins and DNS
    scan_ports: int = 20      # different ports tried on one device
    sweep_hosts: int = 20     # different local devices tried on one port
    guesses: int = 12         # connections to one login service
    flood: int = 200          # unfinished connections within 10 seconds
    beats: int = 10           # evenly spaced connections needed to call it a beacon
    long_names: int = 20      # different long lookups under one domain
    upload_mb: float = 5      # smallest upload in one minute worth mentioning
    ignore: tuple = ()        # addresses to skip


@dataclass
class Alert:
    kind: str
    severity: str
    who: str
    title: str
    evidence: str
    advice: str
    first: float
    last: float


class Window:
    """Counts different items seen in the last few seconds."""
    __slots__ = ('items', 'counts')

    def __init__(self):
        self.items, self.counts = deque(), Counter()

    def add(self, ts, item, span):
        self.items.append((ts, item))
        self.counts[item] += 1
        self.trim(ts - span)
        return len(self.counts)

    def trim(self, before):
        while self.items and self.items[0][0] < before:
            _, item = self.items.popleft()
            self.counts[item] -= 1
            if not self.counts[item]:
                del self.counts[item]


class Device:
    __slots__ = ('bytes', 'packets', 'minutes', 'upload', 'history')

    def __init__(self):
        self.bytes = self.packets = self.upload = 0
        self.minutes, self.history = {}, deque(maxlen=60)


def size(n):
    return f'{n / 1e9:.1f} GB' if n >= 1e9 else f'{n / 1e6:.1f} MB' if n >= 1e6 else f'{n / 1e3:.0f} kB' if n >= 1000 else f'{n} bytes'


class Detector:
    MAX_DEVICES = 1000
    MAX_BEATS = 5000

    def __init__(self, settings=None, on_alert=None):
        self.settings, self.on_alert = settings or Settings(), on_alert
        self.alerts, self.devices = [], {}
        self.packets = self.bytes = 0
        self.start = self.end = None
        self._recent, self._windows, self._open, self._beats, self._owners = {}, {}, {}, {}, {}
        self._minute = self._swept = None

    def tracked(self):
        return sum(len(w.items) for w in self._windows.values()) + sum(map(len, self._open.values())) + len(self._beats) + len(self._owners) + len(self.devices)

    def feed(self, p):
        if p is None or p.src in self.settings.ignore or p.dst in self.settings.ignore:
            return
        self.packets += 1
        self.bytes += p.length
        self.start = p.ts if self.start is None else min(self.start, p.ts)
        self.end = p.ts if self.end is None else max(self.end, p.ts)
        self._roll(p.ts)
        if p.arp:
            self._ownership(p)
            return
        self._volume(p)
        if p.proto == 'tcp':
            if p.flags & SYN and not p.flags & ACK:
                self._connection(p)
            elif p.flags & ACK and not p.flags & SYN:
                waiting = self._open.get((p.dst, p.dport))
                if waiting:
                    waiting.pop((p.src, p.sport), None)
        elif p.query:
            self._lookup(p)

    def finish(self):
        self._close_minute()

    # ---------- detectors ----------
    def _connection(self, p):
        s = self.settings
        ports = self._window('scan', p.src, p.dst).add(p.ts, p.dport, s.window)
        if ports >= s.scan_ports:
            self._alert('port-scan', 'high', p.src, p.dst, p.ts, f'{p.src} is scanning {p.dst} for open ports',
                        f'It tried {ports} different ports in {s.window:g} seconds.',
                        'If you didn’t start this scan, find that device and check it for malware.')
        if is_local(p.dst):
            hosts = self._window('sweep', p.src, p.dport).add(p.ts, p.dst, s.window)
            if hosts >= s.sweep_hosts:
                self._alert('host-sweep', 'high', p.src, p.dport, p.ts, f'{p.src} is trying port {p.dport} on every device',
                            f'It reached for {hosts} local addresses in {s.window:g} seconds.',
                            'Worms spread this way. Disconnect the device if nobody is running a network scan.')
        if p.dport in LOGIN_PORTS:
            tries = self._window('login', p.src, (p.dst, p.dport)).add(p.ts, p.sport, s.window)
            if tries >= s.guesses:
                self._alert('login-guessing', 'high', p.src, (p.dst, p.dport), p.ts, f'{p.src} may be guessing passwords on {p.dst}',
                            f'It opened {tries} {LOGIN_PORTS[p.dport]} connections in {s.window:g} seconds.',
                            'Check the login log on the target. Use keys or a lockout rule instead of passwords alone.')

        waiting = self._open.setdefault((p.dst, p.dport), {})
        waiting.pop((p.src, p.sport), None)
        waiting[p.src, p.sport] = p.ts
        while waiting and waiting[(oldest := next(iter(waiting)))] < p.ts - 10:
            del waiting[oldest]
        if len(waiting) >= s.flood:
            sources = len({a for a, _ in waiting})
            self._alert('syn-flood', 'high', p.dst, p.dport, p.ts, f'{p.dst} is being flooded on port {p.dport}',
                        f'{len(waiting):,} connections from {sources:,} addresses were left unfinished within 10 seconds.',
                        'Turn on SYN cookies and ask your provider to filter the traffic.')

        if not is_local(p.dst):
            self._beat(p)

    def _beat(self, p):
        key = p.src, p.dst, p.dport
        if key not in self._beats and len(self._beats) >= self.MAX_BEATS:
            del self._beats[next(iter(self._beats))]
        times = self._beats.setdefault(key, deque(maxlen=max(20, self.settings.beats + 1)))
        if times and p.ts - times[-1] < 1:  # several connections at once are one visit
            return
        times.append(p.ts)
        if len(times) <= self.settings.beats:
            return
        gaps = [b - a for a, b in zip(times, list(times)[1:])]
        usual = median(gaps)
        steady = sum(abs(g - usual) <= usual * .1 for g in gaps) / len(gaps)
        if usual >= 5 and steady >= .9:
            self._alert('beacon', 'medium', p.src, key, p.ts, f'{p.src} contacts {p.dst} like clockwork',
                        f'It connects to port {p.dport} about every {usual:.0f} seconds. The last {len(times)} visits were evenly spaced.',
                        'Malware checks in this way, but so do update and chat apps. Find out which program does it.', first=times[0], gap=max(600, usual * 3))

    def _lookup(self, p):
        labels = p.query.rstrip('.').split('.')
        parent, rest = '.'.join(labels[-2:]).lower(), '.'.join(labels[:-2])
        if len(rest) < 30:
            return
        names = self._window('dns', p.src, parent).add(p.ts, rest, self.settings.window)
        if names >= self.settings.long_names:
            self._alert('dns-tunnel', 'high', p.src, parent, p.ts, f'{p.src} may be hiding data in name lookups',
                        f'It asked for {names} different long names under {parent} in {self.settings.window:g} seconds.',
                        'Block that domain and check the device. Some security and CDN services also use long names.')

    def _ownership(self, p):
        address, owner = p.arp
        if address == '0.0.0.0':
            return
        seen = self._owners.get(address)
        if seen and seen[0] != owner and p.ts - seen[1] < 300:
            self._alert('arp-change', 'high', address, address, p.ts, f'Two devices claim to be {address}',
                        f'It belonged to {seen[0]}, then {owner} claimed it.',
                        'Someone may be redirecting traffic through their device. If this is your router’s address, stop using the network until you know why.')
            return  # keep the original owner so the claim stays visible
        if seen or len(self._owners) < self.MAX_DEVICES:
            self._owners[address] = owner, p.ts

    def _volume(self, p):
        for address in (p.src, p.dst):
            if not is_local(address):
                continue
            device = self.devices.get(address)
            if device is None:
                if len(self.devices) >= self.MAX_DEVICES:
                    continue
                device = self.devices[address] = Device()
            device.packets += 1
            device.bytes += p.length
            device.minutes[self._minute] = device.minutes.get(self._minute, 0) + p.length
            if address == p.src and not is_local(p.dst):
                device.upload += p.length

    def _close_minute(self):
        for address, d in self.devices.items():
            sent, d.upload = d.upload, 0
            if len(d.history) >= 10 and sent >= self.settings.upload_mb * 1e6:
                usual = median(d.history)
                spread = median(abs(h - usual) for h in d.history) * 1.4826
                if sent > usual * 5 and sent > usual + 8 * spread:
                    begin = self._minute * 60
                    self._alert('big-upload', 'medium', address, 'upload', min(begin + 60, self.end), f'{address} is sending far more than usual',
                                f'It uploaded {size(sent)} in one minute. {"It normally sends almost nothing" if usual < 1000 else f"Its usual is {size(usual)}"}.',
                                'Backups and video calls do this too. If nobody started one, check what is being sent.', first=max(begin, self.start))
                    continue  # don't let the spike become the new normal
            d.history.append(sent)

    # ---------- housekeeping ----------
    def _window(self, kind, who, what):
        return self._windows.setdefault((kind, who, what), Window())

    def _roll(self, ts):
        minute = int(ts // 60)
        if self._minute is None:
            self._minute = minute
        elif minute > self._minute:
            self._close_minute()
            for d in self.devices.values():
                d.history.extend([0] * min(60, minute - self._minute - 1))
            self._minute = minute
        if self._swept is None or ts - self._swept >= 30:
            self._swept = ts
            for key, w in list(self._windows.items()):
                w.trim(ts - self.settings.window)
                if not w.items:
                    del self._windows[key]
            for key, waiting in list(self._open.items()):
                for peer in [k for k, t in waiting.items() if t < ts - 10]:
                    del waiting[peer]
                if not waiting:
                    del self._open[key]
            for key in [k for k, t in self._beats.items() if t[-1] < ts - 7200]:
                del self._beats[key]
            for d in self.devices.values():
                while d.minutes and (old := next(iter(d.minutes))) < minute - 1440:
                    del d.minutes[old]

    def _alert(self, kind, severity, who, about, ts, title, evidence, advice, first=None, gap=600):
        """One long attack stays one alert, with its end time and evidence kept up to date."""
        key = kind, who, about
        alert = self._recent.get(key)
        if alert and ts - alert.last <= gap:
            alert.last = max(alert.last, ts)
            if kind != 'arp-change' and _leading(evidence) >= _leading(alert.evidence):
                alert.evidence = evidence
            return
        alert = Alert(kind, severity, who, title, evidence, advice, ts if first is None else first, ts)
        self._recent[key] = alert
        self.alerts.append(alert)
        if self.on_alert:
            self.on_alert(alert)


def _leading(text):
    """The first number in a sentence, used to keep the strongest evidence."""
    for word in text.replace(',', '').split():
        try:
            return float(word)
        except ValueError:
            pass
    return 0
