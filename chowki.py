#!/usr/bin/env python3
"""Chowki: finds unusual traffic in a network capture. Python 3.9 or newer, nothing to install."""
import argparse
import json
import sys
from dataclasses import asdict, fields

from capture import CaptureError, read
from detect import Detector, Settings
from report import clean, headline, html_report, size, span, text_alert


def main():
    ap = argparse.ArgumentParser(description='Finds unusual traffic in a network capture.',
                                 epilog='Live: sudo tcpdump -i any -U -s 256 -w - | python3 chowki.py -')
    ap.add_argument('capture', help='a .pcap or .pcapng file, or - to read from tcpdump')
    ap.add_argument('--html', metavar='FILE', help='also write a report page')
    ap.add_argument('--json', action='store_true', help='print alerts as JSON, one per line')
    ap.add_argument('--ignore', action='append', default=[], metavar='IP', help='skip this address (repeat for more)')
    for f in fields(Settings):
        if f.name != 'ignore':
            ap.add_argument(f'--{f.name.replace("_", "-")}', type=f.type if callable(f.type) else float, default=f.default, metavar='N', help=f'default {f.default:g}')
    args = vars(ap.parse_args())
    path, page, as_json = args.pop('capture'), args.pop('html'), args.pop('json')
    live = path == '-'
    show = lambda a: print(json.dumps(asdict(a)) if as_json else text_alert(a, sys.stdout.isatty()) + '\n', flush=True)
    d = Detector(Settings(**{**args, 'ignore': tuple(args['ignore'])}), show if live else None)
    try:
        with (sys.stdin.buffer if live else open(path, 'rb')) as f:
            for packet in read(f):
                d.feed(packet)
    except KeyboardInterrupt:
        pass
    except BrokenPipeError:  # the program reading our output has closed
        sys.stderr.close()
        return 1
    except (OSError, CaptureError) as error:
        print(clean(error), file=sys.stderr)
        if not d.packets:
            return 2
    d.finish()
    if not live:
        for a in sorted(d.alerts, key=lambda a: a.first):
            show(a)
    if d.packets:
        print(f'{headline(d)}. Checked {d.packets:,} packets, {size(d.bytes)}, over {span(d.end - d.start)}.', file=sys.stderr if as_json else sys.stdout)
    if page:
        with open(page, 'w', encoding='utf-8') as f:
            f.write(html_report(d, 'live traffic' if live else path.rsplit('/', 1)[-1]))
    return 1 if d.alerts else 0


if __name__ == '__main__':
    sys.exit(main())
