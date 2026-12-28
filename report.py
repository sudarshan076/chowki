"""Turns the detector's findings into text for the terminal and a single HTML page."""
import html
import re
import time

from detect import size

NAMES = {'high': 'Serious', 'medium': 'Check this'}


def clean(text):
    """Names come from the network, so remove anything that could control a terminal."""
    return re.sub(r'[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]', '?', str(text))


def clock(ts, seconds=True):
    return time.strftime('%H:%M:%S' if seconds else '%H:%M', time.localtime(ts))


def span(seconds):
    if seconds < 1:
        return 'less than a second'
    return f'{seconds:.0f} seconds' if seconds < 90 else f'{seconds / 60:.0f} minutes' if seconds < 5400 else f'{seconds / 3600:.1f} hours'


def text_alert(a, color=False):
    mark = {'high': '\x1b[1;31m', 'medium': '\x1b[1;33m'}[a.severity] if color else ''
    return f'{clock(a.first)}  {mark}{NAMES[a.severity]}{chr(27) + "[0m" if color else ""}  {clean(a.title)}\n          {clean(a.evidence)}\n          {clean(a.advice)}'


def headline(d):
    n = len(d.alerts)
    return 'Nothing unusual found' if not n else f'{n} thing{"s" if n > 1 else ""} to look into'


def html_report(d, source):
    e = lambda s: html.escape(clean(s))
    alerts = sorted(d.alerts, key=lambda a: a.first)
    start, end = d.start or 0, d.end or 0
    length = max(end - start, 1)
    place = lambda ts: max(0, min(100, (ts - start) / length * 100))
    flagged = {a.who for a in alerts}
    # skip addresses that did next to nothing, such as the targets of a sweep
    busiest = max((x.bytes for x in d.devices.values()), default=0)
    shown = sorted(((a, x) for a, x in d.devices.items() if a in flagged or x.bytes >= busiest / 10000), key=lambda x: (x[0] not in flagged, -x[1].bytes))[:14]
    first, last = int(start // 60), max(int(end // 60), int(start // 60))
    step = max(1, -(-(last - first + 1) // 120))
    lanes = []
    for address, device in shown:
        bars = [0] * ((last - first) // step + 1)
        for minute, n in device.minutes.items():
            bars[(minute - first) // step] += n
        top = max(bars) or 1
        # square root keeps quiet minutes visible beside busy ones
        shape = ''.join(f'<rect x="{i + .1}" y="{100 - (b / top) ** .5 * 100:.1f}" width=".8" height="{(b / top) ** .5 * 100:.1f}"/>' for i, b in enumerate(bars) if b)
        marks = ''.join(f'<a class="{a.severity}" href="#a{n}" style="left:{place(a.first):.2f}%;width:max(10px,{place(a.last) - place(a.first):.2f}%)" aria-label="{e(a.title)}">{n}</a>'
                        for n, a in enumerate(alerts, 1) if a.who == address)
        lanes.append(f'<li><span>{e(address)}<small>{size(device.bytes)}</small></span><div><svg viewBox="0 0 {len(bars)} 100" preserveAspectRatio="none" aria-hidden="true">{shape}</svg>{marks}</div></li>')
    ticks = ''.join(f'<i style="left:{x}%">{clock(start + length * x / 100, length < 600)}</i>' for x in (0, 25, 50, 75, 100))
    found = ''.join(f'<li id="a{n}" class="{a.severity}"><b class="n">{n}</b><div><h3>{e(a.title)}</h3><p>{e(a.evidence)}</p><p>{e(a.advice)}</p></div><p class="when"><strong>{NAMES[a.severity]}</strong><br>{clock(a.first)}{f"<br> for {span(a.last - a.first)}" if a.last - a.first >= 1 else ""}</p></li>' for n, a in enumerate(alerts, 1))
    summary = f'{d.packets:,} packets, {size(d.bytes)}, over {span(end - start)}.' if d.packets else 'The capture has no packets Chowki can read.'
    return PAGE.format(title=e(source), head=headline(d), summary=summary, lanes=''.join(lanes) or '<li>No local devices were seen.</li>', ticks=ticks if lanes else '',
                       found=f'<ol id="found">{found}</ol>' if found else '<p>None of the checks were triggered. That isn’t proof the network is safe: slow or encrypted attacks can pass unnoticed.</p>')


PAGE = '''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Chowki report</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{{color-scheme:light dark;--top:light-dark(#ff7a1f,#431d03);--ontop:light-dark(#1d0f05,#ffd9bd);--quiet:light-dark(#8f3c05,#b8642a);--bg:light-dark(#fff,#17110d);--ink:light-dark(#1d0f05,#f4e8df);--soft:light-dark(#6d594b,#b9a598);--rule:light-dark(#e2d5cb,#40332a);--high:light-dark(#a3001b,#ff6d78);--onhigh:light-dark(#fff,#2b0006);--mid:light-dark(#1d0f05,#ffe2a8);--onmid:light-dark(#fff,#2b1c00)}}
:root[data-theme=light]{{color-scheme:light}}:root[data-theme=dark]{{color-scheme:dark}}
*{{box-sizing:border-box;min-width:0}}
body{{margin:0;background:var(--bg);color:var(--ink);font:17px/1.5 "Sofia Sans Semi Condensed","Roboto Condensed","Arial Narrow",system-ui,sans-serif;overflow-x:clip}}
h1,h2,h3,p,ol,ul{{margin:0;padding:0}}ol,ul{{list-style:none}}
header,main{{padding-inline:max(16px,calc(50vw - 600px))}}
header{{background:var(--top);color:var(--ontop);padding-block:24px 44px}}
h1{{font-size:clamp(38px,6vw,64px);line-height:1;font-weight:800;margin:26px 0 8px}}
h2{{font-size:32px;line-height:1.1;font-weight:800}}h3{{font-size:22px;line-height:1.2;font-weight:700;overflow-wrap:anywhere}}
header>p{{font-size:19px}}header>p:first-child{{font-weight:700;overflow-wrap:anywhere}}
:focus-visible{{outline:3px solid var(--ink);outline-offset:2px}}
#lanes{{margin-top:28px}}#lanes li{{display:grid;grid-template-columns:150px minmax(0,1fr);gap:14px;align-items:end;margin-bottom:8px}}
#lanes span{{font-weight:600;line-height:1.15;overflow-wrap:anywhere}}#lanes small{{display:block;font-size:14px;font-weight:400}}
#lanes div{{position:relative;height:40px;border-bottom:2px solid var(--ontop)}}#lanes svg{{display:block;width:100%;height:100%;fill:var(--quiet)}}
#lanes a{{position:absolute;bottom:0;height:24px;font-size:15px;line-height:24px;font-weight:800;text-indent:3px;text-decoration:none;background:var(--mid);color:var(--onmid);overflow:visible;white-space:nowrap}}
#lanes a.high{{background:var(--high);color:var(--onhigh)}}#lanes a:hover{{outline:2px solid var(--ontop)}}
.ticks{{position:relative;height:22px;margin-left:164px;font-size:14px}}.ticks i{{position:absolute;font-style:normal;transform:translateX(-50%)}}.ticks i:first-child{{transform:none}}.ticks i:last-child{{transform:translateX(-100%)}}
main{{padding-block:48px 72px}}main>p{{max-width:70ch;margin-top:6px}}
#found{{margin-top:18px}}#found li{{display:grid;grid-template-columns:44px minmax(0,1fr) 130px;gap:4px 18px;padding:18px 0;border-top:1px solid var(--rule);scroll-margin-top:12px}}
#found li:target{{background:color-mix(in srgb,var(--top) 14%,transparent)}}
.n{{width:36px;height:36px;display:grid;place-items:center;font-size:20px;background:var(--mid);color:var(--onmid)}}.high .n{{background:var(--high);color:var(--onhigh)}}
#found div p{{max-width:68ch;margin-top:4px;overflow-wrap:anywhere}}#found div p+p{{color:var(--soft)}}.when{{font-size:15px;color:var(--soft);font-variant-numeric:tabular-nums}}.high strong{{color:var(--high)}}.medium strong{{color:var(--ink)}}
@media(max-width:640px){{#lanes li{{grid-template-columns:minmax(0,1fr);gap:2px}}#lanes small{{display:inline;margin-left:8px}}.ticks{{margin-left:0}}.ticks i:nth-child(even){{display:none}}#found li{{grid-template-columns:40px minmax(0,1fr);gap:4px 12px}}.when{{grid-column:2}}.when br{{display:none}}.when strong{{margin-right:6px}}}}
</style>
</head>
<body>
<header><p>Chowki report for {title}</p><h1>{head}</h1><p>{summary}</p>
<ul id="lanes" aria-label="Traffic for each local device over time, with numbered alerts">{lanes}</ul><div class="ticks" aria-hidden="true">{ticks}</div></header>
<main><h2>What was found</h2><p>Bars show how busy each device was. Numbers mark where something looked wrong.</p>{found}</main>
</body>
</html>
'''
