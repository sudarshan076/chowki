# Chowki

[![CI](https://github.com/sudarshan076/chowki/actions/workflows/ci.yml/badge.svg)](https://github.com/sudarshan076/chowki/actions/workflows/ci.yml)

Finds unusual traffic in a network capture. Python 3.9 or newer, nothing to install.

![A report with a timeline of traffic for each device and numbered alerts](docs/screenshot.png)

## Try it

```sh
python3 demo.py                                    # makes 45 minutes of practice traffic
python3 chowki.py demo.pcap --html report.html
```

`demo.py` only writes a file. It never sends a packet.

## Use it on your own network

```sh
sudo tcpdump -i any -U -s 256 -w - | python3 chowki.py -
```

You need tcpdump. Alerts appear as they happen. Press Ctrl+C to stop. Only tcpdump runs as root, not Chowki. Captures saved from Wireshark work too, both `.pcap` and `.pcapng`.

Only capture on networks you own or have permission to monitor.

## What it looks for

| Alert | What triggers it | Setting |
| --- | --- | --- |
| Port scan | One device tries 20 ports on another within 60 seconds | `--scan-ports` |
| Host sweep | One device tries the same port on 20 local devices | `--sweep-hosts` |
| Password guessing | 12 connections to one SSH, Remote Desktop or similar service | `--guesses` |
| SYN flood | 200 unfinished connections within 10 seconds | `--flood` |
| Beacon | At least 10 evenly spaced visits to the same outside address | `--beats` |
| DNS tunnel | 20 different long lookups under one domain | `--long-names` |
| ARP change | Two devices claim the same address | |
| Big upload | Far above that device's own usual, and over 5 MB in a minute | `--upload-mb` |

`--window 900` looks further back and catches slower scans. `--ignore 192.168.1.5` skips a device. `--json` prints one alert per line for other tools. It exits with 0 if nothing was found, 1 if something was, and 2 if the capture couldn't be read.

## How it works

`capture.py` decodes packets, `detect.py` keeps short sliding windows per device, and `report.py` writes the results. The upload check learns each device's normal level using the median, so one spike can't shift it. Old data is dropped as it goes, so memory stays small on long runs.

## Tests

```sh
python3 -m unittest
```

They check that every planted problem is found, ordinary traffic stays quiet and broken packets don't crash it.

## Limits

- The thresholds were chosen using made-up traffic. Expect to adjust them for a real network.
- Slow scans are missed at the default settings.
- It sees who talks to whom, not what is inside encrypted traffic. DNS over HTTPS hides name lookups.
- On a normal switched network or Wi-Fi, a laptop mostly sees its own traffic. To watch every device, capture on the router or a mirror port.

## License

[MIT](LICENSE)
