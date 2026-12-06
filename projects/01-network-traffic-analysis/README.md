# Project 01: Network Traffic Analysis Toolkit

## Overview

A Python-based network traffic analysis tool that processes CSV exports from Wireshark or TShark and produces structured traffic reports.

## Objectives

- Understand network packet analysis.
- Identify communicating IP addresses.
- Examine protocol distribution.
- Identify commonly observed transport ports.
- Generate repeatable Markdown reports.

## Technologies

- Python 3
- Wireshark
- TShark
- Git and GitHub

## Project Structure

```text
01-network-traffic-analysis/
├── README.md
├── requirements.txt
├── src/
│   └── analyze.py
├── tests/
│   └── test_analyze.py
├── samples/
└── reports/
```

## Usage

Export packet fields from a PCAP file using TShark:

```bash
tshark -r sample.pcap \
  -T fields \
  -E header=y \
  -E separator=, \
  -E quote=d \
  -e ip.src \
  -e ip.dst \
  -e _ws.col.Protocol \
  -e frame.len \
  -e tcp.srcport \
  -e tcp.dstport \
  -e udp.srcport \
  -e udp.dstport \
  > samples/traffic.csv
```

Run the analyzer:

```bash
python3 src/analyze.py samples/traffic.csv
```

The report is generated at:

```text
reports/traffic-analysis.md
```

## Security and Ethics

Only analyze traffic captured in your own environment, authorized networks, or approved training laboratories. Do not publish packet captures containing personal information, credentials, or other sensitive data.

## Development Status

**Status:** In progress

Future improvements:
- Visual traffic statistics.
- Suspicious traffic indicators.
- DNS and HTTP analysis.
- Automated report generation.
- Unit tests and sample datasets.
