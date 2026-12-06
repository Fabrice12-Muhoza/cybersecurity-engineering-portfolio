#!/usr/bin/env python3

import argparse
import csv
from collections import Counter
from pathlib import Path


def analyze_csv(file_path):
    packets = 0
    total_bytes = 0

    sources = Counter()
    destinations = Counter()
    protocols = Counter()
    ports = Counter()

    with open(file_path, newline="", encoding="utf-8") as csvfile:
        reader = csv.DictReader(csvfile)

        required = {"ip.src", "ip.dst", "_ws.col.Protocol", "frame.len"}
        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            raise ValueError(
                f"CSV must contain these columns: {', '.join(sorted(required))}"
            )

        for row in reader:
            packets += 1

            source = row.get("ip.src", "").strip()
            destination = row.get("ip.dst", "").strip()
            protocol = row.get("_ws.col.Protocol", "").strip() or "Unknown"

            try:
                packet_size = int(row.get("frame.len", "0") or 0)
            except ValueError:
                packet_size = 0

            total_bytes += packet_size

            if source:
                sources[source] += 1

            if destination:
                destinations[destination] += 1

            protocols[protocol] += 1

            for field in (
                "tcp.srcport", "tcp.dstport",
                "udp.srcport", "udp.dstport"
            ):
                port = row.get(field, "").strip()
                if port:
                    ports[port] += 1

    return {
        "packets": packets,
        "total_bytes": total_bytes,
        "sources": sources,
        "destinations": destinations,
        "protocols": protocols,
        "ports": ports,
    }


def create_report(results, output_path):
    lines = [
        "# Network Traffic Analysis Report",
        "",
        "## Overview",
        f"- Total packets: {results['packets']}",
        f"- Total captured bytes: {results['total_bytes']}",
        "",
        "## Protocol Distribution",
    ]

    for name, count in results["protocols"].most_common():
        lines.append(f"- {name}: {count}")

    lines.extend(["", "## Top Source IP Addresses"])
    for ip, count in results["sources"].most_common(10):
        lines.append(f"- {ip}: {count} packets")

    lines.extend(["", "## Top Destination IP Addresses"])
    for ip, count in results["destinations"].most_common(10):
        lines.append(f"- {ip}: {count} packets")

    lines.extend(["", "## Observed Transport Ports"])
    for port, count in results["ports"].most_common(10):
        lines.append(f"- Port {port}: {count} observations")

    lines.extend([
        "",
        "## Limitations",
        "- This report summarizes exported packet fields.",
        "- It does not establish whether traffic is malicious.",
        "- Findings require context and further investigation.",
    ])

    Path(output_path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(
        description="Analyze a Wireshark/TShark CSV traffic export."
    )
    parser.add_argument("input", help="Path to the exported CSV file")
    parser.add_argument(
        "--output",
        default="reports/traffic-analysis.md",
        help="Markdown report output path",
    )
    args = parser.parse_args()

    results = analyze_csv(args.input)
    create_report(results, args.output)

    print(f"Analyzed {results['packets']} packets.")
    print(f"Report saved to: {args.output}")


if __name__ == "__main__":
    main()
