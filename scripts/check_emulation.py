#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check that the emulated delay was really in effect during a network run.

A TLS handshake needs one round trip for TCP and one for TLS, and a QUIC
handshake at least one. Faster ones mean that netem did nothing.
"""

import csv
import re
import sys

ROUND_TRIPS = {"tls-handshake": 2, "quic-handshake": 1, "dtls-handshake": 1}


def main():
    with open(sys.argv[1], newline="", encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if r["op"] in ROUND_TRIPS and r["scenario"] != "loopback"]
    if not rows:
        sys.exit("no emulated handshakes found")
    for row in rows:
        rtt = float(re.match(r"rtt([\d.]+)ms", row["scenario"])[1])
        fastest = float(row["min"]) / 1e6
        if fastest < rtt * ROUND_TRIPS[row["op"]]:
            sys.exit(f"{row['name']} {row['op']}: {fastest:.1f} ms with a round trip of {rtt} ms")
    print(f"{len(rows)} rows consistent with the emulated delay")


if __name__ == "__main__":
    main()
