#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Write made-up results, to work on the results page without a real run.

  python3 tests/simulate.py DIR

Rough costs per scheme and a simple model of round trips. Every run carries a
warning that it is simulated, which the page displays.
"""

import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from oqsbench import registry, report, stats  # noqa: E402

# Milliseconds at level 1 for key generation, signing and verification.
COST = {
    "FAEST": (0.001, 14, 7), "MAYO": (0.05, 0.15, 0.06), "MQOM": (0.06, 1, 0.8), "QR-UOV": (3, 2, 1),
    "SDitH": (0.03, 1.5, 1.2), "SNOVA": (0.05, 0.2, 0.05), "SQIsign": (13, 36, 4), "UOV": (1.2, 0.05, 0.07),
    "ML-DSA": (0.02, 0.07, 0.023), "SLH-DSA": (5, 60, 1), "ECDSA": (0.015, 0.025, 0.08),
}
MACHINES = {"simulated-pc": (0.6, "x86_64"), "simulated-pi": (3.0, "aarch64")}
SCENARIOS = {"loopback": 0, "rtt5.6ms-loss0%": 5.6, "rtt31.2ms-loss0%": 31.2, "rtt78.7ms-loss0%": 78.7,
             "rtt195.7ms-loss0%": 195.7, "rtt31.2ms-loss1%": 31.2}


def samples(rng, ms):
    return [[ms * 1e6 * rng.lognormvariate(0, 0.02) for _ in range(20)] for _ in range(3)]


def round_trips(sent, window):
    """Extra round trips when `sent` bytes start with `window` and double it."""
    extra = 0
    while sent > window:
        sent -= window
        window *= 2
        extra += 1
    return extra


def rows_for(rng, suite, algorithms, slowdown):
    for alg in algorithms:
        jitter = random.Random(alg["name"]).uniform(0.5, 2) if alg["group"] == "round3" else 1
        scale = slowdown * jitter * {1: 1, 2: 1, 3: 3, 5: 6}[alg["level"]]
        keygen, sign, verify = (c * scale for c in COST[alg["family"]])
        base = {k: alg[k] for k in ("name", "family", "group", "level")}
        base.update(implementation=alg["implementations"][0], scenario=None, sig_len_max=None,
                    msg_len=None, bytes=None, failures=None)

        def row(op, ms, base=base, **more):
            ns = samples(rng, ms)
            yield {**base, "op": op, "unit": "ns", **more, **stats.summarise(ns)}
            if suite != "network":
                cycles = [[v * 3.2 for v in r] for r in ns]
                yield {**base, "op": op, "unit": "cycles", **more, **stats.summarise(cycles)}

        chain = 2 * (alg["pk_bytes"] + alg["sig_bytes"] + 370)
        flight = chain + alg["sig_bytes"] + 1500
        if suite == "primitives":
            yield from row("keygen", keygen)
            for length in (59, 16384):
                yield from row("sign", sign + length * 2e-6 * slowdown, msg_len=length)
                yield from row("verify", verify + length * 2e-6 * slowdown, msg_len=length)
        elif suite == "protocols":
            yield from row("x509-verify", 2 * verify, bytes=chain)
            yield from row("cms-sign", sign, msg_len=1024, bytes=chain + alg["sig_bytes"] + 1500)
            yield from row("cms-verify", 3 * verify, msg_len=1024, bytes=chain + alg["sig_bytes"] + 1500)
            if alg["tls_sigalg"]:
                yield from row("tls-server", sign + 0.3 * slowdown, bytes=flight)
                yield from row("tls-client", 3 * verify + 0.4 * slowdown, bytes=1447)
        elif alg["tls_sigalg"] and not alg["name"].endswith("shake"):
            compute = sign + 3 * verify + slowdown
            for scenario, rtt in SCENARIOS.items():
                quic = 1 + (flight > 3600) + round_trips(flight - 3600, 12000)
                for proto, trips in (("tls", 2 + round_trips(flight, 14600)), ("quic", quic)):
                    ms = compute + rtt * (trips + 0.5)
                    for op in ("handshake", "first-byte"):
                        yield from row(f"{proto}-{op}", ms, scenario=scenario, failures=0)


def main():
    rng = random.Random(1)
    algorithms = registry.load()
    for label, (slowdown, architecture) in MACHINES.items():
        for suite in ("primitives", "protocols", "network"):
            directory = Path(sys.argv[1]) / label / f"20270101T000000Z-{suite}-opt"
            directory.mkdir(parents=True)
            report.write_csv(directory / "summary.csv", rows_for(rng, suite, algorithms, slowdown))
            meta = {
                "label": label, "started": "2027-01-01T00:00:00+00:00",
                "finished": "2027-01-01T01:00:00+00:00",
                "settings": {"suite": suite, "build": "opt", "profile": "full", "rounds": 3},
                "counter": "none" if suite == "network" else "core-cycles", "failures": [],
                "warnings": ["simulated, not measured"],
                "versions": {"liboqs_commit": "0" * 40, "oqs_provider_commit": "0" * 40, "openssl": "4.1.1"},
                "build": {"compiler": "no compiler"},
                "system": {"board": None, "cpu_model": "Simulated processor", "architecture": architecture,
                           "os": "no system", "kernel": "0"},
            }
            (directory / "meta.json").write_text(json.dumps(meta), encoding="utf-8")


if __name__ == "__main__":
    main()
