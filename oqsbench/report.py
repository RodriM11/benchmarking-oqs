# SPDX-License-Identifier: Apache-2.0
"""Write the summary of a run as CSV and as Markdown tables."""

import csv

from . import stats

COLUMNS = [
    "name", "family", "group", "level", "implementation", "op", "msg_len",
    "scenario", "sig_len_max", "bytes", "failures", "unit", *stats.FIELDS,
]
# Round medians further apart than this mean the machine was not steady.
UNSTABLE = 0.05


def write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, COLUMNS, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({
                k: f"{v:.6g}" if k == "round_spread" and v is not None
                else f"{v:.1f}" if isinstance(v, float) else v
                for k, v in row.items()
            })


def _number(value):
    if value is None:
        return "–"
    return f"{value:,.0f}" if value >= 100 else f"{value:.3g}"


def _cell(row, scale):
    if row is None:
        return "–"
    mark = " ⚠" if (row["round_spread"] or 0) > UNSTABLE else ""
    deviation = "–" if row["stdev"] is None else _number(row["stdev"] / scale)
    return (f"{_number(row['median'] / scale)} "
            f"({_number(row['mean'] / scale)} ± {deviation}){mark}")


def _size(length):
    if length >= 1 << 20 and length % (1 << 20) == 0:
        return f"{length >> 20} MiB"
    if length >= 1 << 10 and length % (1 << 10) == 0:
        return f"{length >> 10} KiB"
    return f"{length} B"


def _header(meta):
    info, settings = meta["system"], meta["settings"]
    lines = [
        f"# {meta['label']}: {settings['suite']}, {settings['build']} build, {settings['profile']} profile",
        "",
        f"- CPU: {info['cpu_model'] or info['board'] or 'unknown'} ({info['architecture']})",
        f"- OS: {info['os']}, kernel {info['kernel']}",
        f"- Compiler: {meta['build']['compiler']}, target {meta['build']['opt_target']}",
        f"- liboqs {meta['versions']['liboqs_commit'][:12]}, "
        f"oqs-provider {meta['versions']['oqs_provider_commit'][:12]}, "
        f"OpenSSL {meta['versions']['openssl']}",
        f"- Started: {meta['started']}",
        "",
    ]
    if meta["warnings"]:
        lines += ["Conditions that reduce the quality of these timings:", ""]
        lines += [f"- {w}" for w in meta["warnings"]] + [""]
    if meta["failures"]:
        lines += ["Failed jobs:", ""]
        lines += [f"- {f['job']} (round {f['round']}): {f['error']}" for f in meta["failures"]] + [""]
    if meta["not_available"]:
        lines += [f"Not supported by liboqs on this platform: {', '.join(meta['not_available'])}.", ""]
    return lines


def _table(header, left, rows):
    """A Markdown table whose first `left` columns are left-aligned."""
    return ["| " + " | ".join(header) + " |",
            "|" + "|".join(["---"] * left + ["---:"] * (len(header) - left)) + "|",
            *("| " + " | ".join(row) + " |" for row in rows), ""]


def _by_level(algorithms):
    for level in sorted({a["level"] for a in algorithms}):
        title = f"Security level {level}" if level else "Below security level 1"
        yield title, [a for a in algorithms if a["level"] == level]


# Order and names of the columns for each operation.
OPERATIONS = {
    "keygen": "Keygen", "sign": "Sign", "verify": "Verify",
    "x509-issue": "Issue certificate", "x509-verify": "Verify chain",
    "cms-sign": "CMS sign", "cms-verify": "CMS verify",
    "tls-client": "TLS client", "tls-server": "TLS server",
}


def _column_order(column):
    """X.509, CMS and TLS in this order; within each, by length and then operation."""
    op, length = column
    layer = ["x509", "cms", "tls"].index(op.split("-")[0]) if "-" in op else 0
    return layer, length or 0, list(OPERATIONS).index(op)


def _computation(meta, rows, algorithms):
    """Primitives and protocols: one column per operation."""
    unit = "cycles" if meta["counter"] not in (None, "none") else "ns"
    unit_name = f"thousand {meta['counter']}" if unit == "cycles" else "µs"
    table = {(r["name"], r["op"], r["msg_len"]): r for r in rows if r["unit"] == unit}
    columns = sorted({key[1:] for key in table}, key=_column_order)
    lines = [
        f"Cells are median (mean ± standard deviation) in {unit_name}. ⚠ marks operations whose "
        f"round medians differ by more than {UNSTABLE:.0%}. `summary.csv` has every statistic.",
        "",
    ]
    protocols = meta["settings"]["suite"] == "protocols"
    sizes = ["Chain (B)", "TLS server sends (B)"] if protocols else ["Public key (B)", "Signature (B)"]
    for title, members in _by_level(algorithms):
        header = ["Algorithm", "Implementation", *sizes]
        header += [OPERATIONS[op] + ("" if length is None else f" {_size(length)}") for op, length in columns]
        body = []
        for alg in members:
            name = alg["name"]
            if protocols:
                measured = [table.get((name, op, None)) for op in ("x509-verify", "tls-server")]
                numbers = ["–" if r is None else f"{r['bytes']:,}" for r in measured]
            else:
                numbers = [f"{alg['pk_bytes']:,}", f"{alg['sig_bytes']:,}"]
            body.append([name, alg["implementation"], *numbers,
                         *(_cell(table.get((name, *column)), 1000) for column in columns)])
        lines += [f"## {title}", "", *_table(header, 2, body)]
    return lines


def _network(rows, algorithms):
    """One table per protocol and scenario, with the tail that users notice."""
    lines = [
        "Times in milliseconds from the first packet, including the TCP handshake for TLS. "
        "`Failed` counts handshakes that did not finish within 30 s.",
        "",
    ]
    table = {(r["scenario"], r["op"], r["name"]): r for r in rows if r["unit"] == "ns"}
    seen = dict.fromkeys((r["scenario"], r["op"].rpartition("-handshake")[0]) for r in rows
                         if r["op"].endswith("-handshake"))
    for scenario, protocol in sorted(seen, key=lambda s: (s[1], list(seen).index(s))):
        body = []
        for alg in sorted(algorithms, key=lambda a: a["level"]):
            handshake = table.get((scenario, f"{protocol}-handshake", alg["name"]))
            first = table.get((scenario, f"{protocol}-first-byte", alg["name"]))
            if handshake is None:
                body.append([alg["name"], alg["implementation"], str(alg["level"])] + ["–"] * 6)
                continue
            times = [r[field] / 1e6 for r in (handshake, first) for field in ("median", "p95")]
            body.append([alg["name"], alg["implementation"], str(alg["level"]),
                         *(f"{t:,.2f}" for t in times),
                         f"{handshake['n']:,}", str(handshake["failures"])])
        lines += [f"## {protocol.upper()}, {scenario}", "", *_table(
            ["Algorithm", "Implementation", "Level", "Handshake median", "Handshake p95",
             "First byte median", "First byte p95", "Handshakes", "Failed"], 2, body)]
    return lines


def markdown(meta, rows, algorithms):
    body = (_network(rows, algorithms) if meta["settings"]["suite"] == "network"
            else _computation(meta, rows, algorithms))
    return "\n".join(_header(meta) + body)
