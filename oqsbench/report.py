# SPDX-License-Identifier: Apache-2.0
"""Write the summary of a run as CSV and as Markdown tables."""

import csv

from . import stats

COLUMNS = [
    "name", "family", "group", "level", "implementation", "op", "msg_len",
    "sig_len_max", "unit", *stats.FIELDS,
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


def markdown(meta, rows, algorithms):
    unit = "cycles" if meta["counter"] not in (None, "none") else "ns"
    scale, unit_name = (1000, f"thousand {meta['counter']}") if unit == "cycles" else (1000, "µs")
    table = {(r["name"], r["op"], r["msg_len"]): r for r in rows if r["unit"] == unit}
    lengths = sorted({r["msg_len"] for r in rows if r["msg_len"] is not None})
    info = meta["system"]
    lines = [
        f"# {meta['label']}: {meta['settings']['build']} build, {meta['settings']['profile']} profile",
        "",
        f"- CPU: {info['cpu_model'] or info['board'] or 'unknown'} ({info['architecture']})",
        f"- OS: {info['os']}, kernel {info['kernel']}",
        f"- Compiler: {meta['build']['compiler']}, target {meta['build']['opt_target']}",
        f"- liboqs {meta['versions']['liboqs_commit'][:12]}, OpenSSL {meta['versions']['openssl']}",
        f"- Started: {meta['started']}",
        "",
    ]
    if meta["warnings"]:
        lines += ["Conditions that reduce the quality of these timings:", ""]
        lines += [f"- {w}" for w in meta["warnings"]] + [""]
    if meta["failures"]:
        lines += ["Failed jobs:", ""]
        lines += [f"- {f['algorithm']} (round {f['round']}): {f['error']}"
                  for f in meta["failures"]] + [""]
    if meta["not_available"]:
        lines += [f"Not supported by liboqs on this platform: {', '.join(meta['not_available'])}.", ""]
    lines += [
        f"Cells are median (mean ± standard deviation) in {unit_name}. ⚠ marks operations whose "
        f"round medians differ by more than {UNSTABLE:.0%}. `summary.csv` has every statistic.",
        "",
    ]
    for level in sorted({a["level"] for a in algorithms.values()}):
        title = f"Security level {level}" if level else "Below security level 1"
        lines += [f"## {title}", ""]
        header = ["Algorithm", "Implementation", "Public key (B)", "Signature (B)", "Keygen"]
        for length in lengths:
            header += [f"Sign {_size(length)}", f"Verify {_size(length)}"]
        lines += ["| " + " | ".join(header) + " |",
                  "|" + "|".join(["---", "---"] + ["---:"] * (len(header) - 2)) + "|"]
        for name, alg in algorithms.items():
            if alg["level"] != level:
                continue
            cells = [name, alg["implementation"], f"{alg['pk_bytes']:,}", f"{alg['sig_bytes']:,}",
                     _cell(table.get((name, "keygen", None)), scale)]
            for length in lengths:
                cells += [_cell(table.get((name, op, length)), scale) for op in ("sign", "verify")]
            lines.append("| " + " | ".join(cells) + " |")
        lines.append("")
    return "\n".join(lines)
