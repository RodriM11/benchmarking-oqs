# SPDX-License-Identifier: Apache-2.0
"""Build the results page: one HTML file that also works offline."""

import csv
import json
from pathlib import Path

from . import registry

TEMPLATE = registry.ROOT / "site"
# Runs with these profiles only show that something works.
NOT_RESULTS = {"smoke", "preflight"}
FIELDS = ("median", "mean", "stdev", "p95", "ci95_low", "ci95_high", "round_spread")


def _number(text):
    if text in ("", None):
        return None
    value = float(text)
    return int(value) if value == int(value) else value


def load_run(directory):
    """One run as the page needs it, or None if there is nothing to show."""
    meta = json.loads((directory / "meta.json").read_text(encoding="utf-8"))
    settings = meta["settings"]
    if "finished" not in meta or settings["profile"] in NOT_RESULTS:
        return None
    rows = []
    with open(directory / "summary.csv", newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            rows.append([
                row["name"], row["op"], _number(row["msg_len"]), row["scenario"], row["unit"],
                row["implementation"], int(row["n"]), _number(row["bytes"]), _number(row["failures"]),
                *(_number(row[field]) for field in FIELDS),
            ])
    system, versions = meta["system"], meta["versions"]
    # Anything a reader should know before quoting a number.
    caveats = list(meta["warnings"])
    if settings["profile"] != "full":
        caveats.append(f"measured with the {settings['profile']} profile, which takes few samples")
    if meta["failures"]:
        caveats.append(f"{len(meta['failures'])} jobs failed")
    return {
        "label": meta["label"], "suite": settings["suite"], "build": settings["build"],
        "started": meta["started"], "counter": meta["counter"], "rounds": settings["rounds"],
        "cpu": system["board"] or system["cpu_model"] or "unknown processor",
        "architecture": system["architecture"], "os": system["os"], "kernel": system["kernel"],
        "compiler": meta["build"]["compiler"], "liboqs": versions["liboqs_commit"],
        "provider": versions["oqs_provider_commit"], "openssl": versions["openssl"],
        "caveats": caveats, "rows": rows,
    }


def collect(results):
    """The latest run of every suite and build on every machine."""
    latest = {}
    for path in sorted(Path(results).glob("*/*/meta.json")):
        run = load_run(path.parent)
        if run:
            key = (run["label"], run["suite"], run["build"])
            if key not in latest or run["started"] > latest[key]["started"]:
                latest[key] = run
    return [latest[key] for key in sorted(latest)]


def build(results, output):
    algorithms = [
        {k: a[k] for k in ("name", "family", "group", "level", "pk_bytes", "sk_bytes", "sig_bytes", "core")}
        for a in registry.load()
    ]
    runs = collect(results)
    data = json.dumps({"algorithms": algorithms, "runs": runs}, separators=(",", ":"), ensure_ascii=False)
    # "</script>" inside a string would end the element that holds the data.
    data = data.replace("<", "\\u003c")
    page = (TEMPLATE / "index.html").read_text(encoding="utf-8")
    for marker, content in (
        ("/*STYLE*/", (TEMPLATE / "style.css").read_text(encoding="utf-8")),
        ("/*SCRIPT*/", (TEMPLATE / "app.js").read_text(encoding="utf-8")),
        ("/*DATA*/", data),
    ):
        if page.count(marker) != 1:
            raise ValueError(f"index.html must contain {marker} once")
        page = page.replace(marker, content)
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(page, encoding="utf-8")
    return runs
