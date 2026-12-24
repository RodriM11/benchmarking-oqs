# SPDX-License-Identifier: Apache-2.0
"""The algorithm registry and which implementation a liboqs build selected."""

import csv
import re
from fnmatch import fnmatchcase
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load(path=ROOT / "config" / "algorithms.csv"):
    with open(path, newline="", encoding="utf-8") as f:
        algorithms = list(csv.DictReader(f))
    for alg in algorithms:
        for field in ("level", "pk_bytes", "sk_bytes", "sig_bytes", "core"):
            alg[field] = int(alg[field])
        alg["implementations"] = alg["implementations"].split("|")
    return algorithms


def select(algorithms, which="all", patterns=()):
    """Filter by set ("all" or "core") and by name or family globs, ignoring case."""
    if which not in ("all", "core"):
        raise ValueError(f"unknown algorithm set {which!r}")
    chosen = [a for a in algorithms if which == "all" or a["core"]]
    if patterns:
        unmatched = []
        matched = set()
        for pattern in patterns:
            # Patterns look at every algorithm: naming one overrides the set.
            hits = [
                a["name"] for a in algorithms
                if fnmatchcase(a["name"].lower(), pattern.lower())
                or a["family"].lower() == pattern.lower()
            ]
            if not hits:
                unmatched.append(pattern)
            matched.update(hits)
        if unmatched:
            raise ValueError(f"no algorithm matches {', '.join(unmatched)}")
        chosen = [a for a in algorithms if a["name"] in matched]
    return chosen


def enabled_macros(oqsconfig):
    text = Path(oqsconfig).read_text(encoding="utf-8")
    return set(re.findall(r"^#define OQS_ENABLE_SIG_(\w+) 1\s*$", text, re.MULTILINE))


def implementation(alg, macros):
    """The implementation a non-distributable liboqs build uses, or None if absent.

    Such a build resolves the choice at compile time and defines one macro per
    optimised implementation; without any, the portable default is used.
    """
    if alg["backend"] != "liboqs":
        return alg["implementations"][0]
    if alg["liboqs_id"] not in macros:
        return None
    optimised = [i for i in alg["implementations"] if f"{alg['liboqs_id']}_{i}" in macros]
    return "+".join(optimised) or alg["implementations"][0]
