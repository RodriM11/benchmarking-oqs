# SPDX-License-Identifier: Apache-2.0
"""Plan and execute a benchmark run."""

import datetime
import gzip
import json
import os
import random
import re
import subprocess
import sys
from pathlib import Path

from . import __name__ as package
from . import registry, report, stats, system

ROOT = registry.ROOT
SCHEMA_VERSION = 1


class RunError(Exception):
    """A problem to show to the user without a traceback."""


def load_profile(name):
    path = ROOT / "config" / "profiles" / f"{name}.json"
    if not path.is_file():
        known = sorted(p.stem for p in path.parent.glob("*.json"))
        raise RunError(f"unknown profile {name!r} (available: {', '.join(known)})")
    return json.loads(path.read_text(encoding="utf-8"))


def load_build(build):
    deps = Path(os.environ.get("DEPS_DIR", ROOT / ".deps"))
    directory = deps / f"bin-{build}"
    info_file = directory / "build-info.env"
    if not info_file.is_file():
        raise RunError(f"no {build} build found; run scripts/build.sh {build} first")
    pairs = (line.split("=", 1) for line in info_file.read_text("utf-8").splitlines())
    return directory, {key.lower(): value for key, value in pairs}


def git_state():
    def git(*args):
        out = subprocess.run(
            ["git", "-C", str(ROOT), *args], capture_output=True, text=True, check=False
        )
        return out.stdout.strip() if out.returncode == 0 else None

    # Results of earlier runs do not make the benchmark code differ.
    changes = git("status", "--porcelain", "--", ".", ":!results")
    return {"commit": git("rev-parse", "HEAD"), "modified": bool(changes)}


def plan(names, rounds, seed):
    """Every algorithm once per round, in an order shuffled anew each round."""
    rng = random.Random(seed)
    jobs = []
    for number in range(1, rounds + 1):
        order = list(names)
        rng.shuffle(order)
        jobs.extend((number, name) for name in order)
    return jobs


def duration_estimate(profile, count):
    """Seconds spent if every operation uses its whole time budget."""
    settings = profile["primitives"]
    operations = 1 + 2 * len(settings["message_lengths"])
    return count * operations * settings["budget_s"] * profile["rounds"]


def command(binary, alg, settings, cpu, counter):
    args = [
        str(binary), "--backend", alg["backend"], "--alg", alg["name"],
        "--lengths", ",".join(map(str, settings["message_lengths"])),
        "--max-iters", str(settings["max_iters"]), "--min-iters", str(settings["min_iters"]),
        "--budget", str(settings["budget_s"]), "--keys", str(settings["keys"]),
        "--counter", counter,
    ]
    return args if cpu is None else [*args, "--cpu", str(cpu)]


def raw_path(directory, number, name):
    return directory / "raw" / f"r{number:02d}-{name}.jsonl.gz"


def execute(args, target):
    """Run one job. Its output is only kept, atomically, if it succeeded."""
    done = subprocess.run(args, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        reason = done.stderr.strip().splitlines()
        return reason[-1] if reason else f"killed or failed with status {done.returncode}"
    partial = target.with_suffix(".tmp")
    with gzip.open(partial, "wt", encoding="utf-8") as f:
        f.write(done.stdout)
    partial.replace(target)
    return None


def summarise(directory, algorithms, rounds):
    """Turn the raw samples of a run into summary rows, one per operation and unit."""
    rows = []
    counters = set()
    for alg in algorithms:
        groups = {}
        for number in range(1, rounds + 1):
            path = raw_path(directory, number, alg["name"])
            if not path.is_file():
                continue
            with gzip.open(path, "rt", encoding="utf-8") as f:
                for record in map(json.loads, f):
                    if record["type"] == "info":
                        counters.add(record["counter"])
                        continue
                    key = (record["op"], record["msg_len"])
                    groups.setdefault(key, []).append(record)
        for (op, msg_len), records in groups.items():
            base = {k: alg[k] for k in ("name", "family", "group", "level")}
            base.update(
                implementation=alg["implementation"], op=op, msg_len=msg_len,
                sig_len_max=max(r.get("sig_len_max", 0) for r in records) or None,
            )
            for unit in ("cycles", "ns"):
                samples = [r[unit] for r in records if r[unit]]
                if samples:
                    rows.append({**base, "unit": unit, **stats.summarise(samples)})
    if len(counters) > 1:
        raise RunError(f"rounds used different cycle counters: {', '.join(sorted(counters))}")
    return rows, next(iter(counters), None)


def run(options):
    profile = load_profile(options.profile)
    if options.rounds:
        profile["rounds"] = options.rounds
    binaries, build = load_build(options.build)
    macros = registry.enabled_macros(build["oqsconfig"])

    algorithms = registry.select(registry.load(), profile["algorithms"], options.algorithm)
    skipped = []
    selected = []
    for alg in algorithms:
        alg["implementation"] = registry.implementation(alg, macros)
        (selected if alg["implementation"] else skipped).append(alg)
    if not selected:
        raise RunError("none of the selected algorithms is available in this build")

    info = system.describe(options.cpu)
    notes = system.warnings(info)
    hours = duration_estimate(profile, len(selected)) / 3600
    print(f"{len(selected)} algorithms, {profile['rounds']} rounds, about {hours:.1f} h "
          "(slow algorithms can add to this)")
    for alg in skipped:
        print(f"skipping {alg['name']}: not supported by liboqs on this platform")
    for note in notes:
        print(f"warning: {note}", file=sys.stderr)
    if options.dry_run:
        return 0

    settings = {
        "profile": options.profile, "parameters": profile, "build": build["build"],
        "cpu": options.cpu, "counter_requested": options.counter,
        "algorithms": [a["name"] for a in selected],
    }
    if options.resume:
        directory = Path(options.resume)
        meta = json.loads((directory / "meta.json").read_text(encoding="utf-8"))
        # Mixing samples taken in different ways would corrupt the statistics.
        if meta["settings"] != settings or meta["versions"] != versions(build):
            raise RunError("cannot resume: the settings or versions differ from the original run")
    else:
        now = datetime.datetime.now(datetime.timezone.utc)
        directory = Path(options.output) / options.label / f"{now:%Y%m%dT%H%M%SZ}-{build['build']}"
        (directory / "raw").mkdir(parents=True)
        meta = {
            "schema_version": SCHEMA_VERSION, "label": options.label,
            "started": now.isoformat(timespec="seconds"), "settings": settings,
            "versions": versions(build), "build": {
                "opt_target": build["opt_target"], "compiler": build["compiler"],
                "liboqs_features": sorted(re.findall(
                    r"^#define (OQS_USE_\w+) 1\s*$",
                    Path(build["oqsconfig"]).read_text(encoding="utf-8"), re.MULTILINE)),
            },
            "system": info, "warnings": notes, "seed": random.SystemRandom().getrandbits(32),
        }
        write_json(directory / "meta.json", meta)
    print(f"results: {directory}")

    jobs = plan([a["name"] for a in selected], profile["rounds"], meta["seed"])
    by_name = {a["name"]: a for a in selected}
    failures = []
    for index, (number, name) in enumerate(jobs, 1):
        target = raw_path(directory, number, name)
        if target.is_file():
            continue
        print(f"[{index}/{len(jobs)}] round {number}: {name}", flush=True)
        args = command(binaries / "bench_sig", by_name[name], profile["primitives"],
                       options.cpu, options.counter)
        error = execute(args, target)
        if error:
            print(f"FAILED {name}: {error}", file=sys.stderr)
            failures.append({"round": number, "algorithm": name, "error": error})

    rows, counter = summarise(directory, selected, profile["rounds"])
    meta["counter"] = counter
    meta["failures"] = failures
    meta["not_available"] = [a["name"] for a in skipped]
    meta["finished"] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    write_json(directory / "meta.json", meta)
    report.write_csv(directory / "summary.csv", rows)
    (directory / "report.md").write_text(
        report.markdown(meta, rows, {a["name"]: a for a in selected}), encoding="utf-8")
    print(f"done: {directory / 'report.md'}")
    if failures:
        print(f"{len(failures)} jobs failed; retry them with: python3 -m {package} run "
              f"--resume {directory} and the same options", file=sys.stderr)
        return 1
    return 0


def versions(build):
    return {
        "openssl": build["openssl_version"], "openssl_commit": build["openssl_commit"],
        "liboqs_commit": build["liboqs_commit"], "benchmark": git_state(),
    }


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
