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
from . import network, registry, report, stats, suites, system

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
        # Under sudo the repository belongs to someone else, which Git refuses by default.
        out = subprocess.run(
            ["git", "-c", f"safe.directory={ROOT}", "-C", str(ROOT), *args],
            capture_output=True, text=True, check=False,
        )
        return out.stdout.strip() if out.returncode == 0 else None

    # Results of earlier runs do not make the benchmark code differ.
    changes = git("status", "--porcelain", "--", ".", ":!results")
    return {"commit": git("rev-parse", "HEAD"), "modified": bool(changes)}


def versions(build):
    return {
        "openssl": build["openssl_version"], "openssl_commit": build["openssl_commit"],
        "liboqs_commit": build["liboqs_commit"],
        "oqs_provider_commit": build["oqsprovider_commit"], "benchmark": git_state(),
    }


def plan(jobs, rounds, seed):
    """Every job once per round, in an order shuffled anew each round."""
    rng = random.Random(seed)
    result = []
    for number in range(1, rounds + 1):
        order = list(jobs)
        rng.shuffle(order)
        result.extend((number, job) for job in order)
    return result


def raw_path(directory, number, job):
    return directory / "raw" / f"r{number:02d}-{job.key}.jsonl.gz"


def execute(suite, job, alg, target):
    """Run one job. Its output is only kept, atomically, if it succeeded."""
    done = suite.run(job, alg)
    if done.returncode != 0:
        reason = done.stderr.strip().splitlines()
        return reason[-1] if reason else f"killed or failed with status {done.returncode}"
    partial = target.with_suffix(".tmp")
    with gzip.open(partial, "wt", encoding="utf-8") as f:
        f.write(done.stdout)
    partial.replace(target)
    return None


def summarise(directory, jobs, by_name, rounds):
    """Turn the raw samples of a run into summary rows, one per operation and unit."""
    rows = []
    counters = set()
    for job in jobs:
        alg = by_name[job.algorithm]
        groups = {}
        for number in range(1, rounds + 1):
            path = raw_path(directory, number, job)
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
                scenario=job.scenario or None,
                sig_len_max=max(r.get("sig_len_max", 0) for r in records) or None,
                bytes=max(r.get("bytes", 0) for r in records) or None,
                failures=sum(r["failures"] for r in records) if "failures" in records[0] else None,
            )
            for unit in ("cycles", "ns"):
                samples = [r[unit] for r in records if r[unit]]
                if samples:
                    rows.append({**base, "unit": unit, **stats.summarise(samples)})
    if len(counters) > 1:
        raise RunError(f"rounds used different cycle counters: {', '.join(sorted(counters))}")
    return rows, next(iter(counters), None)


def give_back(directory):
    """Under sudo, hand the results to the user who called it."""
    if os.geteuid() == 0 and "SUDO_UID" in os.environ:
        uid, gid = int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
        for path in (directory.parent, directory, *directory.rglob("*")):
            os.chown(path, uid, gid)


def select(options, profile, build, make_suite):
    """Split the requested algorithms into those to run and those liboqs lacks."""
    macros = registry.enabled_macros(build["oqsconfig"])
    which = profile[options.suite].get("algorithms", profile["algorithms"])
    selected, skipped = [], []
    algorithms = registry.load()
    wanted = {a["name"] for a in registry.select(algorithms, which, options.algorithm)}
    if not options.algorithm:
        wanted.update(profile[options.suite].get("extra_algorithms", ()))
    for alg in (a for a in algorithms if a["name"] in wanted):
        available = registry.implementation(alg, macros)
        if make_suite.needs_tls and not alg["tls_sigalg"]:
            print(f"skipping {alg['name']}: cannot be used in TLS")
        elif available is None:
            print(f"skipping {alg['name']}: not supported by liboqs on this platform")
            skipped.append(alg["name"])
        else:
            alg["implementation"] = make_suite.implementation(alg, available)
            selected.append(alg)
    if not selected:
        raise RunError("none of the selected algorithms can be used")
    return selected, skipped


def find_previous(options, settings, build):
    """The latest run on this machine with exactly these settings and versions."""
    pattern = f"*-{options.suite}-{build['build']}/meta.json"
    for path in sorted((Path(options.output) / options.label).glob(pattern), reverse=True):
        meta = json.loads(path.read_text(encoding="utf-8"))
        if meta["settings"] == settings and meta["versions"] == versions(build):
            return path.parent, meta
    return None, None


def open_results(options, settings, build, info, notes):
    """Create the directory of a new run, or reopen that of an interrupted one."""
    if options.resume:
        directory = Path(options.resume)
        meta = json.loads((directory / "meta.json").read_text(encoding="utf-8"))
        # Mixing samples taken in different ways would corrupt the statistics.
        if meta["settings"] != settings or meta["versions"] != versions(build):
            raise RunError("cannot resume: the settings or versions differ from the original run")
        return directory, meta
    now = datetime.datetime.now(datetime.timezone.utc)
    name = f"{now:%Y%m%dT%H%M%SZ}-{options.suite}-{build['build']}"
    directory = Path(options.output) / options.label / name
    try:
        (directory / "raw").mkdir(parents=True)
    except FileExistsError:
        raise RunError(f"{directory} exists already; wait a second and try again") from None
    features = re.findall(r"^#define (OQS_USE_\w+) 1\s*$",
                          Path(build["oqsconfig"]).read_text(encoding="utf-8"), re.MULTILINE)
    meta = {
        "schema_version": SCHEMA_VERSION, "label": options.label,
        "started": now.isoformat(timespec="seconds"), "settings": settings,
        "versions": versions(build),
        "build": {"opt_target": build["opt_target"], "compiler": build["compiler"],
                  "liboqs_features": sorted(features)},
        "system": info, "warnings": notes, "seed": random.SystemRandom().getrandbits(32),
    }
    write_json(directory / "meta.json", meta)
    return directory, meta


def run(options):
    profile = load_profile(options.profile)
    if options.rounds:
        profile["rounds"] = options.rounds
    binaries, build = load_build(options.build)
    suite = suites.create(options.suite, profile, binaries, build, options)
    selected, skipped = select(options, profile, build, suite)

    info = system.describe(options.cpu)
    notes = system.warnings(info)
    hours = suite.seconds_per_round(len(selected)) * profile["rounds"] / 3600
    print(f"{len(selected)} algorithms, {profile['rounds']} rounds, about {hours:.1f} h "
          "(slow algorithms can add to this)")
    for note in notes:
        print(f"warning: {note}", file=sys.stderr)
    if options.dry_run:
        return 0

    settings = {
        "suite": options.suite, "profile": options.profile, "rounds": profile["rounds"],
        "parameters": profile[options.suite], "build": build["build"], "cpu": options.cpu,
        "server_cpu": options.server_cpu, "counter_requested": options.counter,
        "algorithms": [a["name"] for a in selected],
    }
    if options.carry_on:
        previous, meta = find_previous(options, settings, build)
        if previous and "finished" in meta and not meta["failures"]:
            print(f"already complete: {previous}")
            return 0
        options.resume = options.resume or previous
    directory, meta = open_results(options, settings, build, info, notes)
    print(f"results: {directory}")

    jobs = suite.jobs(selected)
    by_name = {a["name"]: a for a in selected}
    planned = plan(jobs, profile["rounds"], meta["seed"])
    failures = []
    for index, (number, job) in enumerate(planned, 1):
        target = raw_path(directory, number, job)
        if target.is_file():
            continue
        print(f"[{index}/{len(planned)}] round {number}: {job.key}", flush=True)
        try:
            error = execute(suite, job, by_name[job.algorithm], target)
        except network.NetworkError as problem:
            # Not the algorithm's fault, and every other job would fail as well.
            raise RunError(f"{problem} (continue later with --resume {directory})") from problem
        if error:
            print(f"FAILED {job.key}: {error}", file=sys.stderr)
            failures.append({"round": number, "job": job.key, "algorithm": job.algorithm, "error": error})

    rows, counter = summarise(directory, jobs, by_name, profile["rounds"])
    meta["counter"] = counter
    meta["failures"] = failures
    meta["not_available"] = skipped
    meta["finished"] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    write_json(directory / "meta.json", meta)
    report.write_csv(directory / "summary.csv", rows)
    (directory / "report.md").write_text(report.markdown(meta, rows, selected), encoding="utf-8")
    give_back(directory)
    print(f"done: {directory / 'report.md'}")
    if failures:
        print(f"{len(failures)} jobs failed; retry them with: python3 -m {package} run "
              f"--resume {directory} and the same options", file=sys.stderr)
        return 1
    return 0


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
