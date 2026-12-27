# SPDX-License-Identifier: Apache-2.0
import argparse
import re
import sys

from . import registry, runner, site, suites, system


def label(text):
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", text):
        raise argparse.ArgumentTypeError("use lowercase letters, digits, dots and hyphens")
    return text


def parse(argv):
    parser = argparse.ArgumentParser(prog="python3 -m oqsbench")
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser("run", help="run benchmarks and summarise them")
    run.add_argument("--label", type=label, required=True,
                     help="public name of this machine, e.g. raspberry-pi-5")
    run.add_argument("--suite", choices=suites.SUITES, default="primitives")
    run.add_argument("--profile", default="quick", help="a file in config/profiles")
    run.add_argument("--build", choices=["opt", "ref"], default="opt")
    run.add_argument("--algorithm", action="append", default=[], metavar="GLOB",
                     help="restrict to matching names or families; may be repeated")
    run.add_argument("--rounds", type=int, help="override the profile's number of rounds")
    run.add_argument("--cpu", type=int, help="pin to this CPU")
    run.add_argument("--server-cpu", type=int, help="network suite: pin the server to this CPU")
    run.add_argument("--counter", choices=["auto", "perf", "tsc", "none"], default="auto")
    run.add_argument("--output", default="results", help="results directory")
    run.add_argument("--resume", metavar="DIR", help="continue an interrupted run")
    run.add_argument("--continue", action="store_true", dest="carry_on",
                     help="finish the last run with the same settings; do nothing if it is complete")
    run.add_argument("--dry-run", action="store_true", help="show what would run")

    check = commands.add_parser("check", help="report settings that disturb measurements")
    check.add_argument("--cpu", type=int)

    page = commands.add_parser("site", help="build the results page")
    page.add_argument("--results", default="results", help="results directory")
    page.add_argument("--output", default="_site/index.html")

    listing = commands.add_parser("list", help="list the algorithms")
    listing.add_argument("--set", choices=["all", "core"], default="all")
    return parser.parse_args(argv)


def main(argv=None):
    options = parse(argv)
    if options.command == "check":
        found = system.warnings(system.describe(options.cpu))
        print("\n".join(found) or "ready to benchmark")
        return 1 if found else 0
    if options.command == "site":
        runs = site.build(options.results, options.output)
        print(f"{options.output}: {len(runs)} runs")
        return 0
    if options.command == "list":
        for alg in registry.select(registry.load(), options.set):
            print(f"{alg['name']:<34}{alg['group']:<13}level {alg['level']}")
        return 0
    try:
        return runner.run(options)
    except (runner.RunError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted; --continue finishes this run", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
