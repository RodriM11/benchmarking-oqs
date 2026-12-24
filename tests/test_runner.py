# SPDX-License-Identifier: Apache-2.0
"""End-to-end runs against a stand-in for bench_sig."""

import csv
import gzip
import json

import pytest

from oqsbench import __main__ as cli
from oqsbench import runner

# The runner only accepts names from the registry. Any family would do; MAYO is
# convenient because it has just four parameter sets, one or two for each role.
WORKING = "MAYO-1"
WORKING_TOO = "MAYO-2"
FAILING = "MAYO-3"  # the stand-in exits with an error
UNAVAILABLE = "MAYO-5"  # missing from the fake liboqs configuration
WHOLE_FAMILY = "mayo"

FAKE = f"""#!/bin/sh
case "$*" in *{FAILING}*) echo "boom" >&2; exit 1;; esac
echo '{{"type":"info","counter":"tsc-cycles","overhead_ns":1,"overhead_cycles":2}}'
echo '{{"type":"samples","op":"keygen","msg_len":null,"ns":[10,12],"cycles":[20,24]}}'
echo '{{"type":"samples","op":"sign","msg_len":59,"sig_len_min":1,"sig_len_max":9,"ns":[30],"cycles":[60]}}'
echo '{{"type":"samples","op":"verify","msg_len":59,"sig_len_min":1,"sig_len_max":9,"ns":[5],"cycles":[10]}}'
"""


@pytest.fixture
def bench(tmp_path, monkeypatch):
    binaries = tmp_path / "deps" / "bin-opt"
    binaries.mkdir(parents=True)
    config = tmp_path / "oqsconfig.h"
    config.write_text("".join(f"#define OQS_ENABLE_SIG_mayo_{i} 1\n" for i in (1, 2, 3)))
    (binaries / "build-info.env").write_text(
        "BUILD=opt\nOPT_TARGET=auto\nCOMPILER=cc 1.0 (a=b)\nOPENSSL_VERSION=1\n"
        f"OPENSSL_COMMIT=a\nLIBOQS_COMMIT=b\nOQSCONFIG={config}\n"
    )
    program = binaries / "bench_sig"
    program.write_text(FAKE)
    program.chmod(0o755)
    monkeypatch.setenv("DEPS_DIR", str(tmp_path / "deps"))

    def call(*extra):
        return cli.main([
            "run", "--label", "test", "--profile", "smoke", "--output", str(tmp_path / "out"), *extra
        ])

    call.results = lambda: next((tmp_path / "out" / "test").iterdir())
    call.program = program
    return call


def test_run_writes_all_outputs(bench):
    assert bench("--algorithm", WORKING) == 0
    results = bench.results()
    meta = json.loads((results / "meta.json").read_text())
    assert meta["counter"] == "tsc-cycles"
    assert meta["build"]["compiler"] == "cc 1.0 (a=b)"
    with open(results / "summary.csv", newline="") as f:
        rows = {(r["op"], r["unit"]): r for r in csv.DictReader(f)}
    assert len(rows) == 6
    assert rows["keygen", "cycles"]["n"] == "4"
    assert float(rows["keygen", "ns"]["mean"]) == 11
    assert f"| {WORKING} | opt |" in (results / "report.md").read_text()
    with gzip.open(results / "raw" / f"r01-{WORKING}.jsonl.gz", "rt") as f:
        assert len(f.readlines()) == 4


def test_failures_and_unavailable_algorithms_are_reported(bench):
    assert bench("--algorithm", WHOLE_FAMILY) == 1
    meta = json.loads((bench.results() / "meta.json").read_text())
    assert {f["algorithm"] for f in meta["failures"]} == {FAILING}
    assert meta["failures"][0]["error"] == "boom"
    assert meta["not_available"] == [UNAVAILABLE]


def test_resume_only_runs_what_is_missing(bench):
    assert bench("--algorithm", WHOLE_FAMILY) == 1
    results = bench.results()
    kept = results / "raw" / f"r01-{WORKING}.jsonl.gz"
    before = kept.stat().st_mtime_ns
    bench.program.write_text(FAKE.replace(FAILING, "none"))
    assert bench("--algorithm", WHOLE_FAMILY, "--resume", str(results)) == 0
    assert kept.stat().st_mtime_ns == before
    assert json.loads((results / "meta.json").read_text())["failures"] == []


def test_resume_refuses_different_settings(bench):
    assert bench("--algorithm", WORKING) == 0
    assert bench("--algorithm", WORKING_TOO, "--resume", str(bench.results())) == 2


def test_plan_shuffles_each_round_reproducibly():
    names = [str(i) for i in range(20)]
    jobs = runner.plan(names, 3, seed=1)
    assert jobs == runner.plan(names, 3, seed=1)
    rounds = [[n for r, n in jobs if r == number] for number in (1, 2, 3)]
    assert all(sorted(order) == sorted(names) for order in rounds)
    assert rounds[0] != rounds[1]


def test_unknown_profile_and_missing_build(tmp_path, monkeypatch):
    monkeypatch.setenv("DEPS_DIR", str(tmp_path))
    assert cli.main(["run", "--label", "x", "--profile", "nope"]) == 2
    assert cli.main(["run", "--label", "x"]) == 2


def test_labels_are_safe_paths():
    with pytest.raises(SystemExit):
        cli.main(["run", "--label", "../x"])
