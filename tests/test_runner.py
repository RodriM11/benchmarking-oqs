# SPDX-License-Identifier: Apache-2.0
"""End-to-end runs against stand-ins for the benchmark programs."""

import csv
import gzip
import json
import subprocess

import pytest

from oqsbench import __main__ as cli
from oqsbench import network, registry, runner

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
FAKE_PROTO = """#!/bin/sh
[ "$OPENSSL_CONF" = /dev/null ] || exit 1
echo '{"type":"info","counter":"core-cycles","overhead_ns":1,"overhead_cycles":2}'
echo '{"type":"samples","op":"x509-verify","msg_len":null,"bytes":4321,"ns":[10],"cycles":[20]}'
echo '{"type":"samples","op":"cms-sign","msg_len":1024,"bytes":5000,"ns":[30],"cycles":[60]}'
case "$*" in *--sigalg*)
echo '{"type":"samples","op":"tls-server","msg_len":null,"bytes":6789,"ns":[5],"cycles":[10]}';;
esac
"""
FAKE_NET = """#!/bin/sh
if [ "$1" = server ]; then echo ready; exec sleep 60; fi
echo '{"type":"info","counter":"none"}'
echo '{"type":"samples","op":"quic-handshake","msg_len":null,"failures":1,"ns":[2000000],"cycles":[]}'
echo '{"type":"samples","op":"quic-first-byte","msg_len":null,"failures":1,"ns":[3000000],"cycles":[]}'
"""


@pytest.fixture
def bench(tmp_path, monkeypatch):
    binaries = tmp_path / "deps" / "bin-opt"
    binaries.mkdir(parents=True)
    config = tmp_path / "oqsconfig.h"
    enabled = ["mayo_1", "mayo_2", "mayo_3", "uov_ov_Ip", "ml_dsa_44"]
    config.write_text("".join(f"#define OQS_ENABLE_SIG_{i} 1\n" for i in enabled))
    (binaries / "build-info.env").write_text(
        "BUILD=opt\nOPT_TARGET=auto\nCOMPILER=cc 1.0 (a=b)\nOPENSSL_VERSION=1\n"
        f"OPENSSL_COMMIT=a\nLIBOQS_COMMIT=b\nOQSCONFIG={config}\n"
        "OQSPROVIDER_COMMIT=c\nPROVIDER_DIR=/p\n"
    )
    for name, content in (("bench_sig", FAKE), ("bench_proto", FAKE_PROTO), ("bench_net", FAKE_NET)):
        (binaries / name).write_text(content)
        (binaries / name).chmod(0o755)
    monkeypatch.setenv("DEPS_DIR", str(tmp_path / "deps"))

    def call(*extra):
        return cli.main([
            "run", "--label", "test", "--profile", "smoke", "--output", str(tmp_path / "out"), *extra
        ])

    call.results = lambda: next((tmp_path / "out" / "test").iterdir())
    call.program = binaries / "bench_sig"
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


def test_protocols_suite(bench):
    assert bench("--suite", "protocols", "--algorithm", "ov-ip", "--algorithm", "ml-dsa-44") == 0
    results = bench.results()
    with open(results / "summary.csv", newline="") as f:
        rows = {(r["name"], r["op"], r["unit"]): r for r in csv.DictReader(f)}
    assert rows["OV-Ip", "x509-verify", "ns"]["bytes"] == "4321"
    # OV-Ip cannot be used in TLS, and OpenSSL provides its own ML-DSA.
    assert ("OV-Ip", "tls-server", "ns") not in rows
    assert rows["ML-DSA-44", "tls-server", "ns"]["implementation"] == "openssl"
    text = (results / "report.md").read_text()
    assert "Verify chain | CMS sign 1 KiB | TLS server" in text
    assert "| OV-Ip | ref | 4,321 | – |" in text


def test_network_suite_over_loopback(bench):
    assert bench("--suite", "network", "--algorithm", "ov-ip", "--algorithm", WORKING) == 0
    results = bench.results()
    assert (results / "raw" / f"r01-quic-loopback-{WORKING}.jsonl.gz").is_file()
    assert not list((results / "raw").glob("*OV-Ip*"))
    text = (results / "report.md").read_text()
    # Two rounds of three protocols, each reporting one handshake and one failure.
    assert f"| {WORKING} | opt | 1 | 2.00 | 2.00 | 3.00 | 3.00 | 2 | 2 |" in text


def test_emulated_network_needs_root(monkeypatch):
    monkeypatch.setattr(network.os, "geteuid", lambda: 1000)
    with pytest.raises(network.NetworkError, match="root"):
        with network.connect({"rtt_ms": 10, "loss_percent": 0}):
            pass


def test_emulated_network_is_removed_when_setup_fails(monkeypatch):
    calls = []

    def fake_run(command, **_):
        calls.append(command)
        failed = "tc" in command
        return subprocess.CompletedProcess(command, int(failed), "", "no netem")

    monkeypatch.setattr(network.os, "geteuid", lambda: 0)
    monkeypatch.setattr(network.subprocess, "run", fake_run)
    with pytest.raises(network.NetworkError, match="no netem"):
        with network.connect({"rtt_ms": 10, "loss_percent": 0}):
            pass
    assert len([c for c in calls if c[1:3] == ["netns", "add"]]) == 2
    assert len([c for c in calls if c[1:3] == ["netns", "del"]]) == 2


def test_scenario_names():
    assert network.name({"rtt_ms": 0, "loss_percent": 0}) == "loopback"
    assert network.name({"rtt_ms": 31.2, "loss_percent": 1}) == "rtt31.2ms-loss1%"


def test_continue_starts_retries_and_then_stops(bench):
    arguments = ("--algorithm", WHOLE_FAMILY, "--continue")
    assert bench(*arguments) == 1
    results = bench.results()
    bench.program.write_text(FAKE.replace(FAILING, "none"))
    assert bench(*arguments) == 0
    assert bench.results() == results, "the failed run should have been completed in place"

    bench.program.write_text("#!/bin/sh\nexit 1\n")
    assert bench(*arguments) == 0, "a complete run must not be repeated"


def test_interruption_is_distinguishable_from_failure(bench, monkeypatch):
    def interrupt(*_):
        raise KeyboardInterrupt

    monkeypatch.setattr(runner, "execute", interrupt)
    assert bench("--algorithm", WORKING) == 130


def test_network_profiles_name_existing_algorithms():
    algorithms = {a["name"]: a for a in registry.load()}
    for name in ("full", "quick"):
        extra = runner.load_profile(name)["network"]["extra_algorithms"]
        assert all(algorithms[e]["tls_sigalg"] and not algorithms[e]["core"] for e in extra)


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
