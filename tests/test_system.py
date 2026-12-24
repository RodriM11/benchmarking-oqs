# SPDX-License-Identifier: Apache-2.0
import os
import subprocess

from oqsbench import registry, system

QUIET = {"hypervisor": None, "turbo": False, "governor": "performance", "smt": False}


def test_no_warnings_on_a_quiet_machine():
    assert system.warnings(QUIET, load=0.1) == []


def test_each_disturbance_is_reported():
    bad = {"hypervisor": "KVM", "turbo": True, "governor": "powersave", "smt": True}
    assert len(system.warnings(bad, load=3.0)) == 5
    unknown = {"hypervisor": None, "turbo": None, "governor": None, "smt": None}
    assert len(system.warnings(unknown, load=0.0)) == 2


def test_description_does_not_identify_the_host():
    info = system.describe(None)
    assert os.uname().nodename not in map(str, info.values())


def test_fixed_frequency_tables_have_no_turbo(tmp_path):
    driver = tmp_path / "devices/system/cpu/cpu0/cpufreq/scaling_driver"
    driver.parent.mkdir(parents=True)
    driver.write_text("cpufreq-dt\n")
    assert system.describe(None, sysfs=tmp_path)["turbo"] is False
    driver.write_text("something-else\n")
    assert system.describe(None, sysfs=tmp_path)["turbo"] is None


def fake_sysfs(root):
    cpu = root / "devices/system/cpu"
    files = {
        "cpu0/cpufreq/scaling_governor": "powersave",
        "cpu1/cpufreq/scaling_governor": "schedutil",
        "intel_pstate/no_turbo": "0",
        "smt/control": "on",
    }
    for name, value in files.items():
        (cpu / name).parent.mkdir(parents=True, exist_ok=True)
        (cpu / name).write_text(value + "\n")
    return {name: cpu / name for name in files}


def test_tune_applies_and_restores(tmp_path):
    files = fake_sysfs(tmp_path / "sys")
    before = {name: path.read_text() for name, path in files.items()}
    paranoid = tmp_path / "proc/sys/kernel/perf_event_paranoid"
    paranoid.parent.mkdir(parents=True)
    paranoid.write_text("4\n")
    env = {**os.environ, "SYSFS": str(tmp_path / "sys"), "PROCFS": str(tmp_path / "proc"),
           "TUNE_STATE": str(tmp_path / "state")}
    script = registry.ROOT / "scripts" / "tune.sh"

    subprocess.run([script, "apply"], env=env, check=True)
    assert [p.read_text().strip() for p in files.values()] == ["performance", "performance", "1", "off"]
    assert paranoid.read_text().strip() == "2"
    # A second apply would overwrite the saved originals.
    assert subprocess.run([script, "apply"], env=env, check=False).returncode == 1

    subprocess.run([script, "restore"], env=env, check=True)
    assert {name: path.read_text() for name, path in files.items()} == before
    assert paranoid.read_text().strip() == "4"
