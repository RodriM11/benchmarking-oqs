# SPDX-License-Identifier: Apache-2.0
"""Describe the machine and point out settings that disturb measurements.

Host and user names are deliberately not collected: results get published.
"""

import os
import platform
import re
import subprocess
from pathlib import Path


def _read(path):
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return None


def _run(*command):
    try:
        out = subprocess.run(command, capture_output=True, text=True, check=False)
    except OSError:
        return None
    return out.stdout.strip() if out.returncode == 0 else None


def _lscpu():
    fields = {}
    for line in (_run("lscpu") or "").splitlines():
        key, _, value = line.partition(":")
        fields[key.strip()] = value.strip()
    return fields


def _turbo(sysfs):
    no_turbo = _read(f"{sysfs}/devices/system/cpu/intel_pstate/no_turbo")
    if no_turbo is not None:
        return no_turbo == "0"
    boost = _read(f"{sysfs}/devices/system/cpu/cpufreq/boost")
    if boost is None and _read(f"{sysfs}/devices/system/cpu/cpu0/cpufreq/scaling_driver") == "cpufreq-dt":
        return False  # a fixed table of frequencies, as on a Raspberry Pi
    return None if boost is None else boost == "1"


def describe(cpu, sysfs="/sys", proc="/proc"):
    lscpu = _lscpu()
    cpufreq = f"{sysfs}/devices/system/cpu/cpu{cpu or 0}/cpufreq"
    smt = _read(f"{sysfs}/devices/system/cpu/smt/active")
    memory = re.search(r"MemTotal:\s+(\d+) kB", _read(f"{proc}/meminfo") or "")
    os_release = _read("/etc/os-release") or ""
    distribution = re.search(r'^PRETTY_NAME="?([^"\n]+)', os_release, re.MULTILINE)
    return {
        "architecture": platform.machine(),
        "cpu_model": lscpu.get("Model name"),
        "cpu_vendor": lscpu.get("Vendor ID"),
        "cpu_family": lscpu.get("CPU family"),
        "cpu_model_number": lscpu.get("Model"),
        "cpu_stepping": lscpu.get("Stepping"),
        "cpu_flags": lscpu.get("Flags"),
        "cpu_caches": {k: v for k, v in lscpu.items() if re.match(r"L\d", k)},
        "cpu_count": os.cpu_count(),
        "max_frequency_khz": _read(f"{cpufreq}/cpuinfo_max_freq"),
        "governor": _read(f"{cpufreq}/scaling_governor"),
        "turbo": _turbo(sysfs),
        "smt": None if smt is None else smt == "1",
        "hypervisor": lscpu.get("Hypervisor vendor"),
        "board": (_read(f"{proc}/device-tree/model") or "").rstrip("\0") or None,
        "memory_kb": int(memory.group(1)) if memory else None,
        "os": distribution.group(1) if distribution else platform.system(),
        "kernel": platform.release(),
        "python": platform.python_version(),
    }


def warnings(info, load=None):
    """Conditions that make timings less trustworthy, most serious first."""
    found = []
    if info["hypervisor"]:
        found.append(f"running in a virtual machine ({info['hypervisor']})")
    if info["turbo"]:
        found.append("turbo/boost is enabled: the clock frequency will vary")
    elif info["turbo"] is None:
        found.append("cannot tell whether turbo/boost is enabled")
    if info["governor"] is None:
        found.append("cannot read the CPU frequency governor")
    elif info["governor"] != "performance":
        found.append(f"CPU frequency governor is {info['governor']}, not performance")
    if info["smt"]:
        found.append("SMT (hyper-threading) is enabled")
    if load is None:
        load = os.getloadavg()[0]
    if load > 0.5:
        found.append(f"the machine is busy: load average {load:.2f}")
    return found
