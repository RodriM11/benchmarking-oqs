# SPDX-License-Identifier: Apache-2.0
"""The benchmark suites: which jobs they consist of and how to run one."""

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from . import network

SUITES = ("primitives", "protocols", "network")


@dataclass(frozen=True)
class Job:
    """One process (or client and server pair) measuring one algorithm."""

    algorithm: str
    protocol: str = ""
    scenario: str = ""

    @property
    def key(self):
        return "-".join(part for part in (self.protocol, self.scenario, self.algorithm) if part)


def environment():
    """The caller's environment, minus the system's OpenSSL configuration."""
    return {**os.environ, "OPENSSL_CONF": os.devnull}


def _limits(settings):
    return ["--max-iters", str(settings["max_iters"]), "--min-iters", str(settings["min_iters"]),
            "--budget", str(settings["budget_s"])]


class Suite:
    needs_tls = False

    def __init__(self, settings, binaries, build, options):
        self.settings = settings
        self.binaries = Path(binaries)
        self.provider = build["provider_dir"]
        self.options = options

    def implementation(self, alg, from_liboqs):
        """Protocols take ML-DSA and SLH-DSA from OpenSSL, everything else from liboqs."""
        if alg["evp_name"].startswith(("ML-DSA-", "SLH-DSA-")):
            return "openssl"
        return from_liboqs

    def _run(self, program, args):
        cpu = [] if self.options.cpu is None else ["--cpu", str(self.options.cpu)]
        return subprocess.run([str(self.binaries / program), *args, *cpu],
                              capture_output=True, text=True, check=False, env=environment())


class Primitives(Suite):
    def implementation(self, alg, from_liboqs):
        return from_liboqs

    def jobs(self, algorithms):
        return [Job(a["name"]) for a in algorithms]

    def seconds_per_round(self, count):
        return count * self.settings["budget_s"] * (1 + 2 * len(self.settings["message_lengths"]))

    def run(self, job, alg):
        return self._run("bench_sig", [
            "--backend", alg["backend"], "--alg", alg["name"],
            "--lengths", ",".join(map(str, self.settings["message_lengths"])),
            "--keys", str(self.settings["keys"]), "--counter", self.options.counter,
            *_limits(self.settings),
        ])


class Protocols(Suite):
    def jobs(self, algorithms):
        return [Job(a["name"]) for a in algorithms]

    def seconds_per_round(self, count):
        return count * self.settings["budget_s"] * (3 + 2 * len(self.settings["content_lengths"]))

    def run(self, job, alg):
        sigalg = ["--sigalg", alg["tls_sigalg"]] if alg["tls_sigalg"] else []
        return self._run("bench_proto", [
            "--provider", self.provider, "--alg", alg["name"], "--key", alg["evp_name"], *sigalg,
            "--lengths", ",".join(map(str, self.settings["content_lengths"])),
            "--counter", self.options.counter, *_limits(self.settings),
        ])


class Network(Suite):
    needs_tls = True

    def __init__(self, *args):
        super().__init__(*args)
        self.scenarios = {network.name(s): s for s in self.settings["scenarios"]}

    def jobs(self, algorithms):
        return [Job(a["name"], protocol, scenario) for a in algorithms
                for protocol in self.settings["protocols"] for scenario in self.scenarios]

    def _settings(self, scenario):
        return {**self.settings, **self.scenarios[scenario]}

    def seconds_per_round(self, count):
        return count * len(self.settings["protocols"]) * sum(
            self._settings(s)["budget_s"] for s in self.scenarios)

    def run(self, job, alg):
        common = ["--provider", self.provider, "--alg", alg["name"], "--sigalg", alg["tls_sigalg"],
                  "--proto", job.protocol]
        server = [*common, "--key", alg["evp_name"]]
        client = [*common, *_limits(self._settings(job.scenario))]
        if self.options.cpu is not None:
            client += ["--cpu", str(self.options.cpu)]
        if self.options.server_cpu is not None:
            server += ["--cpu", str(self.options.server_cpu)]
        with network.connect(self.scenarios[job.scenario]) as link:
            return network.measure(link, self.binaries / "bench_net", server, client, environment())


def create(name, profile, binaries, build, options):
    kinds = {"primitives": Primitives, "protocols": Protocols, "network": Network}
    return kinds[name](profile[name], binaries, build, options)
