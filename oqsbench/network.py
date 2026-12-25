# SPDX-License-Identifier: Apache-2.0
"""A client and a server joined by an emulated link.

Two network namespaces are connected by a virtual Ethernet pair, and netem
delays and drops packets on both ends, as in Paquin, Stebila and Tamvada,
"Benchmarking Post-Quantum Cryptography in TLS" (PQCrypto 2020).
"""

import os
import select
import subprocess
import tempfile
from pathlib import Path

SERVER_IP = "10.99.0.1"
CLIENT_IP = "10.99.0.2"
PORT = 4433
READY_TIMEOUT_S = 300


class NetworkError(Exception):
    pass


def _ip(*args):
    done = subprocess.run(["ip", *args], capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise NetworkError(f"ip {' '.join(args)}: {done.stderr.strip()}")


def name(scenario):
    if not scenario["rtt_ms"] and not scenario["loss_percent"]:
        return "loopback"
    return f"rtt{scenario['rtt_ms']:g}ms-loss{scenario['loss_percent']:g}%"


class Loopback:
    """The local interface: no privileges needed, no delay."""

    address = "127.0.0.1"
    server_prefix = client_prefix = ()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass


class Emulated:
    address = SERVER_IP

    def __init__(self, scenario):
        self.scenario = scenario
        suffix = os.getpid()
        self.namespaces = {"server": f"oqsb-s{suffix}", "client": f"oqsb-c{suffix}"}
        self.server_prefix = ("ip", "netns", "exec", self.namespaces["server"])
        self.client_prefix = ("ip", "netns", "exec", self.namespaces["client"])

    def __enter__(self):
        if os.geteuid() != 0:
            raise NetworkError("emulated networks need root; run with sudo")
        try:
            self._create()
        except BaseException:
            self.__exit__()
            raise
        return self

    def _create(self):
        server, client = self.namespaces["server"], self.namespaces["client"]
        for namespace in (server, client):
            _ip("netns", "add", namespace)
        _ip("link", "add", "veth0", "netns", server, "type", "veth",
            "peer", "name", "veth0", "netns", client)
        for namespace, address in ((server, SERVER_IP), (client, CLIENT_IP)):
            _ip("-n", namespace, "addr", "add", f"{address}/24", "dev", "veth0")
            # Without this the kernel hands netem packets of up to 64 kB, and one
            # "lost packet" would be 45 lost segments.
            _ip("-n", namespace, "link", "set", "veth0", "gso_max_segs", "1")
            _ip("-n", namespace, "link", "set", "lo", "up")
            _ip("-n", namespace, "link", "set", "veth0", "up")
            # Otherwise TCP remembers congestion from one connection to the next.
            _ip("netns", "exec", namespace, "sysctl", "-qw", "net.ipv4.tcp_no_metrics_save=1")
            # The queue has to hold everything in flight during the delay.
            _ip("netns", "exec", namespace, "tc", "qdisc", "add", "dev", "veth0", "root", "netem",
                "limit", "100000", "delay", f"{self.scenario['rtt_ms'] / 2}ms",
                "loss", f"{self.scenario['loss_percent']}%")

    def __exit__(self, *_):
        for namespace in self.namespaces.values():
            subprocess.run(["ip", "netns", "del", namespace], capture_output=True, check=False)


def connect(scenario):
    return Loopback() if name(scenario) == "loopback" else Emulated(scenario)


def measure(link, binary, server_args, client_args, env):
    """Run server and client once. Returns the finished client process."""
    with tempfile.TemporaryDirectory(prefix="oqsbench-") as directory:
        common = ["--root", str(Path(directory) / "root.pem"), "--address", link.address,
                  "--port", str(PORT)]
        with open(Path(directory) / "server.log", "w+", encoding="utf-8") as log:
            server = subprocess.Popen(
                [*link.server_prefix, str(binary), "server", *common, *server_args],
                stdout=subprocess.PIPE, stderr=log, text=True, env=env)
            try:
                readable, _, _ = select.select([server.stdout], [], [], READY_TIMEOUT_S)
                if not readable or server.stdout.readline().strip() != "ready":
                    log.seek(0)
                    message = log.read().strip() or "no message"
                    return subprocess.CompletedProcess([], 1, "", f"server did not start: {message}")
                return subprocess.run(
                    [*link.client_prefix, str(binary), "client", *common, *client_args],
                    capture_output=True, text=True, check=False, env=env)
            finally:
                server.kill()
                server.wait()
                server.stdout.close()
