# benchmarking-oqs

Benchmarks of the NIST Round 3 additional signature candidates in [Open Quantum Safe](https://openquantumsafe.org/), with ML-DSA, SLH-DSA and ECDSA as baselines.

| Suite | Measures |
|---|---|
| `primitives` | Key generation, signing and verification with [liboqs](https://github.com/open-quantum-safe/liboqs) |
| `protocols` | Computation in X.509, CMS and TLS 1.3 with OpenSSL and [oqs-provider](https://github.com/open-quantum-safe/oqs-provider) |
| `network` | TLS 1.3, QUIC and DTLS 1.3 handshakes, with emulated delay and packet loss |

How the measurements are made, and how to read them, is described in [docs/METHODOLOGY.md](docs/METHODOLOGY.md).

## Requirements

Linux on x86-64 or 64-bit Arm, a C compiler, CMake 3.18, GNU make, Perl, Git and Python 3.9 with the `venv` module. The build installs three Python packages for oqs-provider's code generator into `.deps`; running benchmarks needs none.

The `network` suite also needs iproute2, root, and the kernel module `sch_netem` for emulated delay and loss.

## Running

One command does everything a machine has to do: it checks for missing programs, builds the pinned dependencies, prepares the machine, tries every suite, runs them all, restores the settings and packs the results into `oqsbench-<label>-full.tar.gz`.

```sh
sudo scripts/run_all.sh raspberry-pi-5
```

- **Duration:** about a day for the `full` profile. Try `sudo scripts/run_all.sh raspberry-pi-5 quick` first, which takes about an hour plus the build.
- **Options:** [docs/RUNNING.md](docs/RUNNING.md) describes all of them, the requirements and what to do when something fails.
- **Interruptions:** the same command continues where it stopped. Over SSH, start it inside `tmux`.
- **The machine:** use Linux installed directly on it, not a virtual machine, and leave it alone while it runs. It must not run on battery, and a Raspberry Pi needs active cooling.
- **Label:** it is published with the results, together with the CPU model and software versions. Host and user names are not recorded.

### Single suites

```sh
scripts/build.sh
sudo scripts/tune.sh apply
python3 -m oqsbench check --cpu 2
python3 -m oqsbench run --suite primitives --label raspberry-pi-5 --profile full --build opt --cpu 2
sudo python3 -m oqsbench run --suite network --label raspberry-pi-5 --profile full --cpu 2 --server-cpu 3
sudo scripts/tune.sh restore
```

`--dry-run` shows the algorithms and an estimate of the duration. `--algorithm mayo --algorithm 'faest-128*'` restricts a run. `--continue` finishes an interrupted run with the same settings.

## Results

Each run writes to `results/<label>/<time>-<suite>-<build>/`:

| File | Content |
|---|---|
| `report.md` | Tables for reading |
| `summary.csv` | All statistics, for analysis |
| `meta.json` | Platform, versions, settings, warnings and failures; no host or user name |
| `raw/` | Every single sample; ignored by Git because of its size |

`run_all.sh` also writes `results/<label>/conditions.log`, with temperature, frequency and throttling before and after each suite.

To contribute results, open a pull request that adds the run directory. Please keep `raw/`: it may be needed later.

### Results page

```sh
python3 -m oqsbench site
```

This writes `_site/index.html`, an interactive page with the latest run of every suite and build on every machine in `results/`. It is a single file that needs no server or network, so it can be opened during a talk. Every selection has its own address. Once GitHub Pages is enabled with GitHub Actions as its source, the page is published after each merge that changes it.

To work on the page without real results, use `python3 tests/simulate.py DIR` and `--results DIR`.

## Development

```sh
pip install pytest ruff
python3 -m pytest
```

Versions are pinned in `config/versions.env`. After changing them, update `config/algorithms.csv` (needs PyYAML):

```sh
scripts/build.sh sources
python3 scripts/gen_registry.py
```
