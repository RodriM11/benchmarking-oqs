# benchmarking-oqs

Benchmarks of the NIST Round 3 additional signature candidates in [Open Quantum Safe](https://openquantumsafe.org/), together with ML-DSA, Falcon, SLH-DSA and classical baselines.

This measures key generation, signing and verification with [liboqs](https://github.com/open-quantum-safe/liboqs). Protocol benchmarks (X.509, CMS, TLS 1.3, QUIC) with [oqs-provider](https://github.com/open-quantum-safe/oqs-provider) follow.

How the measurements are made, and how to read them, is described in [docs/METHODOLOGY.md](docs/METHODOLOGY.md).

## Requirements

Linux on x86-64 or 64-bit Arm, a C compiler, CMake 3.18, GNU make, Perl, Git and Python 3.9. No Python packages are needed to run benchmarks.

## Running

Build the pinned OpenSSL and liboqs, and the benchmark programs:

```sh
scripts/build.sh
```

Prepare the machine and see what is still disturbing it:

```sh
sudo scripts/tune.sh apply
python3 -m oqsbench check --cpu 2
```

Run both builds, pinned to a CPU that is otherwise idle:

```sh
python3 -m oqsbench run --label raspberry-pi-5 --profile full --build opt --cpu 2
python3 -m oqsbench run --label raspberry-pi-5 --profile full --build ref --cpu 2
sudo scripts/tune.sh restore
```

`--dry-run` shows the algorithms and an estimate of the duration. `--algorithm mayo --algorithm 'faest-128*'` restricts a run. An interrupted run continues with `--resume DIR` and the original options.

If cycle counts come from the TSC although the machine is not virtual, allow user-space counting:

```sh
sudo sysctl kernel.perf_event_paranoid=2
```

## Results

Each run writes to `results/<label>/<time>-<build>/`:

| File | Content |
|---|---|
| `report.md` | Tables by security level |
| `summary.csv` | All statistics, for analysis |
| `meta.json` | Platform, versions, settings, warnings and failures; no host or user name |
| `raw/` | Every single sample; ignored by Git because of its size |

To contribute results, open a pull request that adds the run directory. Please keep `raw/`: it may be needed later.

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
