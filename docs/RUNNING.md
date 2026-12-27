# Running all benchmarks on a machine

`scripts/run_all.sh` does everything one machine has to do and packs the results into one file.

```sh
sudo [VARIABLE=value ...] scripts/run_all.sh LABEL [PROFILE]
```

Run it with `sudo` from your normal account, not as root. Builds and most suites run as your user; only the network suite and the system settings use root.

## Arguments

| Argument | Values | Default | Meaning |
|---|---|---|---|
| `LABEL` | Lowercase letters, digits, dots and hyphens; starts with a letter or digit | required | Public name of the machine, e.g. `raspberry-pi-5`. It names the results directory and is published with the results |
| `PROFILE` | `quick`, `full` | `full` | How much to measure, see below |
| `-h`, `--help` | | | Show a summary and exit |

## Variables

They go between `sudo` and the script, because `sudo` drops variables set before it.

| Variable | Default | Meaning |
|---|---|---|
| `BENCH_CPU` | The fastest CPU with the highest number | CPU that runs all measurements, and the client in the network suite |
| `SERVER_CPU` | The next one in the same order | CPU that runs the server in the network suite. Must differ from `BENCH_CPU` |
| `JOBS` | All CPUs | Parallel compile jobs. Lower it if the build runs out of memory. It has no effect on the measurements |

CPU numbers are those of `lscpu --extended`. The automatic choice uses CPU 0 only if there is no other, and skips CPUs that are offline, which includes the second thread of each core once SMT is off.

## Profiles

| | `quick` | `full` |
|---|---|---|
| Purpose | First look at a machine; not for publication | Publication |
| Algorithms in `primitives` and `protocols` | 36 (core set) | 115 (all) |
| Parameter sets in `network` | 44 | 44 |
| Rounds | 3 | 5 |
| Emulated round-trip times | none, 31.2 ms | none, 5.6, 31.2, 78.7 and 195.7 ms |
| Packet loss | none | 1% at 31.2 ms |
| Duration, plus the build | about 1 hour | about 21 hours |

The durations are estimates from the time budgets. Slow algorithms take longer, above all on small machines. The exact settings are in `config/profiles/`.

## Examples

A first try, then the full run:

```sh
sudo scripts/run_all.sh raspberry-pi-5 quick
sudo scripts/run_all.sh raspberry-pi-5
```

Chosen CPUs:

```sh
sudo BENCH_CPU=6 SERVER_CPU=4 scripts/run_all.sh my-pc full
```

A build with two jobs, for a machine with little memory:

```sh
sudo JOBS=2 scripts/run_all.sh raspberry-pi-5 quick
```

## Before starting

- Linux installed directly on the machine, x86-64 or 64-bit Arm, with at least two CPUs and 6 GB of free disk space. A virtual machine works, but its timings are not fit for publication.
- Internet access for the first build.
- Mains power, and active cooling on a Raspberry Pi. Do not use the machine while it runs.
- Over SSH, start the script inside `tmux`, so that a lost connection does not end it.

On Debian, Ubuntu and Raspberry Pi OS, install the programs it needs with:

```sh
sudo apt install build-essential cmake git iproute2 kmod perl procps python3 python3-venv
```

Emulated delay needs the kernel module `sch_netem`. If Ubuntu does not have it:

```sh
sudo apt install linux-modules-extra-$(uname -r)
```

The script checks all of this first and says what is missing.

## What it does

1. Checks programs, Python version, disk space and the kernel module.
2. Builds OpenSSL, liboqs, oqs-provider and the benchmark programs in `.deps`. Later runs reuse them.
3. Selects the performance governor, disables turbo and SMT, and lets users count cycles. The previous settings come back when it ends, also after Ctrl-C. Where systemd is available, the machine is kept from going to sleep.
4. Tries every suite for a few minutes, including emulated delay and loss, so that problems show up before the long part.
5. Runs the suites in order of importance: `primitives`, `protocols` and `network` with the optimised build, then `primitives` and `protocols` in portable C. Before each one it waits up to five minutes for the machine to become idle.
6. Packs the results.

## Results

| Path | Content |
|---|---|
| `oqsbench-<label>-<profile>.tar.gz` | The file to send: everything in `results/<label>/`, raw samples included |
| `results/<label>/<time>-<suite>-<build>/` | One directory per suite and build, described in the [README](../README.md#results) |
| `results/<label>/conditions.log` | Temperature, frequency and Raspberry Pi throttling before and after each suite |

The archive holds every run with that label, so after a `quick` and a `full` run the second archive contains both.

## Interrupting and continuing

Stop it with Ctrl-C and run the same command again: finished measurements are kept and only the missing ones run. This also retries failed jobs.

It starts a new run instead if the label, the profile, a chosen CPU or the version of this repository has changed. **Do not run `git pull` halfway through a full run.**

## Messages

| Message | What to do |
|---|---|
| `missing programs` | Install them with the command shown |
| `no kernel module sch_netem` | See [Before starting](#before-starting) |
| `the trial of the ... suite failed` | The lines above it show the reason. No long run has started |
| `NOTE: this machine does not let us count core cycles` | Usual in virtual machines. Times are valid; cycles are missing or come from the time-stamp counter |
| `NOTE: something else keeps this machine busy` | Close other programs. The run goes on, and its results carry a warning |
| `problems in ...` | Some jobs failed. The same command retries only those |

## Anything else

The script always runs every suite. To run one suite, one build or a few algorithms, use the commands under [Single suites](../README.md#single-suites) and `python3 -m oqsbench run --help`.
