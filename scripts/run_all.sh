#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Everything one machine has to do: check it, build, prepare it, run all suites
# and pack the results. Run it again after an interruption and it continues.
#
# Run it with --help for the options. docs/RUNNING.md describes them in full.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

die() {
	echo "error: $*" >&2
	exit 1
}

usage() {
	cat <<'EOF'
usage: sudo [VARIABLE=value ...] scripts/run_all.sh LABEL [PROFILE]

  LABEL        public name of the machine, e.g. raspberry-pi-5
  PROFILE      full (default, about 21 hours) or quick (about 1 hour)
  -h, --help   show this text

Variables:
  BENCH_CPU    CPU for all measurements (default: the fastest, highest number)
  SERVER_CPU   CPU for the server in the network suite (default: the next one)
  JOBS         parallel compile jobs (default: all CPUs)

The same command continues an interrupted run. See docs/RUNNING.md.
EOF
}

case ${1:-} in
-h | --help)
	usage
	exit
	;;
esac
if [ $# -lt 1 ] || [ $# -gt 2 ]; then
	usage >&2
	exit 2
fi
label=$1 profile=${2:-full}
[[ $label =~ ^[a-z0-9][a-z0-9.-]*$ ]] || die "the label may contain lowercase letters, digits, dots and hyphens"
case $profile in
full | quick) ;;
*) die "unknown profile '$profile' (expected full or quick)" ;;
esac
[ "$(uname -s)" = Linux ] || die "this needs Linux"
[ "$(id -u)" = 0 ] || die "run this with sudo"
case ${SUDO_USER:-root} in
root) die "run this with sudo from your normal account" ;;
esac

# Do not let the machine go to sleep for as long as this runs.
if [ -z "${OQSBENCH_INHIBITED:-}" ] && systemd-inhibit true 2>/dev/null; then
	export OQSBENCH_INHIBITED=1
	exec systemd-inhibit --what=sleep:idle:handle-lid-switch --who=oqsbench --why=Benchmarking "$0" "$@"
fi

# Only the network suite and the system settings need root.
as_user() {
	sudo -u "$SUDO_USER" -H "$@"
}

step() {
	printf '\n=== %s\n' "$*"
}

step "Checking the machine"
missing=()
for tool in cc:build-essential make:build-essential cmake:cmake perl:perl git:git python3:python3 \
	ip:iproute2 tc:iproute2 modprobe:kmod sysctl:procps; do
	command -v "${tool%%:*}" >/dev/null || missing+=("${tool##*:}")
done
python3 -c 'import ensurepip, venv' 2>/dev/null || missing+=(python3-venv)
if [ ${#missing[@]} -gt 0 ]; then
	mapfile -t missing < <(printf '%s\n' "${missing[@]}" | sort -u)
	die "missing programs; on Debian, Ubuntu and Raspberry Pi OS run: sudo apt install ${missing[*]}"
fi
python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || die "Python 3.9 or newer is needed"
free_kb=$(df -Pk "$root" | awk 'NR == 2 { print $4 }')
[ "$free_kb" -gt 6000000 ] || die "less than 6 GB free in $root"
modprobe sch_netem 2>/dev/null ||
	die "no kernel module sch_netem; on Ubuntu run: sudo apt install linux-modules-extra-$(uname -r)"

step "Building (long the first time, seconds after that)"
as_user env ${JOBS:+"JOBS=$JOBS"} scripts/build.sh opt ref

results=$root/results/$label
as_user mkdir -p "$results"
conditions=$results/conditions.log

# Temperature, frequency and, on a Raspberry Pi, whether it was throttled.
log_conditions() {
	local zone hottest=0 value frequency throttled
	for zone in /sys/class/thermal/thermal_zone*/temp; do
		value=$(cat "$zone" 2>/dev/null || echo 0)
		[ "$value" -gt "$hottest" ] && hottest=$value
	done
	frequency=$(cat "/sys/devices/system/cpu/cpu$bench_cpu/cpufreq/scaling_cur_freq" 2>/dev/null || echo unknown)
	throttled=$(vcgencmd get_throttled 2>/dev/null || echo "throttled=unknown")
	echo "$(date -u +%FT%TZ) $1: hottest sensor $((hottest / 1000)) C, CPU $frequency kHz, $throttled" |
		as_user tee -a "$conditions"
}

step "Preparing the machine"
export TUNE_STATE=/run/oqsbench-tune.state
if [ -e "$TUNE_STATE" ]; then
	scripts/tune.sh restore # left behind by a run that was killed
fi
trap 'scripts/tune.sh restore >/dev/null; echo "machine settings restored"' EXIT
trap 'exit 130' INT TERM HUP
scripts/tune.sh apply

# Fastest CPUs last, so that laptops and desktops with two kinds of cores use
# the fast ones. CPU 0 comes last in line, as it handles most interrupts.
mapfile -t cpus < <(
	for dir in /sys/devices/system/cpu/cpu[0-9]*; do
		n=${dir##*cpu}
		[ "$(cat "$dir/online" 2>/dev/null || echo 1)" = 1 ] || continue
		echo "$(cat "$dir/cpufreq/cpuinfo_max_freq" 2>/dev/null || echo 0) $n"
	done | sort -k1,1n -k2,2n | awk '$2 == 0 { print $2; next } { rest = rest $2 "\n" } END { printf "%s", rest }'
)
[ ${#cpus[@]} -ge 2 ] || die "at least two CPUs are needed"
bench_cpu=${BENCH_CPU:-${cpus[-1]}}
server_cpu=${SERVER_CPU:-${cpus[-2]}}
[ "$bench_cpu" != "$server_cpu" ] || die "BENCH_CPU and SERVER_CPU must differ"
echo "client and measurements on CPU $bench_cpu, server on CPU $server_cpu"

# The load of the build or the last suite would be reported as a busy machine,
# and its heat would favour whatever runs later.
settle() {
	for _ in $(seq 30); do
		awk '{ exit !($1 < 0.4) }' /proc/loadavg && return
		sleep 10
	done
	echo "NOTE: something else keeps this machine busy: load average $(cut -d' ' -f1 /proc/loadavg)"
}

bench() {
	local suite=$1 build=$2 which=$3 output=$4
	local command=(python3 -m oqsbench run --suite "$suite" --build "$build" --profile "$which"
		--label "$label" --output "$output" --cpu "$bench_cpu" --continue)
	if [ "$suite" = network ]; then
		"${command[@]}" --server-cpu "$server_cpu"
	else
		as_user "${command[@]}"
	fi
}

step "Trying out every suite for a few minutes"
trial=$(as_user mktemp -d)
for suite in primitives protocols network; do
	bench "$suite" opt preflight "$trial" >"$trial/log" 2>&1 || {
		tail -n 20 "$trial/log" >&2
		die "the trial of the $suite suite failed"
	}
done
python3 scripts/check_emulation.py "$trial/$label"/*-network-opt/summary.csv
python3 - "$trial/$label"/*-primitives-opt/meta.json <<'EOF'
import json, sys

if json.load(open(sys.argv[1]))["counter"] != "core-cycles":
	print("NOTE: this machine does not let us count core cycles. Times are still valid.")
EOF
rm -rf "$trial"

# In order of importance, in case there is no time for all of them.
failed=()
for run in primitives:opt protocols:opt network:opt primitives:ref protocols:ref; do
	step "Running ${run%%:*}, ${run##*:} build ($(date '+%F %H:%M'))"
	settle
	log_conditions "before ${run/:/-}"
	status=0
	bench "${run%%:*}" "${run##*:}" "$profile" results || status=$?
	# sudo keeps Ctrl-C to the program it runs, so this shell has to notice.
	[ "$status" -ne 130 ] || die "interrupted; run the same command again to continue"
	[ "$status" -eq 0 ] || failed+=("$run")
	log_conditions "after ${run/:/-}"
done

step "Packing"
archive=$root/oqsbench-$label-$profile.tar.gz
as_user tar -czf "$archive" -C "$root/results" "$label"
echo "results: $archive ($(du -h "$archive" | cut -f1))"
if [ ${#failed[@]} -gt 0 ]; then
	die "problems in ${failed[*]}; running the same command again retries only what is missing"
fi
