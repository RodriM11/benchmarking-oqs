#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Prepares a Linux machine for benchmarking, and undoes it afterwards.
#
#   sudo scripts/tune.sh apply      performance governor, turbo off, SMT off,
#                                   cycle counter readable by users
#   sudo scripts/tune.sh restore    back to the settings saved by apply
#
# Settings the machine does not expose are skipped. Nothing survives a reboot.
set -euo pipefail

sysfs=${SYSFS:-/sys}
proc=${PROCFS:-/proc}
state=${TUNE_STATE:-/run/oqsbench-tune.state}
cpu=$sysfs/devices/system/cpu

save_and_set() {
	local file=$1 value=$2
	[ -e "$file" ] || return 0
	printf '%s %s\n' "$file" "$(cat "$file")" >>"$state"
	echo "$value" >"$file"
	echo "$file: $value"
}

case ${1:-} in
apply)
	if [ -e "$state" ]; then
		echo "already applied; run '$0 restore' first" >&2
		exit 1
	fi
	: >"$state"
	for file in "$cpu"/cpu[0-9]*/cpufreq/scaling_governor; do
		save_and_set "$file" performance
	done
	# Above 2, which some distributions choose, only root may count cycles.
	paranoid=$proc/sys/kernel/perf_event_paranoid
	if [ "$(cat "$paranoid" 2>/dev/null || echo 0)" -gt 2 ]; then
		save_and_set "$paranoid" 2
	fi
	save_and_set "$cpu/intel_pstate/no_turbo" 1
	save_and_set "$cpu/cpufreq/boost" 0
	# Last: this takes sibling CPUs offline, and restore must bring them back first.
	if [ "$(cat "$cpu/smt/control" 2>/dev/null || true)" = on ]; then
		save_and_set "$cpu/smt/control" off
	fi
	;;
restore)
	if [ ! -e "$state" ]; then
		echo "nothing to restore" >&2
		exit 1
	fi
	tac "$state" | while read -r file value; do
		echo "$value" >"$file"
		echo "$file: $value"
	done
	rm "$state"
	;;
*)
	echo "usage: $0 apply|restore" >&2
	exit 2
	;;
esac
