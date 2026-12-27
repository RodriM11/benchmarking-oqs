#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Opens every view of the results page in headless Chrome, with simulated data.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
chrome=${CHROME:-google-chrome}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python3 tests/simulate.py "$work/results"
python3 -m oqsbench site --results "$work/results" --output "$work/index.html"

check() {
	local view=$1 expected=$2
	"$chrome" --headless --no-sandbox --disable-gpu --virtual-time-budget=2000 --user-data-dir="$work/profile" \
		--dump-dom "file://$work/index.html#$view" >"$work/dom.html" 2>/dev/null
	# Without the scripts and data, which contain every text anyway.
	python3 - "$work/dom.html" "$expected" <<'EOF' || {
import re, sys

text = re.sub(r"<script.*?</script>", "", open(sys.argv[1], encoding="utf-8").read(), flags=re.DOTALL)
sys.exit(sys.argv[2] not in text)
EOF
		echo "view '$view' does not show '$expected'" >&2
		exit 1
	}
	echo "ok: $view"
}

check "" "Verification against size, level 1"
check "view=scorecard&level=5" "Everything relative to ML-DSA-87, level 5"
check "view=protocols" "Round-trip time of the network (ms)"
check "view=protocols&proto=tls&extra=0" "With 1% packet loss"
check "view=platforms&machine=simulated-pi" "Ordered by simulated-pi"
check "view=data&unit=cycles&show=all" "rows for the current filters"
check "view=nonsense&level=9&metric=x" "Verification against size, level 1"
