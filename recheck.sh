#!/usr/bin/env bash
# Supplement to reproduce.sh. Optional argument is its completed build directory.
set -euo pipefail
root="$(cd -- "$(dirname -- "$0")" && pwd)"
cd "$root"
python3 -B checks/capped.py
python3 -B checks/layout_check.py
if [[ $# -eq 0 ]]; then
    exit 0
fi
if [[ $# -ne 1 ]]; then
    echo "Usage: $0 [COMPLETED_BUILD_DIRECTORY]" >&2
    exit 2
fi
run="$(cd -- "$1" && pwd)"
cd "$run"
diff -u "$root/results/verification.txt" verification.txt
export PYTHONPATH="$run:$run/bitcoin/test/functional"
python3 -B "$root/checks/transactions.py" ./check_tx --hashcover-test-signer > hashcover84.txt
sed -n '/^== transactions ==$/,$p' verification.txt | tail -n +2 | diff -u - hashcover84.txt
echo "Both test signers match the original 84-case transcript."
python3 -B "$root/checks/mode_select.py" ./check_tx
