#!/usr/bin/env bash
# Run Python models by default. For the pinned full build see REPRODUCE.md.
set -euo pipefail
root="$(cd -- "$(dirname -- "$0")" && pwd)"
src="$root/checks"
expected="$root/results/verification.txt"

run_python_models() {
    for model in check.py planning.py batch.py layout.py; do
        echo "== $model =="
        python3 -B "$src/$model"
    done
}

run_reference_tests() {
    (cd "$root" && python3 -B -m unittest discover -s tests)
    (cd "$root" && python3 -B -m checks.paths) | diff -u "$root/results/paths.txt" -
    (cd "$root" && python3 -B -m checks.shared) | diff -u "$root/results/shared.txt" -
    (cd "$root" && python3 -B -m checks.uncertainty) | diff -u "$root/results/uncertainty.txt" -
    (cd "$root" && python3 -B -m checks.recovery) | diff -u "$root/results/recovery.txt" -
}

if [[ $# == 0 || ( $# == 1 && $1 == --models ) ]]; then
    run_reference_tests
    out="$(mktemp)"
    trap 'rm -f -- "$out"' EXIT
    run_python_models | tee "$out"
    sed -n '/^== check.py ==$/,/^== callbacks ==$/p' "$expected" | sed '$d' | diff -u - "$out"
    echo "Python models match the transcript."
    exit 0
fi
if [[ $# != 2 || $1 != --full ]]; then
    echo "Usage: $0 [--models | --full SOURCE_DIRECTORY]" >&2
    exit 2
fi

# Read the two external files only after verifying their digests.
sources="$(cd -- "$2" && pwd)"
run="$(mktemp -d "${TMPDIR:-/tmp}/shrincs-run.XXXXXXXX")"
echo "Build and results under $run"
cp "$sources/source.tar.gz" "$sources/shrincs.py" "$run/"
cd "$run"
sha256sum --check <<'HASHES'
2cca2722bbc009733151ac0b173a07e8a66745f8105b66b17f47ed502d25a922  source.tar.gz
37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020  shrincs.py
HASHES
mkdir bitcoin
tar -xzf source.tar.gz -C bitcoin --strip-components=1
cmake -S bitcoin -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_DAEMON=OFF -DBUILD_GUI=OFF -DBUILD_CLI=OFF -DBUILD_TESTS=OFF \
    -DBUILD_TX=OFF -DBUILD_UTIL=OFF -DENABLE_IPC=OFF -DENABLE_WALLET=OFF \
    -DWITH_ZMQ=OFF -DWITH_EMBEDDED_ASMAP=OFF -DBUILD_KERNEL_LIB=OFF
cmake --build build --target bitcoin_consensus bitcoin_crypto bitcoin_util \
    bitcoin_clientversion secp256k1 --parallel "${JOBS:-4}"
common=(-std=c++20 -O2 -Ibitcoin/src -Ibuild/src -Ibitcoin/src/secp256k1/include)
libs=(build/lib/libbitcoin_consensus.a build/lib/libbitcoin_crypto.a
      build/lib/libbitcoin_util.a build/src/secp256k1/lib/libsecp256k1.a)
"${CXX:-c++}" "${common[@]}" "$src/check_tx.cpp" \
    -Wl,--start-group "${libs[@]}" -Wl,--end-group -pthread -o check_tx
for harness in callbacks branches; do
    "${CXX:-c++}" "${common[@]}" -Ibitcoin/src/univalue/include \
        -ffunction-sections -fdata-sections -Wl,--gc-sections "$src/$harness.cpp" \
        bitcoin/src/script/miniscript.cpp bitcoin/src/script/parsing.cpp \
        -Wl,--start-group "${libs[@]}" build/lib/libbitcoin_clientversion.a \
        -Wl,--end-group -pthread -o "$harness"
done
./branches | tee branches.txt
diff -u "$root/results/branches.txt" branches.txt
{
    echo "== Capacity.lean =="
    (cd "$root" && "${LEAN:-lean}" checks/Capacity.lean)
    run_python_models
    echo "== callbacks =="
    ./callbacks
    echo "== transactions =="
    PYTHONPATH="$PWD:$PWD/bitcoin/test/functional" python3 -B "$src/transactions.py" ./check_tx
} | tee verification.txt
diff -u "$expected" verification.txt
echo "Both transcripts match."
run_reference_tests
(cd "$root" && python3 -B -m reference.vectors --replay "$run/check_tx")
(cd "$root" && python3 -B -m checks.fresh_spends "$run") | tee fresh-spends.txt
diff -u "$root/results/fresh-spends.txt" fresh-spends.txt
(cd "$root" && python3 -B -m checks.path_spends "$run") | tee path-spends.txt
diff -u "$root/results/path-spends.txt" path-spends.txt
(cd "$root" && python3 -B -m checks.nested "$run") | tee nested.txt
diff -u "$root/results/nested.txt" nested.txt
(cd "$root" && python3 -B -m checks.shared_spends "$run") | tee shared-spends.txt
diff -u "$root/results/shared-spends.txt" shared-spends.txt
(cd "$root" && python3 -B -m checks.uncertain_spends "$run") | tee uncertain-spends.txt
diff -u "$root/results/uncertain-spends.txt" uncertain-spends.txt
(cd "$root" && python3 -B -m checks.recovery_spends "$run") | tee recovery-spends.txt
diff -u "$root/results/recovery-spends.txt" recovery-spends.txt
