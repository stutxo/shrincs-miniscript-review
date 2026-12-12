# Reproducing the checks

The [supplementary review](REVIEW.md#reproduce-the-review) adds independent layout and cap checks, an alternate test signer, a new six-key policy and an optional regtest run. The original checks below still run without starting a node.

The [recorded output](results/verification.txt) was generated on Linux x86-64 with Python 3.13.15, GCC 15.3, CMake 4.4.3, Ninja 1.13.2 and Lean 4.36.0. All test signing material is derived from public labels. These fixtures keep disposable counters in memory and must never hold funds.

## Standalone checks

From the repository root, run `./reproduce.sh` with Bash, Python 3.10 or newer and standard Unix tools. This runs the offline compiler and planner tests, then compares the size and scheduling checks with the transcript. This mode needs no external sources. For an individual check or the optional proof, use the corresponding command below. [Capacity.lean](checks/Capacity.lean) uses Lean's standard library.

```sh
python3 -B -m unittest discover -s tests
python3 -B -m reference.vectors
python3 -B checks/check.py
python3 -B checks/planning.py
python3 -B checks/batch.py
python3 -B checks/layout.py
lean checks/Capacity.lean
```

- [check.py](checks/check.py) constructs placeholder witnesses, checks the 64 signer availability combinations for 2-of-3 and enumerates 17,580 small stateful schedules.
- [planning.py](checks/planning.py) compares the two-budget formula to direct mode enumeration, then compares the minimum-payload constructor to a separate round-by-round search. It also checks the greedy and order examples.
- [batch.py](checks/batch.py) independently evaluates a cut expression, solves a flow network, and enumerates assignments. For two owners and two requests it exhausts every pair of thresholds, every eligibility matrix and every component budget in 0 to 2. The larger examples use a fixed random seed.
- [layout.py](checks/layout.py) optimizes each objective separately and verifies the affine formulas in [the analysis](ANALYSIS.md) using exact rational comparisons. It prints one optimum per objective. Tied layouts may differ in depth and number of leaves.
- [Capacity.lean](checks/Capacity.lean) proves `exact_capacity` and `exact_mixed`. It prints their axiom dependencies. The proof covers the homogeneous quota model. The batch extension has a separate flow argument and executable cross-checks.

## Interpreter and callback checks

The full run builds the interpreter, runs both callback harnesses and the original script fixtures, checks the proof and reruns the Python models. It also runs the reference tests and replays [all 214 stored transactions](vectors/README.md) through the fresh interpreter. It needs the [fork's Linux build dependencies](https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/doc/build-unix.md), a GNU linker, Bash, Ninja, CMake, Lean, Python and the two pinned downloads. It starts no wallet or network node. Run from the repository root.

```sh
work="$(mktemp -d)"
curl -fLsS https://codeload.github.com/bitcoin-hashcover/bitcoin/tar.gz/f546324fd461e0794273c7cbe0f2c5e1cf1195ce -o "$work/source.tar.gz"
curl -fLsS https://raw.githubusercontent.com/SHRINCS/bips/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX/impl/shrincs.py -o "$work/shrincs.py"
./reproduce.sh --full "$work"
```

[reproduce.sh](reproduce.sh) checks both SHA-256 digests before extraction or execution. A repacked GitHub tarball could have a different hash. The recorded source commit is `f546324fd461e0794273c7cbe0f2c5e1cf1195ce`. The script stops on any mismatch. Set `JOBS` to adjust build parallelism or `LEAN` to point to a particular Lean executable. A non-system dependency prefix may require `CMAKE_PREFIX_PATH`. The script leaves the isolated build under the printed temporary path for inspection. It compares both [the main transcript](results/verification.txt) and [the branch results](results/branches.txt). Python and compiler assertions must stay enabled for the harnesses.

[transactions.py](checks/transactions.py) uses the [reference signer](https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX/impl/shrincs.py) and the fork's functional-test transaction code. Each signature is checked with the Python verifier before use. Fixtures reuse already produced bytes within tests of the same request or as explicitly stale signatures. They include deliberate tests of the reference function's out-of-range selection. A production signer must handle exhaustion and loss of trustworthy state according to [the state rules](https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX.md#on-managing-state).

[check_tx.cpp](checks/check_tx.cpp) deserializes one synthetic spent output and its one-input spending transaction per line. It calls the unmodified fork's `VerifyScript` with the draft flags and a transaction signature checker. Python checks the result, serialized witness length and error text. The final SHA-256 digest covers the hex input lines sent to C++. No chain, UTXO lookup, elapsed-time check, relay, fee policy or wallet persistence is simulated.

[callbacks.cpp](checks/callbacks.cpp) exercises existing Tapscript Miniscript with named keys and dummy 64-byte responses. It measures requests, sanity and selected signatures. It does not invoke a SHRINCS signer. The 32-byte component comparison is purely a layout model.

[branches.cpp](checks/branches.cpp) adds eight focused cases. It independently records requested labels, returned responses and selected items, toggles the relative timelock result and checks each outcome. See [the signing analysis](SIGNING.md) for the scope of these measurements.
