# Reproducing the checks

The [supplementary review](REVIEW.md#reproduce-the-review) adds independent layout and cap checks, an alternate test signer, a new six-key policy and an optional regtest run. The original checks below still run without starting a node.

The [recorded output](results/verification.txt) was generated on Linux x86-64 with Python 3.13.15, GCC 15.3, CMake 4.4.3, Ninja 1.13.2 and Lean 4.36.0. All test signing material is disposable. The original fixtures use public labels and in-memory counters. The fresh-spend experiment creates new test keys and a temporary SQLite ledger on each run. Never fund the examples.

## Standalone checks

From the repository root, run `./reproduce.sh` with Bash, Python 3.10 or newer and standard Unix tools. This runs the offline compiler and planner tests, then compares the size and scheduling checks with the transcript. This mode needs no external sources. For an individual check or the optional proof, use the corresponding command below. [Capacity.lean](checks/Capacity.lean) uses Lean's standard library.

```sh
python3 -B -m unittest discover -s tests
python3 -B -m checks.fresh_spends
python3 -B -m checks.paths
python3 -B -m checks.path_spends
python3 -B -m checks.nested
python3 -B -m checks.shared
python3 -B -m checks.shared_spends
python3 -B -m checks.uncertainty
python3 -B -m checks.uncertain_spends
python3 -B -m checks.recovery
python3 -B -m checks.recovery_spends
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

## Fresh spends and signer simulation

Run `python3 -B -m checks.fresh_spends` for a quick offline [comparison](COMPARISON.md). It uses placeholders to check decision logic, counters and lengths. The tests need the standard Python `sqlite3` module and a writable temporary directory. The test suite also uses local child processes.

The [full run](#interpreter-and-callback-checks) automatically repeats this experiment with real signatures and compares its output to [the recorded transcript](results/fresh-spends.txt). To run it separately, set `run` to the completed build directory printed by `./reproduce.sh --full`.

```sh
python3 -B -m checks.fresh_spends "$run"
```

The [experiment](checks/fresh_spends.py) uses fresh UXMSS(3) test keys and synthetic one-input transactions. It starts from expressions and signer budgets with no stored transaction fixtures. The [builder](reference/spend.py) computes the P2MR commitment, signing message and serialized witness. The pinned Python test framework independently checks the digest, serialization and vsize. The C++ adapter checks the script, signatures and measured witness size. Each completed order is repeated to check exact byte reuse and unchanged reservation counts.

The 20 witnesses comprise 15 across four FF-to-FL layouts and two Alice budgets, one L sibling chosen first, two 2-of-3 witnesses and two single-owner ALL spends. The missing sixteenth layout witness is intentional. When Alice has only one authorized F, the changed leaf has no eligible Alice signature. The reproducible results are decisions, lengths and counts. Keys and signature bytes vary across runs.

The [process tests](tests/test_simulator.py) use placeholders. They exercise two processes competing for the last slot, exit after reservation, lost delivery, partial completion, stale quotes and unavailable F state. No daemon, wallet or network connection is required. For the separate regtest evidence see [the review](REVIEW.md#reproduce-the-review).

## Threshold paths

`python3 -B -m checks.paths` computes [the 12 exact layout bounds and two additional budget examples](results/paths.txt). The unit suite checks the [lower bounds](docs/path-proofs.md) independently and exercises the seven trees with placeholders. To check the actual signatures, set `run` to the completed full build directory.

```sh
python3 -B -m checks.path_spends "$run"
```

The [runner](checks/path_spends.py) builds each tree with fresh disposable test keys. It constructs every supported pair and mode combination on every included leaf. Within a tree, all alternatives use one spent output, one unsigned transaction and one ledger. Repeated requests for the exact key, mode and digest return the same signature. The runner checks actual serialized overhead, retries and pool counts. It also submits a deliberately stale co-signer signature after changing the pair leaf.

The full reproduction compares the [recorded results](results/path-spends.txt) automatically. The 88 accepted witnesses count six trees with 12 alternatives each and one Alice-first tree with 16, including four Bob-and-Carol patterns on both leaves. The 32-byte designs are size models only.

## Nested policies

Run `python3 -B -m checks.nested` for the [nested examples](COMPOSITION.md) with placeholders. The [tests](tests/test_composition.py) compare the capacity, independent cost minima and actual byte schedules with a chronological search over 6,561 budget states for the main example and 256 for each of three other policy trees. They also enumerate every subset of the eight mode offers as available and as required on each tree.

For real test signatures, pass the completed build directory. The full reproduction runs this check automatically.

```sh
python3 -B -m checks.nested "$run"
```

The [runner](checks/nested.py) checks all 81 assignments of ε, F and L for each four-terminal layout and all nine for a two-terminal OR. It signs once per offered key and mode on each test digest, then reuses the responses to measure the truth table. The interpreter checks the exact outcome and witness size. The [recorded results](results/nested.txt) give the range of canonical witness sizes and the largest accepted size in the test set.

A separate experiment issues only the selected signatures on distinct messages with fresh keys for each scenario. It checks six spends per layout across the one-, two- and three-message schedules, reporting the remaining fresh capacity after each spend.

## Shared signing budgets

Run `python3 -B -m checks.shared` to reproduce the [tree bounds](results/shared.txt). The [tests](tests/test_shared.py) check each gap in the tradeoff table with a separate bottom-up enumeration of binary trees. They compare the planner with chronological enumeration in 4,608 cases over six layouts, changing witness limits and all 64 subsets of six independent uses. Another 4,032 cases cover overlapping allowances and different permitted modes per request.

The tests also compare the batch planner to the [independent-subtree calculation](COMPOSITION.md) for 160 seeded policy and budget snapshots at three horizons each. These cases vary the next F lengths, guard conditions, hash type and relative lock.

Run `python3 -B -m checks.shared_spends` for placeholder schedules, or pass the completed full build directory to check the [witness transcript](results/shared-spends.txt).

```sh
python3 -B -m checks.shared_spends "$run"
```

The [runner](checks/shared_spends.py) uses a fresh disposable ledger for each scenario. It compares the selected proof to the test tree commitment, assembles each transaction with current quotes, retries it and checks the next decision against the remaining balances. Nine three-message schedules and two counter-order experiments of one and two spends give 30 transactions. For each size-constrained three-message schedule it checks infeasibility one byte below the chosen peak in the planner. The full reproduction compares the planner and interpreter transcripts automatically.

## Uncertain requests

`python3 -B -m checks.uncertainty` reproduces the [timing table and lower bounds](results/uncertainty.txt). The [independent schedule test](tests/test_uncertainty.py) tries seven executable layouts, 64 subsets of the six available uses, seven nonempty subsets of the three next pairs and three disclosure times. Those 9,408 comparisons include infeasible cases. Other tests check minimum peak, long-signature allowances, repeated leaf proofs and decisions with more than one level of uncertainty.

Run `python3 -B -m checks.uncertain_spends` for placeholders. For real test signatures pass the completed build directory.

```sh
python3 -B -m checks.uncertain_spends "$run"
```

The [runner](checks/uncertain_spends.py) uses a fresh key set and ledger for each of 81 two-message trials. It fixes the required action before selecting the outcome. In the 39 trials with one early response it signs once, probes all three completions with that receipt, and checks the same bytes in the selected witness. The two transactions have different signing messages. The [recorded output](results/uncertain-spends.txt) groups totals by next pair. `A.F`, `B.F` and `C.F` designate the starter. `one` lets the planner choose. The full run compares both transcripts.

## Recovery after issuance

`python3 -B -m checks.recovery` computes the [minimum F allocations](results/recovery.txt) for four fixed layouts. The [independent test](tests/test_recovery.py) prices complete witness pairs using hand-counted overhead and ordered signature lengths. It tries all 64 combinations of zero to three F uses per owner, both signing modes and every allowed order of one or two early votes. The 2,304 single and 4,608 ordered double openings include infeasible choices.

The test also matches the two prefixes on one leaf in 648 cases covering four layouts, 27 positive allocations and all six orders. It checks the reserve lower bounds and worst costs at the attaining allocations.

Run `python3 -B -m checks.recovery_spends` for offline placeholders. For public test signatures, pass the completed interpreter build directory.

```sh
python3 -B -m checks.recovery_spends "$run"
```

The [runner](checks/recovery_spends.py) creates a fresh ledger and key set per trial. The first 108 trials start with A.F. The other 72 start with A.F then B.F. It observes each next pair and one of three events. An exact retry after reopening the ledger returns the recorded bytes. A revision changes one output by a satoshi. An interruption raises an exception after the last reservation and before the test backend produces a response. The ledger is reopened without clearing that reservation.

In the [transcript](results/recovery-spends.txt), a dash marks one of 28 planner stops after the early reservations. The other 152 trials each complete two distinct messages, check their actual witnesses and retry without additional uses. The interpreter also checks 60 negative cases by applying each retained current witness to the one-satoshi revision. The full run compares both transcripts. See [the assumptions and hand calculations](RECOVERY.md).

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
