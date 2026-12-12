# Review of SHRINCS Miniscript and Hashcover

Reviewed [ca5e530](https://github.com/stutxo/shrincs-miniscript-review/tree/ca5e53021d528573d3a729909b390e9081c11a6d) on 12 December 2026. [Additional checks](results/recheck.txt) · [Node results](results/regtest.txt) · [Reproduction](#reproduce-the-review)

**The primary recommendation holds.** For a single authority with identical permissions in both modes, use a composite key, keep separate F and L budgets and make candidate selection side-effect free. For a fixed transaction and leaf, a co-signer can switch modes without changing the signing message. If different people should hold the immediate and recovery credentials, use independent keys. A length guard alone cannot separate people who hold the same seed.

Two improvements emerged. A planner with changing per-request limits must allow explicitly authorized L before F exhaustion when the signer supports it. For independent, mode-specific keys, the six-key comparison can save 33 to 35 witness bytes using one signature slot per person.

## What Hashcover actually implements

[Hashcover's draft](https://github.com/bitcoin-hashcover/bips/blob/a38ff544a5ccfe96fea45fcbaf6b53d0b0e5ddbd/bip-checkshrincs.md#reference-implementation) names the same [C++ revision](https://github.com/bitcoin-hashcover/bitcoin/tree/f546324fd461e0794273c7cbe0f2c5e1cf1195ce) used in the review.

| Layer | Implementation and test |
|---|---|
| Keys and signatures | The original fixtures use the [SHRINCS v0.2.0 Python reference](https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX/impl/shrincs.py). Repeating them with [Hashcover's test-only Python signer](https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/test/functional/test_framework/crypto/shrincs.py#L1-L24) gave the same serialized fixture digest and verdicts. The two copies share a common origin. |
| Verification | Hashcover has a [C++ verifier](https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/crypto/shrincs.h#L12-L34) and [Script checks](https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/script/interpreter.cpp#L1155-L1197). All 84 original cases matched, including 45 intentional rejections. |
| Wallet | [P2MR signing returns false](https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/script/sign.cpp#L661-L665). The [callback tests](SIGNING.md) instrument ordinary Tapscript with dummy responses. A callback may also find a cached item or return a deliberately requested partial signature. No real counter consumption was measured in that experiment. |
| Node | Both upstream functional tests passed. Additional one-node regtest cases used Python test signatures, actual confirmed outputs and block submission to a locally built daemon. The wallet component was disabled. |

## One correction to the planning model

The original [ordered helper](checks/planning.py) consumes a fixed prefix per owner. That is valid for its original checks and for minimizing total payload without per-request caps. It is incomplete as a general planner with changing caps.

Consider a 48-byte key with one remaining 548-byte F and permission to issue one 5,777-byte L. The fixed single-input witness overhead is 57 bytes. A signer with **trusted, retained F state** can explicitly choose L by passing `None` to the [reference signing function](https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX.md?plain=1#L3144-L3160).

| Order | Request 1, cap 5,834 | Request 2, cap 605 | Outcome |
|---|---|---|---|
| Always F first | F uses 605 | L needs 5,834 | Second request fails the cap |
| Allow early L | L uses 5,834 | F uses 605 | Both fit |

This was confirmed on regtest after using the first F slot of a two-slot key. The signer fixture's next F index stayed at 1 across the L spend and advanced to 2 on the final F spend. The limits are wallet constraints checked by the test. The node verifies the resulting transactions. Loss of trustworthy state still disables F under the [state rules](https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX.md#on-managing-state).

[The small solver](checks/capped.py) tracks an ordered F sequence and an independent L count. It supports forced-prefix and voluntary-L policies, fixed eligibility, default sighash and a per-round raw payload limit. It matched 6,272 small cases. Use this as a test oracle. Large policies with shared resources, pre-signed branches or changing quorum eligibility require their own constraints. The homogeneous Lean results are unchanged.

## A smaller hand translation for six full keys

For each owner i, let `P_i` be a 48-byte composite key restricted here to F, and `R_i` an independent 48-byte key restricted here to L. Use one proposed terminal `X_i` per vote.

```text
X_i = SIZE <5777> LESSTHAN IF <P_i> ELSE <R_i> ENDIF CHECKSHRINCS

thresh(2,X_A,s:X_B,s:X_C)
[X_A] SWAP [X_B] ADD SWAP [X_C] ADD 2 EQUAL
```

The selector is computed from the signature itself. An empty item chooses P and the check returns false. A valid F including any hash-type byte is shorter than 5,777 bytes. L is at least 5,777 bytes. The check enforces the actual signature format and selected key. The construction relies on the draft's disjoint lengths, distinct valid keys and the same verifier for each branch. It needs no new opcode. Adding the terminal to a real Miniscript implementation would require typing, decoding and satisfaction support.

Each child consumes exactly one item so the [BIP 379 swap wrapper](https://bips.dev/379/#specification) can protect the running sum. Each child costs 107 script bytes. The whole script is `3 × 107 + 2 × 2 + 2 = 327` bytes. For mixed F and L with C absent the arguments are `[ε, sigL_B, sigF_A]`. The serialized witness is `1 + 1 + 551 + 5,780 + 330 + 2 = 6,665` bytes.

| 2-of-3 policy | Script bytes | FF witness | FL witness | LL witness |
|---|---:|---:|---:|---:|
| Three composite keys | 152 | 1,259 | 6,488 | 11,717 |
| Six keys with guarded `or_d` pairs | 359 | 1,469 | 6,699 | 11,929 |
| Six keys selected by signature length | 327 | 1,436 | 6,665 | 11,894 |

[The interpreter test](checks/mode_select.py) tries 5³ choices across owners. Each can abstain, supply either intended signature, or supply either mode under the opposite key. The 12 correct two-vote combinations succeeded. The other 113 failed. Five additional single-owner cases covered empty and explicit hash-type encodings. This is an improvement over the earlier guarded construction. It does not establish global minimality.

## Block acceptance and relay

All nine spends in the table above were accepted in regtest blocks. All nine returned `bad-witness-nonstandard` from the same node's mempool policy check. The [opcode draft](https://github.com/bitcoin-hashcover/bips/blob/a38ff544a5ccfe96fea45fcbaf6b53d0b0e5ddbd/bip-checkshrincs.md) documents the 80-byte relay item limit. These are draft regtest results. Do not fund these examples on Bitcoin.

For the conditional-delay fragment, a stateful spend with the sequence disable bit set succeeded at age 1. For sequence 144, both F and L transactions were rejected one block early and the same transactions were accepted at age 144. A [BIP 68](https://bips.dev/68/) relative lock applies even when a branch skips [CSV](https://bips.dev/112/). A mode switch can keep the signing message fixed only when the required transaction fields already permit it.

## Independent size check

[The second calculation](checks/layout_check.py) enumerates the leaf assigned to each of the twelve plans. Each has two choices for composite keys or three for split keys. That gives 4,096 and 531,441 assignments. For each assignment the peak bound is feasible exactly when the largest permissible code lengths satisfy Kraft's inequality. For expected size, Huffman merging gives a lower bound if the extra length bytes at control depth eight are omitted. The actual candidate trees attain the bounds at shallow depths. This reproduces the published peaks, probability envelopes and correlated example for the [two restricted catalogs](ANALYSIS.md#b-what-does-exposing-the-modes-cost).

The 16.33% witness and 14.58% vbyte crossings still assume uniform pairs, independent mode selection, specific signature lengths and **hypothetical 32-byte component schemes**. Neither forecast represents measured wallet usage.

## Reproduce the review

From the root, run `./recheck.sh` for the extra mathematical checks. For the extra signature tests, finish [the full reproduction](REPRODUCE.md#interpreter-and-callback-checks) first. Set `run` to the printed temporary build directory, which contains `bitcoin/`, `shrincs.py`, `check_tx` and `verification.txt`. The following commands use Bash and the same dependencies as that build.

```sh
./recheck.sh "$run" | diff -u results/recheck.txt -
```

The optional regtest requires permission to start a local node on loopback. From the repository root, with `run` set as above, use a separate daemon build directory.

```sh
cmake -S "$run/bitcoin" -B "$run/node" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_CXX_FLAGS_RELEASE="-O1 -DNDEBUG" -DBUILD_DAEMON=ON -DBUILD_GUI=OFF \
  -DBUILD_CLI=OFF -DBUILD_TESTS=OFF -DBUILD_TX=OFF -DBUILD_UTIL=OFF \
  -DENABLE_IPC=OFF -DENABLE_WALLET=OFF -DWITH_ZMQ=OFF \
  -DWITH_EMBEDDED_ASMAP=OFF -DBUILD_KERNEL_LIB=OFF
cmake --build "$run/node" --target bitcoind --parallel 4
functional="$run/bitcoin/test/functional"
cfg="$run/node/test/config.ini"
python3 -B "$functional/feature_p2mr.py" --configfile="$cfg" --randomseed=2026
python3 -B "$functional/feature_checkshrincs.py" --configfile="$cfg" --randomseed=2026
PYTHONPATH="$run:$functional" python3 -B checks/regtest_review.py --configfile="$cfg" --randomseed=2026
```

The [node summary](results/regtest.txt) omits clock times and temporary paths. Regtest fixtures use new, disposable public test labels per run. The measured sizes, acceptance decisions and ages are the reproducible outputs.
