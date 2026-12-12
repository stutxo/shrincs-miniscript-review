# SHRINCS Miniscript review

How should a Bitcoin wallet choose a witness when signing can spend a finite resource?

**Recommendation** · Keep one 48-byte SHRINCS key per authority when either signing mode grants the same vote. Track the two modes separately during planning. Use a Script guard when a mode has a different spending condition, and independent keys when different people should control recovery.

[Signing behavior](SIGNING.md) · [Proposed Miniscript design](DESIGN.md) · [Size and capacity derivations](ANALYSIS.md) · [Reproduce the results](REPRODUCE.md)

**[Follow-up review](REVIEW.md)** · Includes a smaller six-key script, a scheduling example where L first preserves a later F spend, and actual block and relay checks on Hashcover regtest.

> **Research only.** The opcode and P2MR rules used here are drafts. The Miniscript extensions are proposed syntax. All signing fixtures are public test data. Do not fund these examples.

## Why planning matters

A stateful FXMSS signature (F) consumes a one-time slot. A stateless fallback signature (L) needs no such slot, but adds 5,229 witness bytes relative to the shortest F signature.

Consider a policy that lets Alice spend now or Bob spend after a relative delay.

```text
or_i(pk(A),and_v(v:older(144),pk(B)))
```

When the test context reported that the transaction failed `older(144)`, the [existing Tapscript satisfier](https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/script/miniscript.h#L1246-L1274) still asked for both signatures. Only Alice's response reached the witness. A 2-of-3 threshold requested three responses and used two.

These tests recorded callbacks using dummy responses. [P2MR signing is unimplemented at the tested commit](https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/script/sign.cpp#L661-L665). The design risk arises if a future wallet issues a fresh stateful signature on every callback. **Exploring alternatives should consume zero slots.** Actual issuance should follow an explicit signing decision, including for partial PSBT contributions.

## What the numbers show

The table gives serialized P2MR input witnesses in bytes. F uses the shortest signature and L uses the draft stateless encoding. All rows use default sighash.

| 2-of-3 policy | Both F | One F, one L | Both L |
|---|---:|---:|---:|
| Three composite keys in one leaf | 1,259 | 6,488 | 11,717 |
| Six full keys with mode guards grouped by owner | 1,469 | 6,699 | 11,929 |
| Six full keys selected by signature length within each owner | 1,436 | 6,665 | 11,894 |
| Four balanced leaves with hypothetical 32-byte component keys | 1,275 | 6,504 | 11,733 |

The first three rows were exercised with the draft interpreter and confirmed in [regtest blocks](results/regtest.txt). The node rejected all nine from its mempool. The last row is a size model requiring independently specified verification schemes. Unbalanced trees can change which design wins. [The layout analysis](ANALYSIS.md#b-what-does-exposing-the-modes-cost) compares expected cost, worst-case cost, transaction rounding and correlated recovery.

**Choices across transactions can matter more than a few bytes per key.** In the [two-request example](DESIGN.md#why-cheapest-first-can-fail), spending the two cheapest stateful slots immediately forces a long signature next time. Planning both requests cuts the combined witnesses from 7,763 to 2,550 bytes.

## Check the evidence

Run the size and scheduling models with Bash and Python 3.10 or newer.

```sh
./reproduce.sh
```

The [full reproduction instructions](REPRODUCE.md) cover the pinned C++ build, reference signer, callback tests and Lean proof.

| Question | Evidence |
|---|---|
| Which signing requests survive witness selection? | [Eight branch and threshold cases](results/branches.txt) and [callback harness](checks/branches.cpp) |
| Do the full-key scripts execute as predicted? | [84 synthetic cases](results/verification.txt) with 39 expected successes and 45 expected rejections |
| How many repeated quorums are feasible? | [Lean proof](checks/Capacity.lean) for fixed eligibility and [exhaustive checks](checks/planning.py) |
| What if different inputs permit different signers or modes? | [Flow model and enumeration](checks/batch.py) with [proof and limitations](ANALYSIS.md#a-how-many-fresh-requests-can-finish) |
| What does a competing key layout cost? | [Tree search](checks/layout.py) and [original hand translations](docs/first-pass.md) |

This AI-assisted review studies policy design, signing capacity and witness construction. It leaves cryptographic assurance, durable signer integration, activation and relay policy outside the verified scope.
