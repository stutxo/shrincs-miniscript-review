# SHRINCS Miniscript review

Should Miniscript represent SHRINCS as one key or two? What happens to witness size and signing capacity if a co-signer changes paths?

**Recommendation** · Keep one 48-byte SHRINCS key per authority when either signing mode grants the same vote. Track the two modes separately during planning. Use a Script guard when a mode has a different spending condition, and independent keys when different people should control recovery.

[Implementation guide](IMPLEMENTATION.md) · [Test vectors](vectors/README.md) · [Design](DESIGN.md) · [Signing](SIGNING.md) · [Analysis](ANALYSIS.md) · [Hashcover review](REVIEW.md) · [Reproduction](REPRODUCE.md)

> **Research only.** The opcode and P2MR rules used here are drafts. The Miniscript extensions are proposed syntax. All signing fixtures are public test data. Do not fund these examples.

## [Start with the key and path comparison](COMPARISON.md)

The stateful (F) and stateless (L) modes of one key are alternatives. Only **one signature** goes into the witness per vote. The other public root costs 16 bytes. Separating the modes into two hypothetical 32-byte key leaves saves those 16 bytes but adds a 32-byte proof.

**The important distinction is whether an existing signature survives a change of plan.** In the [two-signer experiment](COMPARISON.md#can-bob-switch-after-alice-signs), Bob switches from F to L after Alice signs. In one leaf Alice's signature still works, even with independent keys for Bob's two modes. Switching leaves requires another Alice signature. With her final authorized F already spent, the sibling path becomes unavailable.

The [capacity calculation](COMPARISON.md#the-proposed-capacity-property) tracks the usable F prefix and L budget per vote and computes how many new messages a quorum can still sign. A verified cached signature can finish the same message even at zero remaining capacity.

## [What can change after the first signature?](PATHS.md)

In a 2-of-3 with independent primary and recovery keys, **the cheapest layout depends on what the first signer already knows**. If the pair is fixed, three pair leaves save 52 to 84 witness bytes over one six-key threshold leaf. If anyone may sign first and either partner must still be able to finish in either mode, the single threshold leaf wins in the tested catalog.

The [seven-tree experiment](results/path-spends.txt) also measures how much signing capacity it would take to prepare every alternative of the same transaction. In that stress test, raising the peak overhead budget from 246 to 247 bytes reduces the minimum F allowance from three uses per owner to two. A normal spend needs only the selected two votes.

## [How many spends can a nested policy support?](COMPOSITION.md)

Suppose a wallet needs two votes from Alice, Bob and a joint Carol-and-Dave vote. Give Alice and Bob one F use each, Carol and Dave two each, and everyone zero L uses. **The shortest first witness strands the remaining signers.** Paying 550 more bytes on the first spend preserves a second quorum. The [nested example](IMPLEMENTATION.md#analyze-a-nested-policy) computes the schedule and counts how many canonical choices remain after a particular signature.

With both modes available, one composite key per signer and separate primary and recovery keys selected inside the same leaf give 20 canonical patterns each. The selectors add 230 bytes per witness in this example. [Hashcover accepts 36 patterns per layout](results/nested.txt). The extra 16 contain a signature that the wallet can omit.

## [What if several leaves share a signing budget?](SHARED.md)

With one F and one L per signer, a 2-of-3 wallet can make three fresh spends if the tree allows the right pairs. In the [four-leaf experiment](results/shared-spends.txt), increasing total witness size by **four bytes** cuts the largest spend from 11,807 to 6,578 bytes. The [batch planner](IMPLEMENTATION.md#plan-several-fresh-messages) tracks shared counters, per-request limits and overlapping wallet allowances. It reports which first choices keep the whole batch feasible.

## [When will the wallet know who can sign next?](UNCERTAINTY.md)

The same three composite keys can sit in one threshold leaf or three pair leaves. If the next signer pair is known before the current spend, the pair leaves save 10 bytes across two spends in our example. If that information arrives **after one signature**, the pair leaves cost up to 5,187 bytes more. The [scenario planner](IMPLEMENTATION.md#plan-before-the-next-request-is-known) finds the initial commitments that keep every required future possible.

## [What if signing is interrupted or the transaction changes?](RECOVERY.md)

With one L allowed across two 2-of-3 spends, a one-satoshi output change can leave the wallet short of an F signature. Giving a spare to the right signer can preserve every next pair. Under the [test signer's retry rules](RECOVERY.md#the-experiment), covering a revision or interruption at either of two calls requires five F uses for Alice then Bob and six for any designated order. The [recovery planner](IMPLEMENTATION.md#check-recovery-before-signing) checks which earlier signatures must survive.

## Try the planner

From this repository, run the [2-of-3 example](examples/mixed.json) with Python 3.10 or newer. No dependencies, private keys or node are needed.

```sh
python3 -m reference examples/mixed.json
python3 -m checks.fresh_spends
python3 -m checks.paths
python3 -m checks.nested
python3 -m checks.shared_spends
python3 -m checks.uncertainty
python3 -m checks.recovery
python3 -m unittest discover -s tests
```

Alice offers one stateful signature (F), Bob offers a stateless signature (L), and Carol has no available slot. The planner returns `FL-` and a **6,488-byte** witness. Change Carol's `remaining` to 1 for a 1,259-byte `F-F` plan. Neither query signs or spends a slot.

The [compiler](reference/script.py) and [planner](reference/planner.py) cover a restricted set of single-leaf expressions. The offline comparisons use placeholders and temporary SQLite databases. The [full run](REPRODUCE.md#interpreter-and-callback-checks) replays 214 stored transactions, constructs 20 witnesses for the [key comparison](COMPARISON.md) and checks [88 threshold witnesses and a deliberately stale response](PATHS.md). The [node tests](REVIEW.md#block-acceptance-and-relay) found that nine example spends passed in Hashcover regtest blocks and failed mempool policy.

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
| What happens when an approved path changes? | [20 new witnesses](results/fresh-spends.txt) and [signer simulation](tests/test_simulator.py) |
| Do the full-key scripts execute as predicted? | [84 original cases](results/verification.txt) and [130 additional cases](results/recheck.txt) with 53 acceptances and 161 rejections overall |
| Which inputs can I give my own planner? | [12 portable scenarios](vectors/plans.json) with expected results, including stale signatures and fee limits |
| How many repeated quorums are feasible? | [Lean proof](checks/Capacity.lean) for fixed eligibility and [exhaustive checks](checks/planning.py) |
| What changes when a vote needs multiple signatures? | [Recursive rules](COMPOSITION.md), [7,329 budget comparisons](tests/test_composition.py) and [nested witness checks](checks/nested.py) |
| Which layouts keep a whole batch within budget? | [Tradeoff table](results/shared.txt), [8,640 schedule comparisons](tests/test_shared.py) and [30 fresh spends](results/shared-spends.txt) |
| Which signatures can be issued before the next request is known? | [Timing comparison](results/uncertainty.txt), [lower bounds](docs/uncertainty-bounds.md) and [162 test spends](results/uncertain-spends.txt) |
| Who needs spare signing capacity after a revision or interruption? | [Minimum allowances](results/recovery.txt), [6,912 opening comparisons](tests/test_recovery.py) and [recovery checks](results/recovery-spends.txt) |
| What if different inputs permit different signers or modes? | [Flow model and enumeration](checks/batch.py) with [proof and limitations](ANALYSIS.md#a-how-many-fresh-requests-can-finish) |
| What does a competing key layout cost? | [Tree search](checks/layout.py) and [original hand translations](docs/first-pass.md) |

This AI-assisted review studies policy design, signing capacity and witness construction. It leaves cryptographic assurance, durable signer integration, activation and relay policy outside the verified scope.
