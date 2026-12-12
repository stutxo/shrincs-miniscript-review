# Keep SHRINCS signing separate from Miniscript path selection

[Overview](README.md) · [Proposed interface](DESIGN.md#plan-without-issuing-signatures) · [Harness](checks/branches.cpp) · [Recorded results](results/branches.txt) · [Reproduce](REPRODUCE.md#interpreter-and-callback-checks)

A wallet can explore several ways to spend an output. It needs to know which keys are available and what a signature would cost. Generating each candidate signature to answer those questions can consume scarce stateful slots.

**The design requirement is that exploring alternatives leaves every signing counter unchanged.** A separate operation should issue only the signatures authorized for this request. A PSBT participant can deliberately sign their part even when other participants have yet to sign.

## What was measured

The test uses the unmodified Tapscript Miniscript implementation in [Hashcover commit f546324](https://github.com/bitcoin-hashcover/bitcoin/tree/f546324fd461e0794273c7cbe0f2c5e1cf1195ce). The recording context accepts one-letter key labels, logs each `Sign` call and returns 64 dummy bytes for each available key. It records the labels that reach the final witness. It also checks that the expression passes Miniscript's sanity checks.

### A branch that cannot satisfy the transaction

```text
or_i(pk(A),and_v(v:older(144),pk(B)))
```

Alice can spend directly. Bob's branch requires a relative lock. The harness controls `CheckOlder(144)` as an input. In the [wallet adapter](https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/script/sign.cpp#L463-L465) that check delegates to the transaction sequence checker. This experiment does not simulate a coin aging on chain.

| Available keys | CheckOlder | Requested | Returned | Selected |
|---|---|---|---|---|
| A and B | False | A, B | A, B | A |
| B | False | A, B | B | No solution |
| B | True | A, B | B | B |

The first row isolates an unused response on an ineligible branch. In the second and third rows only the timelock result changes. The harness also removes the OR and tests `and_v(v:older(144),pk(B))` alone. It requests B in both cases, succeeding only when the condition is true.

### A threshold with more candidates than votes

For `multi_a(2,A,B,C)` the [satisfier](https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/script/miniscript.h#L1264-L1293) visits all three keys while constructing candidate stacks.

| Available keys | Requested | Returned | Selected |
|---|---|---|---|
| A, B and C | C, B, A | C, B, A | C, B |
| A and B | C, B, A | B, A | B, A |
| A | C, B, A | A | No solution |

If each key had four F slots and each successful response required a new F signature, the first row would leave three slots on every key. Issuing only the two selected signatures would preserve all four of A's slots. This is a **conditional example**. The order and tie-break are specific to the tested implementation.

A [separate harness](checks/callbacks.cpp) also checks grouping two alternative credentials per owner. For the three `or_d` pairs below, six calls produced two selected responses with all keys available.

```text
thresh(2,or_d(pk(A),pk(D)),a:or_d(pk(B),pk(E)),a:or_d(pk(C),pk(F)))
```

## What the results establish

[The existing adapter](https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/script/sign.cpp#L542-L560) can look up or create Schnorr signatures. The [cache](https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/script/sign.cpp#L393-L406) and [partial PSBT handling](https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/psbt.cpp#L368-L387) explain why each of these quantities matters separately.

- **Requested** records an invocation. The key may be unavailable.
- **Returned** records a successful response. A real adapter may return cached bytes.
- **Selected** records use in a complete witness. A response may also be useful to an intentionally incomplete PSBT.
- **Fresh issuance** consumes a new signing resource. The dummy callbacks perform zero real issuances.

[P2MR signing is unimplemented at this revision](https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/script/sign.cpp#L661-L665). The measurements establish how the current search behaves. They provide no evidence of live SHRINCS slot loss, one-time key reuse or a consensus failure.

## Why it matters for SHRINCS

Under the [state management guide](https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX/docs/state.md#store-then-sign), the signer commits its state advance before computing an FXMSS signature. Discarding the signature cannot safely recover the slot. An exhausted signer may need a 5,777-byte stateless signature in place of a stateful one as small as 548 bytes. If the policy restricts fallback, the chosen path can become unavailable.

## Tests for a future signer

These are proposed acceptance criteria for wallet integration. They go beyond the measurements above. The [test signer simulation](IMPLEMENTATION.md#test-issuance-separately) now exercises selection, retries, interrupted signing and changes between participants. It uses a separate synthetic builder. The actual P2MR wallet and PSBT work remains open.

1. Quoting candidates, estimating fees and abandoning an unsatisfiable search consume zero slots.
2. If only A is eligible in the timed example, a request for the immediate spend leaves B's counter unchanged.
3. An explicitly selected two-vote plan issues at most two new signatures. A cache hit for the exact request consumes no new slot.
4. A signer invited to contribute one authorized partial signature can do so without a complete quorum.
5. If the state, mode or fee estimate changes before issuance, the signer and planner recheck the approved request. Previously consumed slots stay consumed.
6. Distinguish a retrievable response from an unresolved reservation. Recheck which messages the signer will accept and which earlier responses must survive. The [recovery tests](RECOVERY.md) exercise a one-satoshi output revision and an interruption on the first or second request.

This is a wallet integration question. Relevant discussions include [Hashcover on Delving Bitcoin](https://delvingbitcoin.org/t/hashcover-safeguard-ecc-break-with-mimimal-change/3559) and the [SHRINCS wallet state guide](https://github.com/SHRINCS/shrincs-bip/blob/main/docs/state.md). The [design note](DESIGN.md) covers mode guards, distinct recovery keys, partial commitments and planning across inputs.
