# SHRINCS Miniscript, second design pass

**12 December 2026** · [Overview](README.md) · [Signing tests](SIGNING.md) · [Derivations](ANALYSIS.md) · [Test results](results/verification.txt) · [Reproduction](REPRODUCE.md) · [First pass](docs/first-pass.md)

The [follow-up review](REVIEW.md) gives a smaller six-key construction and reports the separate node tests. This document retains the original guarded construction for comparison.

**Recommendation.** Use one 48-byte SHRINCS public key per authority when either signing mode grants the same vote. Teach the planner that this check has two signed satisfactions with separate costs and budgets. Choose a mode guard for an enforceable delay or size constraint. Choose independent keys for different custodians or quorums. Keep verification, authorization and lifetime usage as separate questions.

The largest improvement over the first pass concerns **when to sign**. One 2-of-3 example saves 16 bytes today by choosing the cheapest pair, then spends 5,229 extra bytes on the next request. Planning both first saves **5,213 bytes** and preserves a second spend under a 1,300-byte witness limit. The difference between reasonable key layouts is typically much smaller in these examples.

This is a proposal for [SHRINCS v0.2.0][spec], [Hashcover's opcode draft][op] and the [P2MR draft][mr]. The syntax is proposed. **Do not fund these examples.** The opcode proposal reassigns [BIP 342 success opcodes][tap]. The tests explicitly enable draft rules in a development fork.

## 1. What the compiler should represent

Let H denote one composite key, F its stateful FXMSS mode and L its stateless SLH-DSA mode. H contains a 16-byte public seed and two 16-byte roots. The [signing and verification algorithms][binding] bind each mode to the other root. One signature satisfies one check. The other root costs 16 bytes compared with just one component.

| Proposed expression | Hand translation, omitting OP_ | Accepted signatures |
|---|---|---|
| `pk(shr(A))` | `<A> CHECKSHRINCS` | F or L |
| `pk_f(shr(A))` | `SIZE <5777> LESSTHAN VERIFY <A> CHECKSHRINCS` | F |
| `pk_l(shr(A))` | `SIZE 1 <5777> WITHIN NOT VERIFY <A> CHECKSHRINCS` | L |
| `v:pk(shr(A))` | `<A> CHECKSHRINCSVERIFY` | F or L, required |

Each of the first three consumes one item, succeeds with exactly 1 and allows the empty vector ε as its unique unsigned dissatisfaction. Invalid nonempty items abort. Keep the [BIP 379][ms] `pk` properties `B ondu s e` and the ordinary non-malleability analysis subject to its assumptions. The last row has type V with no dissatisfaction. The guards compare lengths including any sighash byte. They work because valid F is at most 4,620 bytes with suffix and valid L is 5,777 or 5,778. Pin the encoding version. Require a matching verifier for each `K` expression and restrict the initial implementation to known direct public keys.

**Never substitute a 32-byte key into this SHRINCS opcode.** The [draft][op] reserves other nonzero lengths for future key types. The 32-byte split model below assumes independently specified component schemes with new verification domains, one-byte opcodes and the same signature lengths. It is a size comparison. A production split design would need its own security argument. All executed SHRINCS checks used full 48-byte keys.

### Thresholds count principals

For Alice signing with F, Bob signing with L, and Carol abstaining, use `multi_a(2,shr(A),shr(B),shr(C))`. Arguments below run from bottom to top.

```text
<A> CHECKSHRINCS <B> CHECKSHRINCSADD <C> CHECKSHRINCSADD 2 NUMEQUAL
arguments     [ε, sigL_B, sigF_A]
fresh uses    {A.F = 1, B.L = 1}     if neither signature is cached
```

For distinct material under each owner, group the two checks before counting votes. Six independent full keys with guards give an executable comparison.

```text
P_i = or_d(pk_f(shr(F_i)),pk_l(shr(L_i)))
thresh(2,P_A,a:P_B,a:P_C)

P_i expands to
    SIZE <5777> LESSTHAN VERIFY <F_i> CHECKSHRINCS
    IFDUP NOTIF
        SIZE 1 <5777> WITHIN NOT VERIFY <L_i> CHECKSHRINCS
    ENDIF

arguments     [ε, ε, sigL_B, ε, sigF_A]
```

Using six ungrouped keys for 2-of-3 could count two credentials belonging to the same person. An `or_i` inside each threshold child also has two unsigned ways to return false and lacks the required `e` property. The ordinary Tapscript analog with `or_d` passed the pinned Miniscript sanity check. The `or_i` analog did not. The `a:` wrapper protects the accumulated count while a child consumes its arguments.

Keep the **principal** that gets one vote distinct from the **pool** that consumes a slot. Link aliases of the same signing material across leaves, descriptors, UTXOs and off-chain uses. Public keys alone cannot establish independent custody. A restored signer without a trusted counter loses F availability. Loss of the secret itself can remove both modes.

For genuinely independent recovery custody, give R separate key material. For example, use sibling leaves `pk_f(shr(A))` and `and_v(v:pk(shr(R)),older(144))` when either R mode is acceptable after the delay. The latter expands to `<R> CHECKSHRINCSVERIFY <144> CHECKSEQUENCEVERIFY`. The [reference signer][secret] uses shared secret seed material for both modes of one H key. A mode restriction alone cannot separate those custodians.

## 2. Wire cost and the cost of changing course

All entries are whole serialized input witness bytes. Use shortest F (548 bytes), L (5,777 bytes), default sighash and no annex. The script tree has no unrelated leaves. Each signature has a three-byte length prefix. Each ε costs one byte. [P2MR][mr] contributes a control block of `1 + 32m` bytes at script depth m, plus its length prefix.

| 2-of-3 construction | Script bytes | Depth | FF | FL or LF | LL |
|---|---:|---:|---:|---:|---:|
| H checks in one `multi_a` | 152 | 0 | 1,259 | 6,488 | 11,717 |
| Three guarded `or_d` pairs using six full keys | 359 | 0 | 1,469 | 6,699 | 11,929 |
| Hypothetical 32-byte `or_d` pairs | 221 | 0 | 1,329 | 6,559 | 11,789 |
| Hypothetical `FFF, LLL` leaves | 104 | 1 | 1,243 | unavailable | 11,701 |
| Hypothetical `FFF, FLL, LFL, LLF` leaves | 104 | 2 | 1,275 | 6,504 | 11,733 |

The first two rows were executed, including all 27 choices of absent, F or L per owner for each construction. Both accepted the same 12 choices. In the last two rows each letter selects an owner-specific mode, in A,B,C order. Only the final row covers every mixed pair among those two layouts. In the guarded row the 359-byte script crosses the 253-byte CompactSize boundary. For FL its witness is `1 + 3 + 551 + 5,780 + 362 + 2 = 6,699`.

For a **single signer**, H needs **605 / 5,834** bytes. Two hypothetical component leaves need **621 / 5,850**. Each saves 16 key bytes and adds a 32-byte sibling hash. Actually switching from the shortest F to L adds **5,229** bytes. In a 2-of-3 transaction with one input and one 34-byte output script, the H row gives 410, 1,717 and 3,024 vB respectively under [BIP 141][weight]. A fallback can materially lower the feerate at fixed fee.

### There is no single winning layout

The layout search optimized two restricted catalogs of two-key and three-key leaves, including unequal depths and preserving all 12 plans. [The derivation](ANALYSIS.md#b-what-does-exposing-the-modes-cost) specifies the search and the continuous break-even calculation. Negative differences favor separate 32-byte keys.

| Workload or objective | Best split minus best composite |
|---|---:|
| Minimum worst overhead excluding signature items | +16 bytes |
| Minimum worst complete witness | −21 bytes |
| Independent L probability 1% per selected owner | −19.202 bytes on average |
| Independent L probability 20% | +3.200 bytes on average |
| Both selected owners use L together 20% of the time | −10.600 bytes on average |

With uniform signer pairs and independent L probability between 0 and 50%, the split family wins below **16.33%** on expected bytes. The break-even drops to **14.58%** on expected transaction vbytes in the one-input model. These are sensitivity results for the stated families and signature lengths. A different workload or envelope can move them. Use worst permitted sizes for fee safety.

### Test recovery after the first signature

Ask two separate questions. Can every intended pair and mode combination sign from scratch? After Alice has signed, can Bob switch from F to L without requesting another Alice signature?

- With one H leaf and a fixed signing message, the answer to both is yes. An inline guarded pair also permits the switch if the new branch's constraints already hold.
- Four mode-specific leaves preserve every initial choice. Each leaf fixes Bob's mode. Changing leaves changes the [signed leaf hash][sighash]. In the test the stripped transaction and spent output were identical. Alice's existing signature failed on the sibling leaf and a new one succeeded. The old F slot remains spent.
- An inline delay also constrains the **transaction**. In `A VERIFY` followed by the fragment below for B, sequence `0xfffffffd` allowed F and failed L. Switching to 144 required Alice to sign again. With sequence 144 already set, the same Alice signature worked with either B mode. [BIP 68][rel] then delays that input even on F. [CSV][csv] checks the transaction fields. Chain age was outside the script test.

```text
SIZE <5777> GREATERTHANOREQUAL IF
    <144> CHECKSEQUENCEVERIFY DROP
ENDIF
<B> CHECKSHRINCS
```

A wallet that wants both a genuinely immediate F transaction and delayed L recovery should plan the two signing messages explicitly. A guard cannot establish that state was lost or that the F tree is exhausted.

## 3. The property to track

Attach a static capacity profile to the **signing material**, and a consumption vector to each **satisfaction plan**. Keep mutable state inside the authoritative signer. Script cannot count previous off-chain signatures. A possible planner representation for one fresh check is

```text
sat(pk(shr(A)))  = { (A, F, next_F_bytes, {A.F:1}), (A, L, L_bytes, {A.L:1}) }
dsat(pk(shr(A))) = { (ε, {}) }
```

A mode guard removes one signed alternative. Separate component keys start with one alternative each. Keep the alternatives intact through OR. Taking the minimum of each pool independently would report zero uses for both, even though spending requires a signature.

| Quantity | Example and purpose |
|---|---|
| Lifetime capacity | UXMSS(3) and BXMSS(2) each supply four F slots. The [L security budget][lbudget] is 2⁴⁰ issuances per key. Apply any lower operational limits. |
| Trusted remaining capacity | Each pool supplies a conservative available budget. Treat uncertain F state as zero. L has no one-time counter and still needs a defensible usage bound. |
| Next eligible sizes | UXMSS(3) uses 548, 564, 580, 580 bytes. BXMSS(2) uses 564 throughout. Account for the hash type. |
| Per-plan fresh requests | A valid cached signature for the exact request has zero new uses. A distinct message may need another slot even if neither transaction confirms. |
| Witness and execution | Count every item, validation charge, lock and stack effect. The opcode charges 75 for a nonempty F check and 750 for L, independent of issuance budgets. |

In the examples each nonempty check consumes a distinct argument. With u F checks and v L checks, the signature items alone occupy at least `551u + 5780v` bytes. This covers the [validation charge][op] `75u + 750v` inside the `50 + witness bytes` allowance. Recheck that argument for scripts that duplicate an item. A valid per-input execution budget still leaves the full transaction weight and relay limits to check.

In the [slot schedule][selection] the F length can increase. With a 564-byte element cap, the interpreter accepted only the first **two** UXMSS(3) slots and **all four** BXMSS(2) slots at default sighash. A BXMSS(2) signature with an explicit hash type was 565 bytes and failed. Exhausted reference keys produced L, also rejected by the cap. Report the usable prefix for the requested constraints. For a single UXMSS(3) leaf, witness caps of 605 then 621 work. Reversing them fails for the next two F slots.

### Plan without issuing signatures

[The pinned satisfier][satisfy] considers candidates before selecting a witness. [The existing Tapscript signing adapter][adapter] can create a signature during that callback. The [instrumented run](checks/callbacks.cpp) uses dummy Schnorr responses. It counts requests and makes no claim about live SHRINCS wallet behavior.

| Existing Tapscript analog | Sign callbacks | Signatures in selected witness |
|---|---:|---:|
| 2-of-3, all available | 3 | 2 |
| 2-of-3, only A available | 3 | no solution |
| `or_d`, both available | 2 | 1 |
| 2-of-3 grouped `or_d` pairs | 6 | 2 |

The [branch checks](SIGNING.md) also record a request for a signature on a branch where the transaction fails a relative lock condition. If the callback consumed a fresh slot, exploring candidates could spend scarce signing capacity even on failure. Use the following interface contract.

1. **Quote** modes, conservative availability, eligible lengths and opaque freshness tokens without signing. Keep the [state counter][state] private to the signer.
2. **Plan** the whole request set. Retain correlated alternatives for OR, sum compatible uses for AND, and count one success per chosen threshold child. Include locks, empty items, fee ceilings and already signed leaves. Authorize the message, chosen modes and cost limits before issuance.
3. **Reserve and issue** only selected requests. Serialize access at the signer. Recheck each quote under exclusive access. Durably advance the rollback-resistant F state or mark exhaustion before producing a signature. A crash or uncertain result consumes the reserved slot. A stale plan, mode change or fee change requires re-evaluation. No automatic rollback across devices is assumed.
4. **Assemble and verify** against the actual message and declared plan. Cache exact responses for retried requests. Reprice the entire transaction if any input changes. [The existing size calculations][sizes] assume Schnorr-sized elements. Compute bounds from each verifier and actual plan, including CompactSize, and check the final transaction separately.

### Why cheapest-first can fail

For two fresh 2-of-3 requests, A has four 564-byte F slots. B and C each have one 548-byte F remaining plus L. With the composite leaf the fixed overhead including both signature length prefixes is 163 bytes.

| Strategy | First request | Second request | Total |
|---|---:|---:|---:|
| Cheapest immediately | B+C, 1,259 | A and one L, 6,504 | 7,763 |
| Plan both | A+B, 1,275 | A+C, 1,275 | 2,550 |

For r identical fresh k-of-n requests with independent remaining counts `f_i,l_i`, any choice of quorum, and no further constraints, a complete schedule exists exactly when `Σ min(r,f_i+l_i) ≥ rk`. When feasible, the minimum L count is `max(0,rk − Σ min(r,f_i))`. [Lean proof](checks/Capacity.lean) · [Payload optimizer](checks/planning.py)

When eligibility varies by input, [the batch planner](checks/batch.py) shares one unit of capacity between an owner's F and L choices for that input. It first maximizes F assignments and then admits L while allowing earlier assignments to move. [The cut argument](ANALYSIS.md#a-how-many-fresh-requests-can-finish) explains why this minimizes L and when a whole subset of requests can be short. Coupled leaves, uncertain state or order-dependent size restrictions need additional planning. When limits change, [the capped solver](checks/capped.py) tests both strict ordering and voluntary early L with trusted F state.

## 4. Confidence and limits

The [transcript](results/verification.txt) records **84** synthetic script checks against the unmodified draft interpreter, **39** expected successes and **45** expected rejections. It includes error reasons, sizes and a deterministic fixture digest. The budget models matched 171,612 homogeneous cases, 7,680 payload cases and 87,944 varying-eligibility cases. [Reproduction details](REPRODUCE.md) distinguish execution, enumeration and proof.

The signed and dissatisfaction properties concern [Miniscript's threat model][mal]. A valid signature in either mode authorizes H. Security depends on both modes and correct handling of F state. An authorized signer can choose a larger mode unless Script restricts it. The [security draft, Definition 4.15][proof], addresses fresh-message forgery. It does not establish uniqueness on an already signed message. Recovery by L cannot undo previous state reuse.

The [reference implementation](IMPLEMENTATION.md) now compiles a subset of these expressions and plans a single leaf without signing. The [test vectors](vectors/README.md) separate wire verification from planner decisions. The [follow-up comparison](COMPARISON.md) measures fresh issuance and co-signer reuse with a test simulator. Open work includes cryptographic assurance, independent component specifications, deployment, relay policy and durable hardware-backed state.

[spec]: https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX.md#overview
[op]: https://github.com/bitcoin-hashcover/bips/blob/a38ff544a5ccfe96fea45fcbaf6b53d0b0e5ddbd/bip-checkshrincs.md#specification
[mr]: https://bips.dev/360/
[tap]: https://bips.dev/342/#specification
[binding]: https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX.md?plain=1#L3207-L3340
[secret]: https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX/impl/shrincs.py#L1835-L1865
[selection]: https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX.md?plain=1#L3111-L3136
[lbudget]: https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX.md?plain=1#L184-L202
[state]: https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX.md#on-managing-state
[ms]: https://bips.dev/379/#specification
[mal]: https://bips.dev/379/#malleability-1
[weight]: https://bips.dev/141/#specification
[sighash]: https://bips.dev/342/#common-signature-message-extension
[csv]: https://bips.dev/112/
[rel]: https://bips.dev/68/
[satisfy]: https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/script/miniscript.h#L1264-L1293
[adapter]: https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/script/sign.cpp#L542-L560
[sizes]: https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/script/miniscript.h#L271-L294
[proof]: https://github.com/SHRINCS/Security-Analysis/blob/1507370cb408d53e527c4411de88079adf7f2972/SHRINCS-Security-Analysis.pdf
