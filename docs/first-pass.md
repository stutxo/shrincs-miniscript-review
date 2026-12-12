# SHRINCS in Miniscript, first pass

For the current recommendation and results with the draft interpreter, see the [second pass](../DESIGN.md) and [signing tests](../SIGNING.md).

**Design proposal · 12 December 2026**

Keep **one public key per signer** when both modes grant the same authority. Give its Miniscript satisfaction two alternatives and charge each to a separate signing budget. Expose a mode to Script when it affects a spending condition. Use independent keys when custody or the required quorum differs.

The important size difference is between *having* the stateless option and *using* it. A composite key adds 16 bytes to a hypothetical single-component key. Exercising the stateless option adds **5,229 witness bytes** relative to the shortest stateful signature. The two signatures are never required together for one check.

This is a design exercise. [SHRINCS v0.2.0][spec] specifies cryptography. For concrete byte counts I use [Hashcover's draft OP_CHECKSHRINCS][op] at `a38ff54` and the [BIP 360 v0.13.0][mr] Pay-to-Merkle-Root (P2MR) envelope. The Miniscript syntax below is proposed. **Do not fund these examples on Bitcoin today.** [BIP 342][tap] currently gives the proposed opcode numbers unconditional success semantics. Current relay limits also exclude signatures this large.

## 1. One signer, two ways to satisfy a check

Write `shr(A)` for a typed descriptor key, `F` for stateful FXMSS and `L` for stateless SLH-DSA with the draft's custom parameters. The 48-byte key contains three 16-byte fields, `pk_seed || sl_root || sf_root`. A signature's first byte identifies its mode. The F signing message includes the L root, and vice versa. [The verifier][verify] therefore needs both roots even though it verifies only one signature.

Extend [BIP 379][ms] with a key family on type `K`. A bare `pk_k(shr(A))` has type `K[SHRINCS]` and pushes A. The `c:` wrapper picks the matching check. Require all possible outputs of a single `K` expression to agree on their verifier. Otherwise branch around complete checks. Initially support direct public keys only. Reject unrecognized encodings, wrong lengths and mismatched opcodes. In particular, a 48-byte key with ordinary `CHECKSIG` does not verify SHRINCS.

| Proposed expression | Translation, omitting OP_ | Type | Satisfaction | Canonical dissatisfaction |
|---|---|---|---|---|
| `pk(shr(A))` | `<A> CHECKSHRINCS` | B, ondu, s e | `[F_A]` or `[L_A]` | `[ε]` |
| `v:pk(shr(A))` | `<A> CHECKSHRINCSVERIFY` | V, on, s f | same | none |
| `multi_a(k,shr(A),…,shr(N))` | first check, then `CHECKSHRINCSADD` per further key, `<k> NUMEQUAL` | B, du, s e | exactly k nonempty slots | n empty slots |

Here `ε` is a zero-length vector. For `pk`, an empty signature yields false, an invalid nonempty signature aborts and a valid one yields exactly 1. The usual signed property `s` and the unique unconditional dissatisfaction required for `e` survive. A second **signed** satisfaction adds no unsigned selector and no extra dissatisfaction. Section 6 states the limits of these guarantees.

### The competing design

Give `fx(F_A)` and `sl(L_A)` their own key types, each with a 16-byte public seed and a 16-byte root. For this comparison assume independent key generation, distinct verification domains, one-byte check/verify/add opcodes per family and the same signature lengths as above. These are hypothetical schemes. The draft does not accept a 32-byte key as a defined SHRINCS key. The component design needs its own message binding, specification and security review. If a dedicated L format removes the redundant `0xff` indicator, subtract one byte per L signature from the split rows.

There is a third option. Keep the full 48-byte key and restrict which mode can satisfy a particular check in Script. This retains the draft's binding and can express a mode-dependent delay without separate cryptographic key types (section 4).

## 2. What goes on the wire

Let `d` be the depth of the **used FXMSS leaf**, independent of the **script leaf depth** `m` in the P2MR tree. The [signature format][verify] and [leaf selection][select] give the following byte counts.

```text
F(d) = 531 + ceil(min(d,64)/8) + 16d     1 ≤ d ≤ 255
L    = 5777
```

| Key profile | Total F slots | F signature sizes in use order |
|---|---:|---|
| Unbalanced UXMSS(D), 1 ≤ D ≤ 255 | D + 1 | `d = min(i + 1, D)` for zero-based counter i |
| Balanced BXMSS(D), 1 ≤ D ≤ 64 | 2^D | `d = D` throughout |
| UXMSS(3) | 4 | 548, 564, 580, 580 |
| BXMSS(2) | 4 | 564, 564, 564, 564 |

So even a trustworthy count of four slots cannot determine the next signature size. The public key does not encode the schedule. A signer may support fewer slots than the tree supplies. The [stateless security budget][budget] is 2^40 signatures per key. Its limit concerns the security analysis, with no one-time index to advance.

**Counting convention.** Tables give one whole serialized input witness in bytes, equal to its weight contribution in WU. They exclude the base input, transaction overhead and outputs. Assume default sighash, no annex, no unrelated leaves, and depth one for each F signature unless stated. Explicit nondefault sighash adds one byte per affected signature. All P2MR scriptPubKeys here are 34 bytes. Each selected leaf reveals its entire script, including any untaken inline branch. Other leaves contribute sibling hashes.

```text
item(x) = CompactSizeLength(x) + x
W = CompactSizeLength(number of arguments + 2)
    + sum(item(argument length)) + item(script bytes) + item(1 + 32m)
```

[Witness serialization and weight][segwit] give 3 length bytes per signature and 1 byte for an empty slot. A one-byte true selector costs 2 bytes. The control block length prefix expands by 2 bytes between m = 7 and 8. The same boundary applies to scripts reaching 253 bytes.

### One signer

| Policy | Selected script bytes F / L | m | F witness | L witness |
|---|---:|---:|---:|---:|
| One SHRINCS check | 50 / 50 | 0 | **605** | **5,834** |
| Single component in isolation, two different policies | 34 / 34 | 0 | 589 | 5,818 |
| Independent keys in `or_i` | 71 / 71 | 0 | 628 | 5,856 |
| Independent keys in `or_d` | 71 / 71 | 0 | 626 | 5,856 |
| Independent keys in sibling leaves | 34 / 34 | 1 | 621 | 5,850 |
| Full SHRINCS key with mode guards in sibling leaves | 56 / 58 | 1 | 643 | 5,874 |

For the composite, `1 + (3 + 548) + (1 + 50) + (1 + 1) = 605`. At maximum F depth this becomes 4,676 bytes. Without knowing the mode, budget 5,834 bytes, or 5,835 allowing an explicit hash type. In the independent sibling case the 32-byte Merkle sibling outweighs the 16-byte key saving. With an existing surrounding tree, compare actual depths. At equal depth the smaller selected key saves 16 bytes.

For `P_A = or_d(pk(fx(F_A)),pk(sl(L_A)))`, write `CHECKF` and `CHECKL` for the hypothetical opcodes. The hand translation gives the first check priority.

```text
<F_A> CHECKF IFDUP NOTIF <L_A> CHECKL ENDIF
F witness arguments     [sigF_A]
L witness arguments     [sigL_A, ε]
dissatisfaction         [ε, ε]
```

Witness arguments run from bottom to top. The rightmost item is consumed first. `or_i` instead emits `IF <F_A> CHECKF ELSE <L_A> CHECKL ENDIF` and needs `[sigF_A, 01]` or `[sigL_A, ε]`. Both forms work as signed standalone alternatives. Under a threshold, `or_i` has two freely selectable empty-signature dissatisfactions and lacks `e`. Use `or_d` there.

## 3. Thresholds count people

Here is a hand translation of `multi_a(2,shr(A),shr(B),shr(C))`. Alice signs statefully, Bob has restored from backup and Carol abstains.

```text
<A> CHECKSHRINCS <B> CHECKSHRINCSADD <C> CHECKSHRINCSADD 2 NUMEQUAL
arguments      [ε, sigL_B, sigF_A]
new uses       {F_A = 1, L_B = 1}
witness        1 + 1 + 5780 + 551 + 153 + 2 = 6488 bytes
```

Each signer has one slot. In a split design, a flat 2-of-6 counts keys and would let one owner provide two votes. Group alternatives per owner with `thresh(2,P_A,a:P_B,a:P_C)`. The `a:` wrappers move the running sum to the altstack because a pair can consume one or two items. For the same signers the arguments become `[ε, ε, sigL_B, ε, sigF_A]`.

```text
[P_A]
TOALTSTACK [P_B] FROMALTSTACK ADD
TOALTSTACK [P_C] FROMALTSTACK ADD
2 EQUAL
```

| 2-of-3 construction | Script bytes | m | FF | FL or LF | LL | Signer/mode choices |
|---|---:|---:|---:|---:|---:|---:|
| One composite `multi_a` | 152 | 0 | **1,259** | **6,488** | **11,717** | 12 |
| Three split `or_d` pairs in `thresh` | 221 | 0 | 1,329 | 6,559 | 11,789 | 12 |
| Two separate leaves `FFF, LLL` | 104 | 1 | 1,243 | unavailable | 11,701 | 6 |
| Four separate leaves `FFF, FLL, LFL, LLF` | 104 | 2 | 1,275 | 6,504 | 11,733 | 12 |

Each three-letter string assigns one independent key per person in A,B,C order to a `multi_a(2,…)` leaf. The split verifier is chosen per slot. There are three signer pairs and four mode assignments per pair. The four-leaf construction covers all twelve because choosing any two letters uniquely determines the third by even parity of L. Four is minimal **for this family of leaves**, since a fixed pair needs four assignments. This is a small covering array. A compiler need not expand every expression into all 2^n leaves.

The two-leaf design saves 16 bytes for FF or LL. If only A and B are available and B needs L, it costs **5,213 bytes more** than the composite mixed spend when A can also use L. If A can use only F, the same pair cannot spend. More generally a uniform split leaf changes size by `32 − 16n` relative to one composite n-key leaf, plus any changes to CompactSize prefixes, assuming equal signature lengths and one extra Merkle level.

For a composite k-of-n with at least k available signers, each able to use L, let h of them also have F available. The minimum number of L signatures is `max(0, k − h)`. In one round with independent keys the cheapest plan just takes the k smallest eligible per-signer contributions. In the worst case all k signers use L. The argument bytes alone then total `5780k + (n − k)` at default sighash. No enumeration of mode combinations is necessary for these bounds.

**Coordination matters.** [The signature message][digest] commits to the selected script leaf. If Alice signs `FFF` and Bob then needs L, moving to `FLL` requires Alice to sign again. Her first F slot remains spent. With the composite leaf Bob can change mode without invalidating Alice's signature if the transaction and signing context stay fixed. A fee change to signed outputs would require new signatures in either case. The four-leaf layout preserves the choices available *before* signing, with a different cost for changing course.

## 4. When a condition really does depend on the mode

For one authority with different timing, a possible new terminal `pk_later(shr(A),144)` means F immediately, L once the output has aged 144 blocks. Its expansion works because even an F signature with a hash-type suffix is at most 4,620 bytes. [The pinned opcode][op] checks the exact encoding after the size test. `SIZE` leaves the signature on the stack.

```text
SIZE <5777> GREATERTHANOREQUAL IF
    <144> CHECKSEQUENCEVERIFY DROP
ENDIF
<A> CHECKSHRINCS
```

The comparison gives a minimal boolean. The empty vector bypasses the delay and still yields false. The terminal retains `pk`'s stack and signed properties. Mark only its L satisfaction with a relative height lock, and propagate the lock in timelock compatibility checks. A wallet can require F for immediate signing, but a plain `pk(shr(A))` accepts L immediately too.

For mode-specific leaves one could instead introduce the following terminals. Both accept the empty vector as a canonical dissatisfaction and both abort on invalid nonempty data.

```text
pk_f(shr(A))    SIZE <5777> LESSTHAN VERIFY <A> CHECKSHRINCS
pk_l(shr(A))    SIZE 1 <5777> WITHIN NOT VERIFY <A> CHECKSHRINCS
```

These macros require the pinned, disjoint length classes. `WITHIN` excludes its upper bound. They offer a mode restriction under the **same authority**. They cannot prove state loss, exhaustion or a remaining signature count. Version the macros with the signature format and recognize only these exact expansions when decoding. Never optimize away a guard that changes the authorized spends.

For independent recovery custody, use distinct keys. In the hypothetical split design, one leaf could be `pk(fx(F_A))` and its sibling `and_v(v:pk(sl(L_R)),older(144))`. The second compiles to `<L_R> CHECKLVERIFY <144> CHECKSEQUENCEVERIFY`. The final number 144 is true. With full draft keys, use `pk_f(shr(A))` for the first leaf and `and_v(v:pk(shr(R)),older(144))` for the second if either mode of R is acceptable. Give R independent signing material. [CSV][csv] with [BIP 68][rel] measures age from confirmation of the UTXO, irrespective of when a backup was restored.

| Policy | Script bytes F / L | m | F witness | L witness |
|---|---:|---:|---:|---:|
| Same owner, L delayed inside one SHRINCS leaf | 62 / 62 | 0 | 617 | 5,846 |
| Distinct 32-byte keys, recovery owner delayed in sibling | 34 / 38 | 1 | 621 | 5,854 |

An inline branch reveals both conditions. Sibling leaves hide the unused script but reveal tree depth. The mode is visible from the signature in all these encodings.

## 5. A trackable number of signatures

Add a **per-key resource analysis** alongside Miniscript's existing types. A check can establish that a signature is valid. Neither a split verifier nor a composite verifier sees how many signatures were issued off chain. A lifetime cap belongs to the signer. Keep three values separate.

| Quantity | Source | Meaning |
|---|---|---|
| `capacity[pool]` | Verified key profile and local limits | Total allowed fresh issuances, e.g. 4 for a UXMSS(3) tree |
| `remaining[pool]` | Trusted signer or conservative operational bound | How many fresh issuances can be relied upon now |
| `uses[pool]` | Analysis of one chosen plan | Fresh issuances required to finish it |

Identify a pool by the underlying signing material and component, shared across aliases, descriptors, leaves, protocols and UTXOs. Identify the *principal* separately for quorum checks. A wallet must provision independent material for independent pools and reject ambiguous aliases or reuse of the same derivation with conflicting tree profiles. Public encodings alone cannot certify independent owners or disjoint signing state.

A possible registration for A is `principal=A, key=shr(A), F=UXMSS(3), L=2^40`. A stricter wallet can add a shared pool charged on either mode, e.g. a two-signature local cap. This metadata is separate from the script. Validate the profile with the signer, bind it to the registered key and retain the static derivation and tree parameters for recovery. **Never put the mutable F counter in a descriptor, PSBT or seed backup.** For a trusted next index i the remaining F budget is `max(0, effective_capacity − i)`, with a separate exhausted state to avoid counter wrap.

### Composition

For each canonical satisfaction and dissatisfaction retain alternatives containing the required principals, lock constraints, witness item lengths, validation cost and a sparse vector of fresh signing requests. Keep request order for variable-size F schedules. First apply ordinary [Miniscript malleability rules][ms]. A cached signature valid for this exact signing request still counts as a signature in the witness and costs zero **new** uses.

```text
sat(pk(shr(A)))  =  { [F_A], uses={F_A:1} }  OR  { [L_A], uses={L_A:1} }
dsat(pk(shr(A))) =  { [ε],   uses={} }
sat(pk(fx(F_A))) =  the F alternative alone
sat(pk(sl(L_A))) =  the L alternative alone
```

- **AND** combines compatible plans and adds use counts componentwise. Serialize arguments in the underlying fragment's stack order.
- **OR** keeps alternatives distinct. Account for selectors and for any required dissatisfaction of another child. Taking both per-key minima would incorrectly turn `F_A OR L_A` into a zero-signature plan.
- **Threshold** uses a table indexed by children processed and successes so far. Extend each entry by a child dissatisfaction or by a satisfaction that increments the success count. Select exactly k successes. Keep owner identity and mode choices correlated. For `multi_a` the n−k unused slots each cost one byte.
- **Across requests** add the vectors of all operations actually to be signed. Pre-signing two conflicting transactions using the same F key consumes two slots even if only one can confirm. Re-evaluate sizes in reservation order. The mere existence of other spend paths consumes nothing.

A plan is feasible if its locks, signer availability and resource limits hold and all its uses fit the corresponding remaining budgets. For one independently selected path, the per-pool maximum is a conservative reservation bound. It loses correlations and cannot answer feasibility. Retain the alternatives symbolically or prune only dominated plans with equivalent authorization and other requirements. With shared pools, the set of incomparable plans can grow exponentially. Ordinary minimum and maximum byte bounds often need only a scalar recurrence.

**Useful queries.** Report the cheapest feasible spend now, the largest allowed canonical witness, and the cheapest feasible recovery after disabling specified F pools. Re-run with lost *principals* too, disabling both modes for those owners. Distinguish immediate, delayed and impossible recovery. Test every intended recovery scenario against transaction and fee limits. If a counter is unknown, set usable F capacity to zero. Unknown tree geometry permits a wire bound but no forecast of the next F size. Never promise a finite remaining L count without evidence. A conservative bound on signing rate and key lifetime may suffice for L without any one-time counter.

### How many future signing rounds are possible?

For r fresh rounds of the same k-of-n, with all signers available, independent remaining F counts `c_i`, free choice of quorum each time and no other restrictions, this inequality is necessary and sufficient to stay entirely stateful.

```text
sum_i min(c_i, r) ≥ k · r.
```

Each person can contribute at most one vote per round. For sufficiency, connect each signer of capacity `c_i` to each round by a unit-capacity edge, with demand k per round. The flow condition for any t rounds is `sum_i min(c_i,t) ≥ kt`. The ratio of the left side to t is nonincreasing for positive t, so checking r covers every smaller subset. Integral flow gives a schedule.

With `(4,1,1)` slots in 2-of-3, six slots support **two** all-F rounds. A+B then A+C works. A third round would need six votes and the capped sum is five. A composite key permits A to use F and B or C to use L for that next round, if available. This example is also a counterexample to tracking a single total for the wallet.

## 6. Safety requirements and limits

1. **Fail closed on state uncertainty.** Follow [the draft's state rules][state]. Serialize F issuance at one authoritative signer. Under exclusive access, confirm the planned mode and next size, durably advance the rollback-resistant counter or record exhaustion **before** computing a signature. A crash burns the reserved slot. Never rewind, clone, infer usage from chain history or reset after restoring a backup. A changed RBF transaction, abandoned signing session or off-chain request can consume a slot. Forwarding already produced bytes consumes none. Plan without calling the signing primitive. Replan on a stale quote or different mode before signing.
2. **Check recovery independently.** Either component can authorize the same composite check. Unforgeability therefore depends on both components staying secure. A usable L path preserves signing ability after loss of F state. It cannot repair prior one-time-key reuse, supply a missing co-signer or replace a lost seed. A pure F output without another feasible path can become unspendable. Require recovery analysis at registration. Do not assume a syntactically valid public key proves either secret was retained.
3. **Scope malleability claims.** Under [BIP 379's assumptions][mal] of distinct keys, a single observed satisfaction and unavailable new signatures, the stack-level analysis is the ordinary `pk` analysis. Keep one vote per owner and check for duplicate or overlapping keys. [The security draft, Definition 4.15][proof], concerns fresh-message forgery. It does not by itself prove uniqueness or rule out every substitution on an already signed message. A participating signer may choose a larger valid mode. A protocol requiring a strict size bound should enforce that bound or provision for the largest allowed mode.
4. **Keep different budgets distinct.** The opcode draft charges 75 validation units per nonempty F check and 750 per L check. These are independent of transaction weight and lifetime signing limits. Check each plan against the input's `50 + W` validation budget and stack limits. The pinned opcode raises the element limit to 6,000 bytes in applicable scripts. Activation and relay support are separate requirements.
5. **Price the recovery transaction.** For example, if the present [400,000 WU standard transaction limit][policy] survives a relay upgrade, a 69-of-69 composite `multi_a` at depth zero can fit by weight with short F signatures. Its witness alone grows from 41,478 to 402,279 bytes with all L signatures. Cryptographic recovery exists while a standard all-L spend would exceed that policy. Evaluate the entire transaction before accepting a policy.

### Reproduction

From the repository root, run `python3 checks/check.py` with Python 3.10 or later. [The checker](../checks/check.py) serializes placeholder witness items, checks mode boundaries, enumerates all 64 combinations of signer availability for 2-of-3 and compares the capacity inequality with exhaustive search on 17,580 small instances. It does not verify cryptography, execute Bitcoin Script or implement a Miniscript parser.

[spec]: https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX.md#overview
[op]: https://github.com/bitcoin-hashcover/bips/blob/a38ff544a5ccfe96fea45fcbaf6b53d0b0e5ddbd/bip-checkshrincs.md#specification
[mr]: https://bips.dev/360/#design
[tap]: https://bips.dev/342/#specification
[verify]: https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX.md?plain=1#L3207-L3340
[select]: https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX.md?plain=1#L3111-L3136
[budget]: https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX.md#why-not-use-a-standardized-slh-dsa-parameter-set
[ms]: https://bips.dev/379/#specification
[segwit]: https://bips.dev/141/#specification
[digest]: https://bips.dev/342/#common-signature-message-extension
[csv]: https://bips.dev/112/
[rel]: https://bips.dev/68/
[state]: https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX.md#on-managing-state
[mal]: https://bips.dev/379/#malleability-1
[proof]: https://github.com/SHRINCS/Security-Analysis/blob/1507370cb408d53e527c4411de88079adf7f2972/SHRINCS-Security-Analysis.pdf
[policy]: https://github.com/bitcoin/bitcoin/blob/master/src/policy/policy.h#L33-L54
