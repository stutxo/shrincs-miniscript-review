# Signing capacity in nested Miniscript

[Implementation example](IMPLEMENTATION.md#analyze-a-nested-policy) · [Reference code](reference/composition.py) · [Interpreter results](results/nested.txt) · [Reproduction](REPRODUCE.md#nested-policies)

**A parent can treat a whole child policy as one vote with a capacity.** This gives an exact count of fresh messages under the independence assumptions below. To minimize witness bytes or count the options left after a signature, the parent needs more information. Keep these as separate queries on the policy tree.

## One vote can need two signatures

Suppose a spend needs two of the following votes.

1. Alice signs.
2. Bob signs.
3. Carol **and** Dave sign.

```text
thresh(2,pk(shr(A)),a:pk(shr(B)),a:and_b(pk(shr(C)),a:pk(shr(D))))
```

Let `P(X)` mean a push of X's 48 public bytes followed by [CHECKSHRINCS][ops]. Hand translation gives the following 211-byte script.

```text
P(A)
TOALTSTACK P(B) FROMALTSTACK ADD
TOALTSTACK
    P(C) TOALTSTACK P(D) FROMALTSTACK BOOLAND
FROMALTSTACK ADD
2 EQUAL
```

A word lists modes in A, B, C, D order. `-` means an empty vector. The witness puts the arguments in reverse order, then the script and control block. For `F-FF` the arguments bottom to top are `[D.F, C.F, ε, A.F]`.

Give A and B one F use each, C and D two each, and nobody an L use. Assume fresh UXMSS(3) test keys, default sighash, depth zero and no annex. Each first F is 548 bytes. Each second F is 564. Here are [two independent experiments](checks/nested.py) with those initial balances.

| Goal | First witness | Remaining fresh capacity | Second witness | Total bytes |
|---|---:|---:|---:|---:|
| Cheapest one now | `FF--` · 1,319 | 0 | Unavailable | 1,319 |
| Cheapest two together | `F-FF` · 1,869 | 1 | `-FFF` · 1,901 | 3,770 |

After `FF--`, C and D still hold **four** F uses between them. Together they can only provide the third vote. The extra 550 bytes on the first spend preserve the second quorum. For a fixed goal of r messages, a feasible first choice preserves that goal exactly when the updated tree can still serve at least `r − 1`. Recompute with the actual debits, including any issued but omitted signatures.

### What changes with separate keys?

Replace each `pk(shr(X))` with `pk_by_mode(shr(X),shr(RX))`. This selects X for F and an independently generated RX for L, grouped as one vote. Both are full SHRINCS keys. The [terminal](IMPLEMENTATION.md#fragment-contract) grows from 50 to 107 bytes. Four replacements add 228 bytes, and the 439-byte script needs a three-byte CompactSize length instead of one. **Every witness grows by 230 bytes.** The same two-spend schedule now costs 4,230 bytes.

Now give each of A, B, C and D one F and one L. The three top-level children have capacities `(2,2,2)`. F alone permits one message, L alone permits one, and mixing them permits **three**. All eight authorized signatures are needed for three messages.

| Fresh messages | One minimum-byte schedule | Minimum L uses | Composite bytes | Selector bytes |
|---:|---|---:|---:|---:|
| 1 | `FF--` | 0 | 1,319 | 1,549 |
| 2 | `FF-- -LFF` | 1 | 8,417 | 8,877 |
| 3 | `FF-- L-FF -LLL` | 4 | 25,973 | 26,663 |

The [interpreter experiment](results/nested.txt) executes the three-message row and the two F-only experiments above for both layouts. The shorter mixed-budget rows are model results. All figures count serialized input witnesses. The examples hold the wrapping and leaf fixed. Other wrappers or [separate leaves](PATHS.md) can change the comparison.

### What if each mode had its own native key type?

This is a **size model only**. Follow the [component assumptions](docs/path-proofs.md#script-catalogs) of a 32-byte public key and one-byte type-specific verifier for each mode. Assume the same signature lengths, an empty argument returning false and independent verification domains. Write `F` and `L` below for the respective 34-byte push-and-check scripts. Replace each `P(X)` in the hand translation with one of these constructions.

| Construction per vote | Bytes per vote | Script bytes | `FF--` | `L-FF` | `-LLL` |
|---|---:|---:|---:|---:|---:|
| Composite 48-byte key, measured | 50 | 211 | 1,319 | 7,098 | 17,556 |
| Two 48-byte keys with selector, measured | 107 | 439 | 1,549 | 7,328 | 17,786 |
| `SIZE <5777> LESSTHAN IF F ELSE L ENDIF`, modeled | 76 | 315 | 1,425 | 7,204 | 17,662 |
| `F TOALTSTACK L FROMALTSTACK BOOLOR`, modeled | 71 | 295 | 1,409 | 7,188 | 17,646 |
| `F IFDUP NOTIF L ENDIF`, modeled | 71 | 295 | 1,407 | 7,186 | 17,646 |

The last two rows use `or_b` and `or_d`. Both save five script bytes per vote over the hypothetical selector. The former always needs two items. The latter takes one for F, two for L or false. At this width, `or_d` saves **16 plus the number of F signatures** in witness bytes over the hypothetical selector. It still costs more than the composite key. This result holds for the given wrapping and proof depth. It does not establish an optimum over other scripts or trees.

Each form preserves the same 20 canonical choices when both modes are available per owner. With `or_b`, both mode checks for one owner could also succeed together while supplying just one vote. The [model test](tests/test_composition.py) counts 117 true assignments out of 256 for that form, including redundant signatures. With `or_d` the number of arguments depends on the choice, so the fixed-width cost recurrence below would need to track item counts as well. No 32-byte component was sent to CHECKSHRINCS. Defining such verifiers and their security properties would require separate work.

## When the capacity rule works

Use a single leaf with fixed transaction constraints and disjoint signing resources. Count distinct fresh signing messages, with no cache hits, competing uses, changes in eligibility, voluntary counter skips or per-message fee ceilings. The caller supplies the actual authorized budgets. F and L must be independently available within those limits. A shared overall quota needs a different terminal rule.

Use the [one-item terminals](IMPLEMENTATION.md#fragment-contract) and recursively compose `and_b(X,a:Y)`, `or_b(X,a:Y)` and `thresh(k,X,a:Y,…)`. For this proposed subset each unwrapped child is Bdu. Under the [Miniscript signature assumptions][ms] every satisfaction requires a signature and every child has a unique unsigned dissatisfaction. The `a:` wrapper preserves the prior result and gives Wdu. By induction a subtree can be made false by supplying one ε per terminal. This spends zero signatures and still costs witness bytes.

Let `C(X)` be the maximum number of fresh messages that X can satisfy.

| Fragment | Capacity | Reason |
|---|---:|---|
| Terminal | `f + l` | Each signed occurrence takes one eligible use |
| `and_b` | `min(C(X), C(Y))` | Both children sign every time |
| `or_b` | `C(X) + C(Y)` | Each canonical satisfaction chooses one child |
| `thresh` | Largest r with `Σ min(r, C(Xᵢ)) ≥ k r` | Each child can contribute at most once per message |

For f count the authorized F prefix through the last use before any disallowed length. For l count eligible authorized L uses. Apply the mode guard, suffix, size cap and conditional CSV first. For a selector, take F from the primary and L from the recovery key. For F-only or L-only capacity, disable the other mode at the terminals and repeat the recursion.

**Proof.** For r messages, project any canonical schedule onto each child. The resulting counts `qᵢ` sum to `k r` and each lies between zero and `min(r, C(Xᵢ))`. Conversely, when those bounds have sufficient total, choose counts summing to `k r`. Give each child a consecutive block of `qᵢ` positions around a cycle of r rows, starting where the last child stopped. No child repeats in a row. The k complete cycles put exactly k children in each row. Replay each child's schedule on its selected rows in **chronological order**, including when its block wraps. Fill other rows with its unsigned dissatisfaction. Disjoint resources make the schedules compatible. This proves the recursive step, with AND and OR as special cases. Zero messages need no allocation.

The implementation uses the [flat cut formula](COMPARISON.md#how-many-new-messages-can-finish) at each group. The [Lean proof](checks/Capacity.lean) covers the flat allocation theorem. The recursive argument here is a paper proof with [independent enumeration](tests/test_composition.py).

## How to calculate costs

Three capacity numbers still lose information. Consider `and_b(pk(shr(A)),a:pk(shr(B)))`. Give A one F and one L.

| B's (F, L) | Total capacity | F-only | L-only | Minimum L for two messages |
|---|---:|---:|---:|---:|
| (1, 2) | 2 | 1 | 1 | 2 |
| (2, 1) | 2 | 1 | 1 | 1 |

Keep a short table `D_X(r)` of the minimum cost of r satisfactions. Do the calculation independently for L uses and for extra bytes above empty arguments.

- At a terminal take the first `min(r,f)` F uses in order, then L for the remainder. Every eligible F is shorter than L. Replacing ε costs the complete signature element length plus two extra bytes of length prefix.
- At a group minimize `Σ D_Xᵢ(qᵢ)` subject to the same bounds and sum as in the proof. Process children in order, keeping the best cost per running total. The cyclic construction makes each feasible allocation realizable, so the minimum is exact. Keep the winning byte allocation to recover the actual schedule.
- For bytes, add r times the [serialized witness size](IMPLEMENTATION.md#cost-and-selection) with every argument empty, including the script, proof and all prefixes. Here the baseline is `1 + 4 + 212 + 2 = 219`. A first F adds 550 and an L adds 5,779.

The byte optimum may use more L signatures. An OR between one L and eleven required shortest F signatures costs 5,779 versus 6,050 extra bytes. A wallet that must conserve L should optimize for that goal explicitly. A total-byte minimum also gives no per-transaction fee guarantee.

## What can still complete this message?

Use the current eligible offers, including verified cache hits for this digest. Count mode patterns once even if a cached and fresh response could both fill a slot. To study whether particular responses can stay in the witness, require their key and mode labels.

For each child return `(d,s)`, counts of canonical dissatisfactions and satisfactions compatible with the requirements. A terminal has `d = 1` unless a response there is required. Its s counts eligible modes meeting all local requirements. At a group take the constant term and coefficient of `xᵏ` in

```text
(d₁ + s₁ x) (d₂ + s₂ x) … (dₙ + sₙ x)
```

Each factor chooses exactly one state for that child. Use `k = 2` for AND and `k = 1` for OR. Keeping coefficients only through degree k suffices. The count concerns this message. Fresh capacity for the next message is a separate query.

With both modes available to everyone, the example has 4 AB patterns, 8 ACD and 8 BCD. Requiring A.F leaves six. Requiring C.F leaves eight. Requiring A.F, B.F and C.F together leaves zero canonical patterns. A wallet may drop an earlier response and replan, but its issuance still counts.

### Why the interpreter accepts more

For each layout the [full experiment](results/nested.txt) checks all `3⁴ = 81` assignments of ε, F and L using valid test signatures for one digest. Hashcover accepts 36. Only 20 follow the [canonical satisfaction rules][sat]. The other 16 sign A and B and exactly one of C and D. The inner AND remains false, so that extra signature can be replaced by ε. These are expected Script semantics. A satisfier should avoid requesting the redundant responses.

**A canonical size estimate can be too small as a bound on what Script accepts.** For `or_b(pk(shr(A)),a:pk(shr(B)))` the interpreter accepts eight of nine assignments. Four are canonical. With the test encodings, the largest canonical witness uses one L and costs 5,888 bytes. Two L responses also satisfy the OR at **11,667 bytes**. Distinguish a fee estimate for the wallet's own construction from an upper bound on all accepted witnesses. These measurements fix the leaf, sighash, proof and absence of an annex.

## Limits for implementers

For a short sequence with overlapping resources, see [shared signing budgets](SHARED.md). That planner enumerates complete leaf choices and tracks the ordered counters across requests.

- The compiler checks public bytes and owner IDs across the whole tree. These checks cannot establish independence of seeds, custodians or external quotas. Repeated material or a quota shared across siblings invalidates the allocation proof.
- Separate leaves change the signed commitment. Track [reusable responses per leaf](PATHS.md) before applying a one-leaf model. If a false child needs a signature, or choices impose incompatible timelocks, include those constraints in the state.
- The prototype uses a maximum nesting depth of 64, a conservative limit of 997 argument slots and a cost horizon of 0–16. The capacity calculation itself has no 16-message limit. This is a research subset with no general Miniscript type checker, signer authorization, chain-age check or relay guarantee.

[ops]: https://github.com/bitcoin-hashcover/bips/blob/a38ff544a5ccfe96fea45fcbaf6b53d0b0e5ddbd/bip-checkshrincs.md#opcode-semantics
[ms]: https://bips.dev/379/#type-system
[sat]: https://bips.dev/379/#satisfaction
