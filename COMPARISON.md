# One SHRINCS key, separate key types, or separate leaves?

[Overview](README.md) · [Fragment and planner contract](IMPLEMENTATION.md) · [Run the experiment](REPRODUCE.md#fresh-spends-and-signer-simulation) · [Measured results](results/fresh-spends.txt)

**Proposed design.** Give each authority one `shr(K)` verifier when either mode grants the same vote. Give its planner two alternatives with separate usage budgets. Use guards for conditions that Script must enforce. Use independent keys when custody differs. Choose separate leaves when the conditions or disclosure benefits justify committing co-signers to a path.

The key type determines what can verify. A Script leaf determines which conditions have been committed to. The signer knows how many *new* signatures it can still issue. These decisions can vary independently.

## What changes in the type system?

Write F for stateful FXMSS and L for stateless SLH-DSA. A [SHRINCS v0.2.0][shr] key H contains one public seed and two roots. Either mode can sign for H. The roots are bound together. The [draft verifier][ops] accepts one signature per check.

| Representation | What is visible in the expression | What the planner must retain |
|---|---|---|
| `pk(shr(H))` | One typed 48-byte verifier | One vote with two possible sizes, charges and usage vectors |
| `pk_f(shr(H))` or `pk_l(shr(H))` | One permitted mode of the same full key | One eligible pool. Repeated mentions of the same material share its budget |
| `pk_by_mode(shr(P),shr(R))` | Independent primary and recovery material in one leaf | P.F or R.L, grouped as one vote. The signed leaf stays fixed |
| Two leaves with `pk_f(shr(P))` and `pk_l(shr(R))` | Each path has one eligible mode | Two leaf hashes, proofs and potential sets of co-signer requests |
| Hypothetical `pk(fxmss(P))` and `pk(slh(R))` | One verifier per component key type | One pool per terminal. OR and threshold still need explicit vote grouping and path analysis |

For the first three rows propose the ordinary [Miniscript][ms] `pk` properties **B** with `o n d u` and `s e` under the signature assumptions. Each takes one item. Its only unsigned dissatisfaction is ε, the empty vector. A successful check needs a signature and leaves 1. A malformed nonempty signature aborts. The guarded two-check `or_d` alternative below has a variable argument count. [Full type and wrapper rules](IMPLEMENTATION.md#fragment-contract).

Native 32-byte components would require their own specifications, signature domains and security analysis. **Never feed a 32-byte component to the SHRINCS opcode.** The draft treats other nonzero lengths as unknown key types. All executed checks here use 48-byte keys.

### What can a wallet infer from the script alone?

The composite terminal has one stack shape and one authorization check. Its worst-case signature allowance must cover L even when the signer currently quotes F. A mode-specific terminal gives a tighter local size bound and identifies one pool. A separate leaf also makes path-specific locks and proof costs explicit. Across the tree the wallet still has to recover every permitted combination, resolve shared pools and track which messages were already signed. Neither representation reveals a live counter.

For an unrestricted k-of-n there are `choose(n,k) × 2ᵏ` patterns of participating owners and modes before considering signature lengths. A composite leaf represents all 12 patterns for 2-of-3 in one place. Two uniform leaves, FFF and LLL, represent only six. The four assignments FFF, FLL, LFL and LLF cover all 12 from scratch. Each fixes the modes of participating owners, so switching a participant's mode requires a different leaf. Counting eligible fresh rounds under fixed conditions does not require enumerating the patterns.

## What does exposing a path cost?

For one vote, hand-translate the following. `P` and `R` stand for minimally pushed 48-byte public keys, `C` for `CHECKSHRINCS`, and `<5777>` for the three-byte minimal push of that Script number.

```text
Composite       <H> C
Selector        SIZE <5777> LESSTHAN IF <P> ELSE <R> ENDIF C

F guard         SIZE <5777> LESSTHAN VERIFY <P> C
L guard         SIZE 1 <5777> WITHIN NOT VERIFY <R> C
Paired guards   [F guard] IFDUP NOTIF [L guard] ENDIF
Sibling leaves  [F guard] and [L guard] in separate leaves
```

In the paired form, supply `[F]` or `[L,ε]` bottom to top. The selector consumes one item in either case. The size test works because valid F elements end at 4,620 bytes including any suffix and L starts at 5,777. Retain signature verification after the test. A mode guard cannot prove exhaustion, loss of state or independent custody.

**Serialized P2MR input witnesses in bytes.** These [size checks](tests/test_capacity.py) use the shortest F (548 bytes), L (5,777), default sighash, no annex and no unrelated leaves. Numbers are for one signer, from scratch.

| Choice for one vote | Script bytes F / L | Depth | F witness | L witness |
|---|---:|---:|---:|---:|
| Composite H | 50 / 50 | 0 | 605 | 5,834 |
| Two full keys, inline selector | 107 / 107 | 0 | 662 | 5,891 |
| Two full keys, paired guards | 117 / 117 | 0 | 672 | 5,902 |
| Two full keys, guarded siblings | 56 / 58 | 1 | 643 | 5,874 |
| Two hypothetical 32-byte component siblings | 34 / 34 | 1 | 621 | 5,850 |

For H the short witness is `1 + (3 + 548) + (1 + 50) + (1 + 1) = 605`. These terms are the item count, signature, script and control block. The unused mode contributes a **16-byte root** inside H. It adds no second signature and no branch selector item. Switching from the shortest F to L adds **5,229 bytes**. That difference shrinks with deeper F slots.

A single hypothetical component with no fallback would save 16 bytes. Restoring both choices with siblings adds a 32-byte proof to either spend, for **16 bytes more** than H. This assumes a 32-byte public key and one-byte check opcode per hypothetical component with unchanged signature lengths.

Thresholds can change the ranking. A 2-of-3 `multi_a` with three composite keys costs 1,259 / 6,488 / 11,717 bytes for FF / FL / LL. Three full-key selectors cost 1,436 / 6,665 / 11,894. The [layout search](ANALYSIS.md#b-what-does-exposing-the-modes-cost) includes tree shapes where hypothetical component leaves win. Six ungrouped credentials would change the policy by allowing one owner to supply two votes.

The [threshold follow-up](PATHS.md) measures what it costs to preserve a choice of modes or partners after the first signature. It also compares how many distinct signatures a wallet would need to prepare alternative witnesses of the same transaction.

## Can Bob switch after Alice signs?

Consider `and_v(v:pk(shr(A)),X_B)`. Alice authorizes F only for this experiment. Bob first chooses F, then asks to replace it with L. The transaction and spent output stay fixed within each trial. Only the witness changes. Nobody broadcasts either version.

Alice's UXMSS(3) lengths are 548, 564, 580 and 580 bytes. Give her four authorized F uses, then repeat with one. The [new experiment](checks/fresh_spends.py) compiles each policy, queries the simulator, selects the requests, issues public test signatures and assembles the witness. Hashcover checks the result. The last row below is a separate size model.

| Bob's construction | FF first | FL after FF | Alice's fresh F uses across both | Switch with just one initial A.F? |
|---|---:|---:|---:|---|
| Composite H | 1,206 | 6,435 | 1 | Yes |
| Two full keys, inline selector | 1,263 | 6,492 | 1 | Yes |
| Two full keys, paired guards | 1,273 | 6,503 | 1 | Yes |
| Two full keys, guarded siblings | 1,244 | 6,491 | 2 | No |
| Hypothetical component siblings for Bob | 1,222 | 6,467 | 2 | No |

In each inline case Alice's exact signature is reusable. With siblings the [signed leaf hash changes][sighash]. Alice needs a new signature even though her key, the outpoint, amount, outputs and sequence stayed fixed. Bob's first F use also stays consumed.

**The cost depends on when the choice is made.** Choosing the full-key L sibling first costs 6,475 bytes, 17 less than the inline selector. Changing course after FF takes Alice's next F slot and adds 16 bytes, leaving a **one-byte advantage**. At the tested transaction shape both 6,491 and 6,492 give 1,718 vB. With Alice's last authorized F already spent, only a previously obtained signature for the other message or a newly permitted alternative could rescue that path.

This result assumes Alice's next F grows by 16 bytes. Equal-length slots preserve the original size advantage and still consume a second slot. A changed sequence, fee or other signed field can also invalidate a cached signature in a single leaf. A relative delay on L may constrain the transaction even when F is used. [Timelock evidence](REVIEW.md#block-acceptance-and-relay).

## The proposed capacity property

Expose an immutable profile for each pool, a trusted snapshot of its remaining budget, and a per-plan vector of fresh requests. Use the same interface for a composite key or a future single-mode key. The signer owns the live counter. Script cannot count previous signatures, including abandoned and off-chain requests.

```text
pool                 (material identity, mode)
remaining F          ordered runs of (raw signature length, uses left)
remaining L          conservative number of authorized issuances left
sat(pk(shr(H)))      F needs {H.F: 1} OR L needs {H.L: 1}
sat(pk_by_mode(P,R)) F needs {P.F: 1} OR L needs {R.L: 1}
dsat                 [ε], no uses
verified cache hit   same witness and verification cost, no fresh uses
```

Keep the alternatives separate. Taking the per-pool minimum of `{H.F:1}` and `{H.L:1}` suggests a free spend. Summing both suggests every spend needs two signatures. Neither is correct. At AND combine compatible plans and add their usage. At a threshold select exactly k distinct votes. Resolve aliases across leaves and outputs before consuming budgets. The example registry uses public bytes as a stand-in for an authoritative signer identity.

Use zero fresh F capacity when the counter is uncertain. Bound L by the remaining [draft security budget][budget] of at most 2⁴⁰ per key and any stricter policy. A cap applies to the complete element. With `pk_cap(shr(A),564)` the eligible UXMSS(3) prefix has two slots under DEFAULT and one under ALL. A BXMSS(2) profile has four and zero. More remaining signatures need not mean more usable signatures.

### How many new messages can finish?

[The calculator](reference/capacity.py) returns per-vote budgets and three maxima for a fixed leaf. `max_fresh` allows all eligible modes, `only_f` disallows L and `only_l` estimates what remains possible with F unavailable. Every round needs a fresh signature from each of k distinct owners. Assume independent budgets, constant eligibility, no intervening use, no cache and no per-round fee constraint. Guard checks and ordered F prefixes are applied first.

For each vote, add the eligible counts in that vote. Sort these totals `c₁ ≥ … ≥ cₙ`. The exact maximum is

```text
min over j = 0 … k−1 of floor((c[j+1] + … + c[n]) / (k−j))
```

Removing j owners means the rest must still supply at least k−j votes per round. Removing the largest j budgets gives the tightest bound for that j. For sufficiency, the [proved quota condition](ANALYSIS.md#identical-requests) is `Σ min(r,cᵢ) ≥ r k` for r rounds. If at least k owners have `cᵢ ≥ r`, the condition holds immediately. Otherwise set j to the number with `cᵢ ≥ r`. The corresponding bound gives the missing votes. The calculator sorts once, then scans k prefixes. [Independent scheduling tests](tests/test_capacity.py) cover 18,555 small cases.

For a 2-of-3 with (F,L) budgets `(4,0), (1,1), (1,1)`, four fresh rounds are possible. Use A+B twice and A+C twice. F alone allows two rounds. L alone allows one. The mixed maximum can exceed the sum of those two maxima because different owners can mix modes within a round.

These counts answer a different question from revising an already signed spend. A key with zero new slots may still have a usable cached response. Two sibling leaves can each have positive capacity in isolation and share the same scarce signer. Do not sum their capacities. For time-varying eligibility or changing fee limits use [the scheduling models](ANALYSIS.md) and [the early-L example](REVIEW.md#one-correction-to-the-planning-model).

The [nested extension](COMPOSITION.md) applies this rule at each threshold over independent child policies. An AND can require two signatures for one vote. Grouping them correctly changes which first spend preserves a future quorum.

The [timing comparison](UNCERTAINTY.md) keeps the same starting counters and changes when the wallet learns who can sign the next message. With just one L authorized across two spends, the signed leaf can determine whether any safe first response exists.

The [recovery comparison](RECOVERY.md) measures the extra F capacity needed when the current message changes or one reservation remains unresolved. The tested composite and separate-key designs have the same minimum reserves for a given layout, with different witness sizes.

## Safety boundaries

- A composite verifier authorizes either mode. Security depends on both and on correct F state management. A separate recovery custodian needs independently controlled material. A length restriction on a shared seed does not separate people.
- The [simulator](reference/simulator.py) models [store then sign][state], exact retries, stale quotes, interrupted signing and local contention. The [tests](tests/test_simulator.py) cover a partial quorum and a process exit after reservation. A temporary SQLite database cannot establish rollback resistance, hardware safety or distributed coordination.
- These are proposed Miniscript rules and draft P2MR verification tests. [Hashcover's pinned wallet][wallet] does not sign P2MR. Script validity alone gives no guarantee about chain maturity or relay. Use public test data only.

[shr]: https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX.md
[ops]: https://github.com/bitcoin-hashcover/bips/blob/a38ff544a5ccfe96fea45fcbaf6b53d0b0e5ddbd/bip-checkshrincs.md#opcode-semantics
[ms]: https://bips.dev/379/#type-system
[sighash]: https://bips.dev/342/#common-signature-message-extension
[budget]: https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX.md?plain=1#L171-L189
[state]: https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX/docs/state.md#store-then-sign
[wallet]: https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/script/sign.cpp#L661-L665
