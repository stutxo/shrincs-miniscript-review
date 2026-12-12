# Signing budgets across leaves and spends

[Implementation example](IMPLEMENTATION.md#plan-several-fresh-messages) · [Planner](reference/shared.py) · [Measured witnesses](results/shared-spends.txt) · [How to reproduce](REPRODUCE.md#shared-signing-budgets)

**Attach the remaining signature count to signing material and mode.** Every occurrence of the same key across leaves and inputs draws on the same two balances. A wallet can impose an additional limit across several keys or modes. Keep such limits separate from the [signer's state counter][state]. For each request the planner must select a complete, eligible leaf before charging its signatures to those balances.

## Four extra bytes can cut the largest witness by 5,229

Alice, Bob and Carol need two votes per spend. Each has one authorized F signature and one L signature. They want to sign three distinct messages. Use the [four-leaf tree](PATHS.md#read-a-tree-by-hand) with `FFF`, `FLL`, `LFL` and `LLF` at depth two. Each letter restricts that person's key to one mode. Primary and recovery keys are independent. Each owner uses the same two keys throughout the tree.

Every pair and every mode assignment is available from scratch. The [interpreter experiment](results/shared-spends.txt) executes two schedules with the same starting budgets, using fresh keys for each experiment. A dash marks the absent voter in A, B, C order.

| Goal | Spend 1 | Spend 2 | Spend 3 | Total witness bytes | Largest witness |
|---|---:|---:|---:|---:|---:|
| Minimize total | `FF-` · 1,345 | `-LL` · 11,807 | `L-F` · 6,578 | **19,730** | 11,807 |
| Minimize peak | `FL-` · 6,578 | `-FL` · 6,578 | `L-F` · 6,578 | 19,734 | **6,578** |

All six slots must be used. The first solution saves four script bytes on `FFF`, where each F guard is two bytes shorter than an L guard. Every schedule using two F signatures on one message must spend two L signatures together on another. Under a 6,578-byte limit, the cheapest first witness leaves room for only one more spend.

These are serialized P2MR input witness bytes with default sighash, no annex and first-use F lengths of 548. The cap is a planning constraint. Transaction weight, fee rounding, relay and confirmation are separate questions.

## What must a tree support?

Once two L items are over the limit, three spends need exactly one F and one L each. Draw an arrow from the F signer to the L signer. Every person must send one arrow and receive one, and nobody can cast both votes on a spend. Only two cycles work.

```text
A → B → C → A       FL-   -FL   L-F
A → C → B → A       F-L   -LF   LF-
```

The three requests have identical constraints, so any arrow of a supported cycle can go first. One cycle lets every pair go first with a specific assignment of modes. Both cycles let either partner take F. This concerns the choice **before** anyone signs. [Changing a partially signed spend](PATHS.md) also requires checking which exact leaf and signing message the first signature committed to.

A wallet that sees only the per-owner modes can get this wrong. Two uniform leaves `FFF` and `LLL` give everyone both modes across the tree, yet allow only two fresh spends in this example, one on each leaf. Conversely, summing the four individual capacities of the four-leaf tree gives four. The actual maximum is three. The same signing pool appears in more than one leaf.

### A capacity rule for shared pools

When every request has the same eligibility and each signature has a fixed length, project every canonical satisfaction of every leaf onto the set of pools it consumes. Keep only complete patterns that fit the witness limit. If two paths consume exactly the same pools, either path suffices for counting fresh messages. Keep the cheaper proof for byte estimates. This simplification assumes no previous responses and no restrictions on reusing a leaf on a new message.

Let `b(p)` be the available signatures for pool p. Give each distinct pattern e a nonnegative **integer** multiplicity `x(e)`. The maximum fresh count is the optimum of

```text
maximize   Σ x(e)
subject to Σ x(e) over patterns containing p  ≤  b(p)     for each pool p
           Σ |e ∩ G| x(e)                    ≤  limit(G) for each shared allowance G
```

Every schedule gives such counts. Conversely, repeat each chosen pattern its assigned number of times. The inequalities ensure every prefix fits the balances, and fixed eligibility makes the order immaterial. For two signatures per pattern and no extra allowances this is a graph matching problem with vertex capacities and repeatable edges. The graph remembers which pools can sign **together**.

The uniform `FFF` and `LLL` leaves give two disjoint triangles. Each vertex has budget one. Choosing half of every edge would use every budget exactly and predict three spends. Even rounding that total down gives the wrong answer. An actual schedule can take only one edge in each triangle. The [regression test](tests/test_shared.py) checks this against the four-leaf tree. When the next F length or the permitted signers can change, use the ordered calculation below.

### Smallest per-spend limit for three fresh messages

All competing layouts retain all 12 pair and mode choices when the size limit is removed. The table uses the [same three script catalogs](docs/path-proofs.md#script-catalogs) as the single-message comparison.

| Representation | One cycle suffices | All six mixed starts must work |
|---|---:|---:|
| Composite 48-byte SHRINCS keys | 6,488 | **6,488** |
| Separate guarded 48-byte keys | 6,513 | 6,545 |
| Hypothetical 32-byte component keys, size model only | **6,467** | 6,499 |

The composite `multi_a` leaf charges 157 overhead bytes for every pair. Add 551 for the F item and 5,780 for the L item. Separate 48-byte keys can use three shallow pair leaves for one cycle. For example, translate `FL-` to `and_v(v:pk_f(shr(A)),pk_l(shr(RB)))`. The two checks occupy 56 and 58 bytes. Its depth-two overhead is `1 + (1 + 114) + (1 + 65) = 182`. The whole witness is 6,513 bytes. Giving all six mixed pairs their own depth-three leaves adds 32 bytes.

For hypothetical native components, replace the 114-byte script with two 34-byte checks. The depth-two result is 21 bytes smaller than the composite witness. The depth-three result is 11 bytes larger. **Which key design wins this size comparison depends on which first choices the wallet promises.** These estimates require separate verifier specifications. Every [executed comparison](checks/shared_spends.py) uses full 48-byte keys.

### What happens to the other choices?

Let U be the largest overhead among all 12 patterns, using the cheapest leaf for each. Overhead excludes both serialized signature items. Reserving shallow leaves for mixed pairs can push the remaining proofs deeper. The [complete tradeoff table](results/shared.txt) gives an attaining tree for every nondominated point. For the separate 48-byte catalog these are the smallest peak witnesses at selected ceilings on U.

| U ceiling in bytes | One cycle | Both cycles |
|---:|---:|---:|
| 246 | 6,577 | 6,577 |
| 248 | 6,545 | 6,576 |
| 280 | 6,545 | 6,545 |
| 307 | 6,513 | 6,545 |

For example, the last row's one-cycle tree puts `FL-`, `-FL` and `L-F` at depth two. The remaining quarter of the tree holds `-LD`, `D-L`, `FFF` and `LD-` at depth four. D selects between two independent keys inside the same leaf. The value 307 applies to the most expensive structural overhead, including choices outside the cycle.

**Why these bounds are exact within the catalogs.** Fix U and a tighter overhead M for the required mixed patterns. By symmetry one orientation suffices when testing for a single cycle. Assign each of the 12 patterns to an eligible leaf. Remove unused leaves and contract unary nodes. This can only decrease proof lengths, so at most 12 leaves and depth 11 suffice.

For each script shape keep two possible placements. The deepest fitting M can serve all supported patterns. The deepest fitting U can serve its nonrequired patterns. A leaf at depth d takes `2⁻ᵈ` of the tree. The [solver](checks/shared.py) minimizes the sum of these fractions over covers of the 12 patterns. A sum at most one permits a prefix tree by the [packing argument](docs/path-proofs.md). The solver builds and rescores the tree. It then tightens M and finds the smallest feasible U again. Every improvement must pass one of these tests.

An [independent test](tests/test_shared.py) instead builds binary subtrees bottom up. At each depth it collects the patterns a single leaf can serve and every union of two possible child sets. A subset can be discarded whenever a superset is possible at the same depth. This checks each reported tree and rules out the gaps below the tradeoff table. In all three catalogs exhibited peaks are below the cost of two L items alone, so a schedule containing LL cannot improve a bound.

## A changing counter can close a leaf

Now give A two F uses of 548 and 564 bytes, B and C one F use each, and nobody an L use. Put these expressions in sibling leaves.

```text
and_v(v:pk_f(shr(B)),pk_cap(shr(A),548))
and_v(v:pk_f(shr(C)),pk(shr(A)))
```

The second leaf costs 1,244 bytes first. It consumes C's only use and advances A to 564, which exceeds the first leaf's cap. The first leaf initially costs 1,250 bytes. Choosing it leaves the second leaf feasible at 1,260. **Paying six more bytes first preserves the second spend.** Both orders were tested with the [same script templates](results/shared-spends.txt) and separate disposable ledgers. The failure to find a second spend is a planner result under the stated budgets.

## The planning rule

If the next request is still unknown, the [scenario planner](UNCERTAINTY.md) checks whether the same early commitments can serve every listed future. Here the whole sequence is known.

For each distinct signing pool store the ordered F lengths or the remaining L count. Use the same pool index wherever those public bytes and mode recur. Keep one usage vector across all requests. A shared wallet allowance limits the sum of selected entries in this vector. One issuance counts toward every applicable allowance.

1. For the next request, enumerate whole leaves and canonical satisfactions. Apply the request's allowed pools, locks, signature suffix and actual next lengths. Include the proof, script, empty items and all length prefixes in the witness calculation.
2. For each choice, increment a copy of the usage vector. Reject choices that exceed a pool, a shared allowance or the witness limit.
3. Solve the remaining requests with that copy. A first choice stays available exactly when the suffix is feasible. Minimize total bytes by adding the current size to the suffix cost. Minimize peak by taking the larger of the current size and suffix peak. Minimize L uses independently.

This is exhaustive by induction on the remaining requests. Once a complete first choice is fixed, future eligibility depends only on the request index and usage vector in this model. Memoizing these states merges equivalent histories. A signer must still approve each actual request. A planner cannot restore a slot after issuance.

The model assumes distinct fresh messages, known request order, independently usable F and L when authorized, no external uses or replenishment and accurate state snapshots. It supports repeated material across leaves and requests. Within a leaf it retains the compiler's distinct-key and owner checks and the [Miniscript assumptions on key reuse][ms]. A wallet allowance cannot establish independent custody or safely coordinate a physical counter shared by multiple signers. The [leaf commitment][sig] and any cached responses need separate handling for a message that already has signatures.

[state]: https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX.md#on-managing-state
[ms]: https://bips.dev/379/#malleability
[sig]: https://bips.dev/342/#common-signature-message-extension
