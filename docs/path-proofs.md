# Bounds for the 2-of-3 path comparison

[Results and examples](../PATHS.md) · [Solver](../checks/paths.py) · [Independent checks](../tests/test_paths.py) · [Computed trees](../results/paths.txt)

The objective is to minimize the largest **non-signature** part of the input witness. We count all serialized bytes except the two signature items and their length prefixes. A feasible layout must provide a sufficiently cheap leaf for every required group of choices. It can have additional ways to spend.

## Script catalogs

There are three owners A, B and C. A leaf uses two or three of them in that order. Each included owner can supply at most one vote. The script requires exactly two. All comparisons fix the unsigned transaction, previous output, [P2MR control rules][mr], DEFAULT sighash, no annex, no code separator, and distinct material for independent keys. The alternatives for one key share the same public material only in the composite model.

| Catalog | Pair script | Triple script | Number of shapes |
|---|---|---|---:|
| Composite H | Two 50-byte checks, first in verify form | 152-byte `multi_a` | 4 |
| Separate guarded 48-byte keys | Sum of the two terminals | Sum of the three terminals plus 6 | 54 |
| Hypothetical 32-byte components | Sum of the two terminals | 104 if all fixed, otherwise sum plus 6 | 54 |

The separate catalogs each have `3 × 3²` pairs and `3³` triples. Every position is fixed F, fixed L, or D with both modes. Different owners use distinct keys. Across the tree the same owner uses the same key for a given mode. In a pair the first check uses its verify form at no extra byte. The six triple bytes in `thresh` are two `SWAP`, two `ADD`, `2` and `EQUAL`. There is one empty witness item for the absent voter in a triple.

- For the [48-byte draft][ops], F, L and D cost 56, 58 and 107 script bytes as [hand translated](../COMPARISON.md#what-does-exposing-a-path-cost). These are full keys with guards or an inline selector. The verifier for every terminal is SHRINCS.
- For the size-only 32-byte model, assume distinct one-byte check, verify and add opcodes for each key type. Fixed terminals cost 34 bytes. D costs 76 bytes for `SIZE <5777> LESSTHAN IF <P> CHECK_F ELSE <R> CHECK_L ENDIF`. Its verify form uses both corresponding verify opcodes. For a fixed triple assume `multi_a` supports mixing the two new types. No such keys are executed here.

These are restricted catalogs. The results leave other Script encodings, mixed custody models, further opcode optimizations, key aggregation and unrelated script branches open.

For a script of s bytes, m owners, depth d, control length `c = 1 + 32d` and CompactSize prefix length p, the overhead is

```text
1 + (m − 2) + p(s) + s + p(c) + c
```

The leading 1 is the count of witness items. The prefixes jump at 253 bytes, including control depth 8. Add the actual signature items to compare total witnesses. For a 94-byte stripped transaction with one witness W the virtual size is `ceil((378 + W)/4)`. A layout minimizing peak overhead need not minimize peak total size or expected vbytes.

## Grouping the requirements

Each plan names two voters and their modes. A group is covered only when **one leaf** supports every plan in it. This models the [signature commitment][sighash] before the final choice. The order of the eventual witness arguments is fixed by Script, independently of which signer responds first.

| Goal | Groups whose plans must share a leaf |
|---|---|
| `fresh` | 12 singletons |
| `partner` | 12 groups of two. Pick the first owner, their mode and one named partner. Leave that partner's mode open |
| `alice` | Two groups of four for Alice's F and L starts, plus four singleton Bob-and-Carol plans |
| `any` | Six groups of four. Pick any first owner and mode. Leave both possible partners and their modes open |

For example `FF-`, `FL-`, `F-F` and `F-L` are one `any` group. Taking the union of leaf coverage before grouping would give the wrong result for a signature already issued.

## Why the minima are exact

For a proposed overhead bound, each useful leaf has a deepest allowable depth d. Assign it a weight `2⁻ᵈ`. By Kraft's inequality a set of leaves fits if and only if the weights sum to at most one. Necessity follows by giving each child half the parent's space. For sufficiency, pair deepest items into parents and promote an unpaired item one level. Rounding up that single item at a level still fits since all shallower items already occupy whole units of the next level. Promotion only decreases cost.

The [search](../checks/paths.py) finds a minimum-weight cover. Pick one uncovered group, try every leaf that covers it, remove all groups covered by that leaf and solve the smaller problem. Cache by the remaining set. Binary search over integer byte bounds finds the first feasible bound. A minimal cover has at most as many leaves as groups because every retained leaf must serve some unique group. After removing unary nodes, g groups therefore need depth at most g−1. [The reported layouts](../results/paths.txt) witness feasibility.

### Independent lower bounds

One byte below each claimed minimum, assign these weights in units of 1/32 of the tree. The [checker](../tests/test_paths.py) evaluates every leaf shape at every eligible depth up to 128. It uses compiled lengths for the executable catalogs and counts CompactSize prefixes separately from the optimizer.

| Goal | Weight per group | Total units |
|---|---|---:|
| `fresh`, separate 48-byte | 2 per FF, 3 per mixed, 4 per LL | 36 |
| `fresh`, other two catalogs | 4 | 48 |
| `partner` | 4 | 48 |
| `alice` | 16 for Alice F, 32 for Alice L, zero for the four other groups | 48 |
| `any` | 16 | 96 |

For each leaf at each eligible depth, the sum of weights of **all** groups it can cover is at most `32 × 2⁻ᵈ`. No tree can cover more than 32 units at that byte bound. Overlap cannot help. Each row needs more than 32 units, proving infeasibility independently of the search. For example, at 281 bytes a full-key `DD-` leaf can be at most one level deep and covers four partner groups worth 16 units. An `FD-` leaf can reach depth three and covers just one partner group worth four.

## How the F allowance changes the optimum

Here the task is explicitly to prepare all 12 alternatives for the same fixed transaction, with no prior cache. Group each plan with the single leaf on which it will be prepared. Reusing an identical signature within that leaf costs one issuance. Assume distinct leaves commit to distinct digests. Duplicate scripts cannot improve the result, since all their assigned plans could use the cheapest copy instead.

1. **One F per owner.** For each owner the four plans containing their F must share one leaf. This requires D for both other owners. Without `DDD` we therefore need `FDD`, `DFD` and `DDF`. Each costs at least 347 bytes of overhead at depth two. Below 334 bytes all three would need depth at most one, which is impossible. `DDD@0` attains 334.
2. **Two F per owner.** At 246 bytes no depth-zero leaf can cover all plans. In units of 1/16 of tree space, charge a baseline of one per FF or mixed plan and two per LL plan. This accounts for 15 of 16 units. For any nonempty subset of plans assigned to a leaf let e be its minimum required space minus the assigned baseline. The checker enumerates all 104 eligible shape/subset combinations. Each has `e ≥ 0`. For any given owner and mode the number of responses saved by reuse on that leaf is at most e. Total savings across all owners and modes are at most 3e. As the tree has at most one extra unit, each F appearing in four plans needs at least three responses. Across all modes at least `24 − 3 = 21` responses are needed. Thus two F per owner cannot suffice at 246.
3. **At 247 bytes** each eligible leaf can use any one response in at most two of the 12 plans. The same subset check proves at least two responses per owner and mode. The four depth-two leaves `FFF FLL LFL LLF` meet these bounds with 12 responses.
4. **Three or more F per owner.** `FFF@2`, three LL pairs at depth three and six mixed pairs at depth four achieve 246 with three F and four L per owner. The `fresh` lower bound already excludes 245 even with unlimited signing capacity.

These proofs count distinct responses across alternative witnesses. They do not model repeated independent transactions, unavailable keys, changing fees, or a guarantee that a particular future signature will be available. [The one-leaf capacity calculation](../COMPARISON.md#how-many-new-messages-can-finish) addresses a different planning horizon.

[mr]: https://bips.dev/360/
[ops]: https://github.com/bitcoin-hashcover/bips/blob/a38ff544a5ccfe96fea45fcbaf6b53d0b0e5ddbd/bip-checkshrincs.md#opcode-semantics
[sighash]: https://bips.dev/342/#common-signature-message-extension
