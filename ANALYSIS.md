# Derivations and scope

[Design decisions](DESIGN.md) · [Reproduction](REPRODUCE.md) · [Test transcript](results/verification.txt)

## A. How many fresh requests can finish?

For an explicit maximum over all round counts, see the [sorted capacity formula](COMPARISON.md#how-many-new-messages-can-finish) and [reference calculator](reference/capacity.py). The derivation below gives the feasibility condition it uses.

An owner can supply at most one vote per request. Only fresh signatures count here. Resolve any cached signatures and already fixed choices first. For owner i let `f_i` and `l_i` be conservative available F and L counts. We assume independent pools, one pair of pools per owner. No resource is replenished during this planning horizon.

### Identical requests

For r repetitions of an unrestricted k-of-n threshold, define

```text
D  = r k
SF = Σ_i min(r, f_i)
SA = Σ_i min(r, f_i + l_i)
```

Feasibility is exactly `SA ≥ D`. If feasible, the minimum number of L signatures is `max(0,D − SF)`. Replace the question “can all rounds use F?” with “can they use at most b long signatures?” by comparing this minimum to b.

[Capacity.lean](checks/Capacity.lean) proves the equivalent decision for any finite list of natural-number budgets. `Row` spends one slot from each of k different columns. `Plan` chains r such rows. `Allocate` adds up to `l_i` slots to each column at unit cost, within b overall. Label each owner's consumed slots F first, then L. This realizes an allocated plan using at most b L signatures. Conversely a feasible schedule can allocate exactly its L uses. The proof covers allocation and rows. It presumes the signing system actually has the quoted capacities.

For minimum **total payload**, list each owner's nondecreasing marginal lengths in order, stopping after r entries. Take the cheapest D entries overall, breaking ties in favor of earlier entries for the same owner. This selects prefixes and attains a lower bound on any solution. To realize it, concatenate a block per owner of length equal to their selected count, dealing the positions cyclically to rounds 1 through r. Each round gets k votes. Each block has length at most r, so no owner repeats in a round. Within an owner's assigned rounds issue their prefix in chronological order. [planning.py](checks/planning.py) implements and cross-checks this construction.

This result extends to total witness bytes for a constant envelope and equal per-item prefixes. It does not minimize the largest individual spend or the sum of rounded transaction fees. It assumes no changing fee caps, time restrictions, failed reservations or order-dependent eligibility.

### Overlapping inputs and mode restrictions

Allow each request j to demand `k_j` votes with a fixed eligibility table per owner. Entries can be F only, L only, either or neither. For any subset T of requests, count for each owner the requests allowing F (`dF_i`), L (`dL_i`) or at least one (`dU_i`). An “either” cell contributes once to each of the three counts. Define

```text
D(T)     = Σ_{j in T} k_j
A_i(T)   = min(f_i + l_i, f_i + dL_i, l_i + dF_i, dU_i)
F_i(T)   = min(f_i, dF_i)
missing  = max_T [D(T) − Σ_i A_i(T)]
minL     = max_T [D(T) − Σ_i F_i(T)]     if missing = 0
```

Include the empty set, so both maxima are nonnegative. `missing = 0` is necessary and sufficient for a complete assignment.

**Proof.** Send flow from the source into two nodes per owner with capacities `f_i, l_i`. For each allowed mode connect its node to a shared (owner, request) node, with unit capacity. That shared node sends at most one vote to the request. Each request has an edge of capacity `k_j` to the sink. Use [integral max flow and min cut](https://ocw.mit.edu/courses/18-310-principles-of-discrete-applied-mathematics-fall-2013/3235079dd74eb61e56f41ea2bb595d64_MIT18_310F13_Ch9.pdf#page=4).

Place exactly the requests in T on the sink side of a cut. Other requests contribute `D(all) − D(T)`. For each owner, placing both mode nodes on the sink side costs `f_i + l_i`. Placing just F there costs `f_i + dL_i` after minimizing over the shared nodes. Placing just L there gives `l_i + dF_i`. Placing neither there costs `dU_i` because the shared edge has capacity one. Taking the cheapest placement gives `A_i(T)` and the claimed deficit. Deleting L gives the F-only deficit.

First maximize flow using F alone. Then open the L edges and augment along simple residual paths until no path remains. No path returns to the source, so it cannot lower any previously used source-to-F capacity. F assignments may move between requests. Their total remains maximal, since any larger F subflow would contradict the first optimum. This proves the minimum-L formula and constructs an assignment without enumerating subsets. [batch.py](checks/batch.py) checks all three approaches on small instances.

**Example.** Three 1-vote requests have eligibility `H--, H--, -FF` in A,B,C order, where H permits either mode. With one F each, even the test over all requests gives three available F votes. The first two together can get only one. One L from A suffices. Giving more F or L to B and C cannot resolve the shortfall.

**Boundary.** Fix locks, signer availability and allowed combinations before solving. A tree with only `FFF` and `LLL` leaves has coupled modes. The union of its cells would incorrectly admit FL. A leaf already bound by a signature also restricts the allowed combinations. Branch over these constraints or preserve them in the policy solver. The flow model cannot enforce a size cap that changes eligibility as a counter advances, nor can it infer independent pools from public keys.

## B. What does exposing the modes cost?

### Precisely defined comparison

There are 12 plans, one inactive owner and two independently chosen F or L modes. Every tree must cover all 12 even when a plan has probability zero. A spend uses the cheapest matching leaf. The objective counts one canonical [P2MR witness](https://bips.dev/360/), with no annex or other leaves. In the baseline `H` is a composite 48-byte check accepting either mode. The hypothetical split model uses 32-byte F and L keys, independent verification domains and one-byte check, verify and add opcodes. Signature sizes are unchanged. See the [design](README.md) for why the 32-byte model requires a new specification.

Each family allows one of two script shapes per leaf. `-` omits a signer completely. The composite catalog has 4 leaves. The split catalog has 20, comprising 12 pairs and 8 triples. There are no hybrids, inline alternatives, key aggregation or shared subprograms in this search.

| Shape | Composite bytes | Split bytes | Empty witness slots |
|---|---:|---:|---:|
| `and_v(v:pk(X),pk(Y))` | 100 | 68 | 0 |
| `multi_a(2,X,Y,Z)` | 152 | 104 | 1 |

At depth m up to 7 the overhead excluding both signature items is `104 + 32m` or `157 + 32m` for composite pairs or triples and `72 + 32m` or `109 + 32m` for split pairs or triples. At m ≥ 8 add two bytes for the control length. Add 551 bytes per shortest F and 5,780 per L, including the three-byte length prefixes. The hypothetical component model retains the L discriminator byte.

[layout.py](checks/layout.py) memoizes the best cost for a subset of plans and a starting depth. Either use the cheapest single leaf covering the subset or partition it into two nonempty children at the next depth. Combine by addition for expected costs or maximum for worst cases. This covers unbalanced trees. Assign each plan to a cheapest accepting leaf in any optimal tree. Unassigned leaves can be pruned and unary branches contracted without increasing cost. This gives the recurrence even when leaves overlap. The checker also verifies the returned depths, plan coverage and objective using the actual cheapest matching leaves.

### Results for different objectives

Write `@m` for script depth. Repeated depths use a comma-separated group in parentheses.

| Layout | Leaves | Purpose |
|---|---|---|
| H0 | `HHH@0` | Composite reference |
| HP | `HH-@1 (H-H,-HH)@2` | Composite pairs |
| S4 | `(FFF,FLL,LFL,LLF)@2` | Balanced split |
| S4a | `FFF@1 FLL@2 (LFL,LLF)@3` | Favor FF |
| S6 | `(FF-,F-F,-FF)@2 FLL@3 (LFL,LLF)@4` | Favor FF further |
| R6 | `(LL-,L-L,-LL)@2 LFF@3 (FLF,FFL)@4` | Favor LL |

For the **smallest worst overhead**, H0 gives 157 and S4 gives 173 bytes. For the **smallest worst complete witness**, H0 gives 11,717 and R6 gives 11,696 bytes. Every LL request in R6 has overhead 136. The worst total is lower because paying more on the cheap requests makes room for cheaper proofs on LL. Each objective was optimized separately. The transcript may show a different tied tree.

When the selected pair is uniform and each selected signer independently uses L with probability p, write `x = (1−p)²`. The following are expected differences from H0. For vbytes, take one witness input, fixed transaction body and no other witness. By [BIP 141](https://bips.dev/141/), compare `ceil((W + 2)/4)`, adding marker and flag before rounding. All other weight here is a multiple of four.

| Layout | Δ witness bytes | Δ transaction vbytes |
|---|---:|---:|
| H0 | 0 | 0 |
| HP | 1/3 | `1/3 − x` |
| S4 | 16 | 4 |
| S4a | `(112 − 160x)/3` | `(28 − 40x)/3` |
| S6 | `(208 − 271x)/3` | `(52 − 70x)/3` |

For `0 ≤ p ≤ 1/2`, take the minimum in the relevant column separately for each family. The split family wins on bytes when `x > 7/10` and on vbytes when `x > 27/37`. These give break-even rates of roughly **16.33%** and **14.58%**. For example at 16%, the split optimum saves 0.299 bytes yet costs 0.298 extra vB against the optimized composite. The vbyte result depends on the transaction's weight modulo four. A different hash type, additional inputs or a changed signature-length residue can change it.

**Why the continuous claim follows.** Let `z = p²`. For each layout cost is affine in the class masses `(x,1−x−z,z)` with uniform choices within each class. The independent curve lies in `1/4 ≤ x ≤ 1` and `max(0,1/2−x) ≤ z ≤ (1−x)/3`. These bounds follow from `x+z ≥ 1/2` and `p ≤ 1/2`. Divide this polygon at each crossing of the candidate minima and the bend at `x = 1/2`. On each resulting polygon one candidate is affine and cheapest among the listed candidates. The dynamic program confirms its global catalog optimum at every vertex, using exact rational masses. No other affine layout can beat it inside. This is a computer-checked finite search with a mathematical interpolation argument. The Lean theorems concern capacity only.

### Different correlation, same marginal rate

At p = 20% independent use gives masses `(0.64,0.32,0.04)`. The best split layout costs 3.2 extra bytes. If the same two signers always recover together the masses are `(0.8,0,0.2)`. The split tree `FFF@1 -LL@2 L-L@3 LL-@4 FLF@5 (FFL,LFF)@6` saves 10.6 bytes against H0 and still supports mixed plans. The optimized vbyte difference changes from +1.107 to −2.133. Both examples are sensitivity tests. Neither is a measured wallet workload.

These calculations optimize encoded size after the signer pair and modes have been selected. They assign no price to collecting signatures again, maintaining extra keys or revealing the selected mode combination and tree depth. A wallet must separately check that every required recovery transaction remains affordable.
