# Bounds for two spends with one early signature

[Experiment](../UNCERTAINTY.md) · [Enumerating strategies](../checks/uncertainty.py) · [Results](../results/uncertainty.txt)

We optimize worst-case **total input witness bytes** over two distinct fresh messages with the same 2-of-3 tree. The second pair becomes known after one signature on the first message. Each owner has one F and one L. Every input must fit 7,000 bytes. Use the [three finite script catalogs](path-proofs.md#script-catalogs) with fixed keys per owner and mode, no other leaves, DEFAULT sighash and no annex. All 12 pair and mode combinations must be supported from scratch without the size limit. With the limit, two L items cannot fit together.

## Attaining trees

H accepts either mode of a composite key. D selects a primary F key or a separate L key. F and L individually restrict an owner to one mode. A dash omits the owner. Positions are A, B, C. The number after `@` is the proof depth.

```text
Composite threshold
    HHH@0

Separate keys, wallet chooses Alice first
    FFF@1
    LF-@3  L-F@3  -FL@3  DDD@3

Separate keys, any first F signer
    FFF@1
    FL-@4  LF-@4  F-L@4  L-F@4  -FL@4  -LF@4
    DDD@3
```

Each separate-key tree devotes half its space to `FFF` and one eighth to `DDD`. The remaining three eighths hold either three or six mixed pairs. The fallback `DDD` gives full coverage outside the selected schedules. For 48-byte keys the relevant leaves translate to the following [proposed fragments](../IMPLEMENTATION.md#fragment-contract).

```text
F_A = pk_f(shr(A))
L_A = pk_l(shr(RA))
D_A = pk_by_mode(shr(A),shr(RA))

FFF = thresh(2,F_A,s:F_B,s:F_C)
LF- = and_v(v:L_A,F_B)
L-F = and_v(v:L_A,F_C)
-FL = and_v(v:F_B,L_C)
DDD = thresh(2,D_A,s:D_B,s:D_C)
```

With Alice first, issue A.F on `FFF`. For the three possible second pairs AB, AC, BC, choose first witnesses `F-F`, `FF-`, `F-F` respectively. Finish the second request on `LF-`, `L-F` or `-FL` respectively. With the six-pair tree the wallet can relabel this strategy for any starter.

Overhead counts everything in the input witness except the two signature items. For the threshold, all-F and mixed leaves priced below, the item count, script length and control length each take one byte. The table excludes the fallback `DDD`. Each level of depth adds 32 bytes. A triple includes one empty argument.

| Catalog | First leaf overhead | Mixed overhead with chosen starter | Mixed overhead with any starter |
|---|---:|---:|---:|
| Composite | `152 + 5 = 157` | 157 | 157 |
| Separate 48-byte keys | `3 × 56 + 6 + 5 + 32 = 211` | `56 + 58 + 4 + 96 = 214` | `56 + 58 + 4 + 128 = 246` |
| Hypothetical 32-byte components | `104 + 5 + 32 = 141` | `68 + 4 + 96 = 168` | `68 + 4 + 128 = 200` |

Add the first and mixed overheads to `3 × 551 + 5,780 = 7,433` signature bytes including prefixes. The resulting totals are 7,747 for the composite tree, 7,858 or 7,890 for guarded keys, and 7,742 or 7,774 in the component model. The 32-byte figures assume new type-specific check, verify and add opcodes. The [Hashcover tests](../results/uncertain-spends.txt) exercise only 48-byte keys.

## Necessity of the all-F leaf

Four votes require at least one L. Any strategy needing two L signatures in even one case costs at least `2 × (551 + 5,780) = 12,662` bytes in that case. Each construction above beats this without exception. Therefore every improving strategy uses exactly one L and all three F signatures in every case.

Name the first signer Alice by symmetry. If she starts with L, a later BC pair leaves no place for her F. Thus she starts with F. If AB is next, it must use A.L and B.F, so Carol must supply F on the first message. If AC is next, Bob must supply F on the first message. The same A.F response must work with either partner, forcing an initial leaf capable of `FFF`.

## Lower bound when the wallet chooses the starter

Fix the initial leaf. The next AB and AC cases require `LF-` and `L-F`. For BC the next witness can be `-FL` or `-LF`. It can also be `-FF` if the initial leaf supports `FL-` or `F-L`, allowing the sole L to be used now.

For a lower bound, keep the initial leaf and one chosen second leaf for each case. The same leaf may serve several cases. Drop other leaves, contract unary branches and relax the input cap and coverage requirement. This only makes the objective easier. After contraction there are at most four leaves. The possible depth multisets are

```text
(0)  (1,1)  (1,2,2)  (2,2,2,2)  (1,2,3,3)
```

[`lower_bound`](../checks/uncertainty.py) tries every initial shape capable of `FFF` at each possible position, every permitted BC pattern and every assignment of the three second witnesses to positions. At the initial position the script is fixed. At each other position take the cheapest script supporting every pattern assigned there. The signature bytes across both messages are constant, so minimizing first overhead plus largest second overhead suffices. The relaxed minima equal the full-coverage constructions.

## Lower bound when anyone can start

For each possible first signer X and next pair XY, the second witness must use X.L and Y.F. This forces **all six** mixed directions. Let O be the cheapest overhead of any all-F-capable leaf and M the largest of the six cheapest mixed overheads. Even if different starters choose different leaves, the worst total is at least `7,433 + O + M`.

Keep one cheapest all-F-capable leaf and up to six mixed leaves. Contract other branches as above. The resulting depth is at most six. We can continue to use the retained opening leaf for the bound even if contraction made another one cheaper.

For a candidate M, a script at depth d serving n mixed patterns for at most M occupies `2⁻ᵈ` of the tree. Its number of covered patterns per unit of tree space is `n × 2ᵈ`. Let R be the largest such rate over the catalog and depths zero through six. If an opening leaf at depth h can itself serve c mixed directions for at most M, the remaining tree must satisfy

```text
6 − c  ≤  (1 − 2⁻ʰ) × R
```

This counts overlapping coverage optimistically, which is safe for a lower bound. [`any_first_bound`](../checks/uncertainty.py) tries every possible opening and mixed price, keeping those that pass this necessary inequality. Its minimum again equals the attaining layout. For example, with a 48-byte `FFF@1` opening, a mixed overhead ceiling of 245 gives a maximum rate of eight. The remaining half tree could then cover at most four directions. Raising the ceiling to 246 lets it fit all six.

## Independent check

[`test_one_early_signature_bounds`](../tests/test_paths.py) measures compiled scripts for the two executable catalogs and counts length prefixes directly. It tries each affordable opening and recursively covers the outstanding second witnesses using the least tree space. It allows depths through 128 and lets the opening serve as a second leaf whenever it fits the remaining byte budget. All six bounds fit. Reducing any of them by a byte requires more than a whole tree, even without the full-coverage requirement.

These arguments certify the two objectives with **one retained signature** only. The before-signing and after-completion columns compare specified trees. The bounds say nothing about additional script forms, different signature lengths or other proof rules.
