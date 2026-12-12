# What can still change after one person signs?

[Key-type comparison](COMPARISON.md) · [Exact bounds](docs/path-proofs.md) · [Tree search](checks/paths.py) · [Hashcover results](results/path-spends.txt) · [Reproduction](REPRODUCE.md#threshold-paths)

Suppose Alice, Bob and Carol control a 2-of-3 policy. Each can sign in stateful mode F or stateless mode L. Alice has one authorized F use left. She signs expecting Bob to finish. Bob might need L, or Carol might need to take his place. **Which alternatives can still use Alice's response?**

Every tree below can make all 12 choices from scratch, three pairs times four mode assignments. The difference appears after the first signature commits to a [leaf hash][sighash]. A wallet can test this before signing by grouping together the choices that must still be possible on one leaf.

## Choosing a design

The [shared-budget experiment](SHARED.md) asks how these layouts behave across three distinct messages with a per-spend size limit. Here the focus is on keeping alternatives open for a single transaction.

The [timing experiment](UNCERTAINTY.md) combines both questions. It measures what an early commitment costs when the next signer pair becomes known midway through the current spend.

- **Same authority in both modes.** Use one composite SHRINCS key per person and one `multi_a` leaf. It gives the lowest worst-case overhead in every column of this comparison.
- **Separate credentials, pair known.** Use three pair leaves with two inline selectors each. Any partner in the *chosen pair* can switch modes. The design saves 52 to 84 bytes per witness over one six-key threshold leaf. Changing partners requires another signature from whoever signed first.
- **Separate credentials, Alice always starts when involved.** Split only Alice's mode across two leaves and use inline selectors for Bob and Carol. The other two can still finish in either mode after Alice signs. This saves 17 to 19 bytes per witness. A Bob-and-Carol spend remains possible.
- **Separate credentials, any person may start before a partner is known.** Use one threshold leaf with three inline selectors. Each first signer keeps all four ways to finish.

These are results for [specific script catalogs](docs/path-proofs.md#script-catalogs), a fixed transaction and no annex. Different custodians, conditions and disclosure requirements can rule out particular designs.

## The price of each guarantee

Each entry is the **minimum possible worst-case overhead** in serialized witness bytes. Overhead includes the script, control block, all empty items, counts and their prefixes. Add the two complete signature items, including their own length prefixes, to get the input witness size. This isolates the cost of the layout as the next F length changes.

| Key representation | All 12 from scratch | Partner fixed, mode open | Alice starts, partner open | Anyone starts, partner open |
|---|---:|---:|---:|---:|
| Three composite 48-byte keys | 157 | 157 | 157 | 157 |
| Six separate 48-byte keys with mode restrictions | 246 | 282 | 317 | 334 |
| Six hypothetical 32-byte component keys | 173 | 220 | 229 | 239 |

The two middle columns ask different questions. The partner column allows any first signer but fixes the partner before issuance. The Alice column requires full flexibility after Alice starts and ordinary from-scratch coverage when she is absent. The [32-byte model](COMPARISON.md#what-changes-in-the-type-system) assumes new verifier domains. Every executed key is 48 bytes.

### Read a tree by hand

Letters are in Alice, Bob, Carol order. `H` is a composite key. `D` selects F under a primary key or L under a different full key. `F` and `L` restrict a participant to that mode. A dash in a leaf omits the owner. A dash in a spend marks an abstention. `@d` gives the depth.

| Layout | One tree | What can follow Alice's F? |
|---|---|---|
| Composite | `HHH@0` | Bob F, Bob L, Carol F or Carol L |
| Pair chosen | `DD-@2 D-D@2 -DD@1` | After choosing `DD-`, Bob F or Bob L |
| Alice first | `FDD@1 LDD@1` | After choosing `FDD`, all four |
| Any first signer | `DDD@0` | All four, with that guarantee for Bob and Carol too |
| Fixed modes per leaf | `FFF@2 FLL@2 LFL@2 LLF@2` | On `FFF`, Bob F or Carol F. On `FLL`, Bob L or Carol L |

For example, define the following abbreviations for the [proposed fragments](IMPLEMENTATION.md#fragment-contract).

```text
D_A  = pk_by_mode(shr(A),shr(RA))
F_A  = pk_f(shr(A))
L_A  = pk_l(shr(RA))

DD-  = and_v(v:D_A,D_B)
FDD  = thresh(2,F_A,s:D_B,s:D_C)
LDD  = thresh(2,L_A,s:D_B,s:D_C)
DDD  = thresh(2,D_A,s:D_B,s:D_C)
```

Each D occupies 107 script bytes. `DD-` needs 214 bytes because the first check becomes `CHECKSHRINCSVERIFY`. At depth two its overhead is `1 + (1 + 214) + (1 + 65) = 282`. With a shortest F and an L, the whole witness is `282 + 551 + 5780 = 6613` bytes. The same votes in `DDD` cost 6,665. The [negative test](checks/path_spends.py) keeps the same unsigned transaction and replaces Alice's signature for `D-D` with her response for `DD-`. Hashcover rejects it.

## How many F slots does one transaction need?

For a normal spend, issue only the two selected responses. The following **stress test** asks a different question. Suppose all 12 alternative witnesses for the *same* transaction were explicitly requested in advance. Count a response once for each distinct combination of material, mode and signing digest. Reuse its bytes wherever they verify. Give each owner the same F allowance and sufficient L budget.

For separate 48-byte keys the exact tradeoff in this catalog is

| F uses available per owner | Lowest achievable peak overhead | One attaining tree | F + L responses across all 12 choices |
|---|---:|---|---:|
| 1 | 334 | `DDD@0` | 3 + 3 = 6 |
| 2 | 247 | `FFF FLL LFL LLF`, all at depth two | 6 + 6 = 12 |
| 3 or more | 246 | `FFF@2`, three LL pairs at depth three and six mixed pairs at depth four | 9 + 12 = 21 |

At zero F uses per owner the required F choices cannot all be produced from scratch. With one composite key per owner, `HHH` needs one F and one L response each for all 12 choices, at 157 bytes of overhead.

**One byte of extra peak overhead can save nine responses across the full set, including one F slot per owner.** This is a comparison of maxima. The cost of a specific spend may change by more. For example, an LL pair at depth three uses 216 bytes of overhead. An LL spend in a depth-two `FLL` leaf uses 247. The complete LL witnesses are 11,776 and 11,807 bytes respectively.

Ties matter too. A tree of twelve fixed pairs also reaches 246 bytes of peak overhead but consumes 24 responses across all choices. The ten-leaf construction reaches the same peak with 21. A compiler optimizing size alone can overlook that distinction. [Proof and independent checks](docs/path-proofs.md#how-the-f-allowance-changes-the-optimum).

## What the planner should track

Before issuing a scarce signature, record the requested first key and mode, the permitted partners and modes, and the transaction fields that have to stay fixed. For each candidate leaf, list the completions supported by that leaf. Keep a leaf only if it covers the **whole requested group**. The union across leaves answers the weaker from-scratch question.

Then check actual availability, remaining budgets, timelocks and fee limits. A structurally possible completion still needs an eligible signer. A changed fee or sequence can invalidate the first response even within one leaf. The [capacity calculator](reference/capacity.py) counts fresh messages on one leaf. The [response sets](IMPLEMENTATION.md#check-a-proposed-leaf-before-anyone-signs) count distinct commitments across alternative witnesses of a single transaction. Never add capacities for shared signing material across leaves.

The [experiment](checks/path_spends.py) used seven concrete trees, 88 accepted witnesses and one intentionally stale response. A tree may support a vote pattern more than once. Hashcover checked each supported leaf and pattern, including the overlaps. Only the selected synthetic workloads were signed. The [simulator limits](IMPLEMENTATION.md#test-issuance-separately) apply. These results do not establish relay acceptance or a safe production signing protocol.

[sighash]: https://bips.dev/342/#common-signature-message-extension
