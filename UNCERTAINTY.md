# What must be known before a SHRINCS signature is issued?

[Try the planner](IMPLEMENTATION.md#plan-before-the-next-request-is-known) · [Layout bounds](docs/uncertainty-bounds.md) · [Interpreter results](results/uncertain-spends.txt) · [Reproduce](REPRODUCE.md#uncertain-requests)

**If another signature might be needed later, a wallet should check which initial commitments leave a completion for every future it must support.** A wallet can find a plan for each possible future in isolation and still have no safe way to start.

## An example where timing changes the better design

Alice, Bob and Carol control two distinct outputs with the same 2-of-3 policy. The wallet authorizes each person to make one stateful signature (F) and one stateless signature (L) across both spends. Both modes are available from the start. These quotas are wallet policy. Script does not enforce them across spends.

Everyone is available for the first spend. Only one pair will be available for the second. The wallet learns which pair at one of three times.

- **Before** any signature on the first spend.
- **After one** signature, which must remain in the first witness.
- **After completion** of the first spend.

Each input witness must fit 7,000 bytes. The [test encodings](COMPARISON.md#what-does-exposing-a-path-cost) use a 548-byte first F, a 5,777-byte L, DEFAULT sighash and no annex. FF and mixed pairs fit in all layouts below. Two L signatures together exceed the limit. A letter in a spending pattern names a mode in A, B, C order. A dash means that person abstains.

The table gives the **smallest worst-case sum of two input witness sizes**, in bytes. The wallet picks its first signer. The worst case ranges over the three possible next pairs. These are [selected layouts](results/uncertainty.txt), with a separate [optimality proof](docs/uncertainty-bounds.md) for the middle column's best designs.

| Keys and layout | Before | After one | After completion |
|---|---:|---:|---:|
| Composite keys, one threshold leaf | 7,747 | **7,747** | 12,976 |
| Composite keys, three pair leaves | **7,737** | 12,934 | **12,966** |
| Separate 48-byte keys, one selector per owner in one leaf | 8,101 | 8,101 | 13,330 |
| Separate 48-byte keys, three pair leaves | 7,965 | 13,162 | 13,194 |
| Separate 48-byte keys, four fixed-mode leaves | 7,923 | 7,923 | 13,156 |
| Separate 48-byte keys, tree favoring Alice | 7,858 | 7,858 | 13,306 |
| Separate 48-byte keys, symmetric mixed pairs | 7,890 | 7,890 | 13,154 |

With composite keys, splitting the threshold into pair leaves saves 10 bytes if the next pair is known before signing. When the information arrives after one signature, splitting costs **5,187 extra bytes** in the worst case. The key type and the starting balances are identical.

### How one early signature keeps the cheaper plan available

Use `multi_a(2,shr(A),shr(B),shr(C))`. Alice signs the current transaction in F mode. Once the wallet learns the next pair, it chooses the second signer for the current transaction.

| Next pair | Finish the current spend | Next spend | Total |
|---|---|---|---:|
| AB | `F-F` | `LF-` | 7,747 |
| AC | `FF-` | `L-F` | 7,747 |
| BC | `FF-` | `-LF` | 7,747 |

Each row uses three F signatures and one L. The threshold overhead is 157 bytes per witness. The two serialized signature item sizes are 551 and 5,780 bytes. Thus `2 × 157 + 3 × 551 + 5,780 = 7,747`. Alice's first response can stay in the current witness in every row because the current transaction and signed leaf stay fixed. The second transaction always needs fresh responses.

Now use three pair leaves. Put BC at depth one and AB and AC at depth two. The two-check script in each leaf is `and_v(v:pk(shr(X)),pk(shr(Y)))`. Its overhead is 136 or 168 bytes including the proof. The first signature commits to the [executed leaf][sig]. If the next pair is the same pair, both people must sign twice. That consumes both L allowances. The cheapest way to prepare for this case is to start on BC. Two mixed BC witnesses cost `2 × (136 + 551 + 5,780) = 12,934`. If AB or AC will sign next, the wallet can still finish BC with FF.

### A simple test when only one L use is authorized

There are four votes to fill and only three F uses. Under a shared allowance of one L, **all three F uses must appear on every successful path**.

Suppose Alice must sign first. Starting with Alice's L fails when BC is the next pair. Alice would have no way to contribute her F as well. Starting with Alice's F works exactly when the chosen leaf lets her finish with either Bob's F or Carol's F, assuming the necessary mixed pairs are available for the next spend.

- If AB is next, Alice must use L then. Bob's F must be saved, so Carol must finish the current spend.
- If AC is next, Bob must finish the current spend.
- If BC is next, either choice works.

For the tested catalogs this means one affordable leaf supporting `FFF`. A threshold, a selector leaf and a mode-restricted all-F leaf all qualify. No pair leaf qualifies. The rule concerns **a particular early key, mode and signed leaf**. An owner may have several eligible leaves, each requiring its own signing decision.

If the next pair will be learned only after the current spend is complete, it can always be the same two people again. No layout can guarantee both spends under the single-L allowance. The [batch planner](SHARED.md) still finds a feasible schedule for each known pair separately.

### A missing detail can change the required witness limit

Keep the composite threshold and take Carol offline for both requests. The next spend will require either Alice's F or Bob's F, with the other signer free to use either mode. The wallet learns which requirement applies only after the current spend.

If the requirement were known, two mixed witnesses at 6,488 bytes each would work. Without that information the first spend must preserve **both** F slots. It needs LL now at 11,717 bytes, followed by FF at 1,259. The two schedules have the same total size. Under the 7,000-byte limit each future is individually feasible and no initial witness works for both. The [peak test](tests/test_uncertainty.py) checks both the required size and the failure under the cap.

## The cost of letting anyone start

The optimal layout can change when the first F signer is supplied by the caller. Here the wallet must be ready for **any** of Alice, Bob or Carol to start. It still learns the next pair after that signature.

| Minimum worst two-spend bytes, within the [catalogs](docs/path-proofs.md#script-catalogs) | Wallet picks the starter | Any first F signer |
|---|---:|---:|
| Composite 48-byte keys | 7,747 | **7,747** |
| Separate 48-byte keys with mode guards or selectors | 7,858 | 7,890 |
| Hypothetical 32-byte component keys, size model only | **7,742** | 7,774 |

The hypothetical keys save five bytes when the wallet chooses the starter. They cost 27 extra bytes when all three starters must work. The result depends on the assumed native check opcodes and key lengths. All [executed transactions](checks/uncertain_spends.py) use full 48-byte keys.

In the separate-key layout favoring Alice, the total rises from 7,858 to 8,074 if Bob or Carol starts. Moving the six mixed pairs to equal depths costs 32 bytes more for Alice and saves 184 bytes in the worst case. See the [hand translations and lower bounds](docs/uncertainty-bounds.md).

## A rule for implementers

Keep the [proposed key type](COMPARISON.md#what-changes-in-the-type-system) and the wallet's remaining-use counters separate. A composite check and a guarded pair can have identical remaining F and L counts. A planner still needs to know which witnesses can reuse the same issued response. Store the pool debits, the signed leaf and the alternatives that remain compatible with that commitment. A single maximum signature count for the expression loses this information.

For each observed request and remaining usage vector, group complete canonical witnesses by the action that must be fixed now. Before disclosure that action may be empty, a set of retained signatures on a single leaf, or the complete current witness.

1. For every proposed action, check **each** possible next observation.
2. After that observation, select the cheapest compatible completion that still has a strategy for its remaining requests. Use only facts revealed at this point.
3. Charge every signature in the current witness exactly once. Carry that updated usage vector into the selected future. Each mutually exclusive future starts from its own copy.
4. Score the action by its worst outcome and choose the best action. If even one observation has no continuation, discard that action.

The [reference implementation](reference/uncertainty.py) does this recursively with the [shared budget rules](SHARED.md#the-planning-rule). At a terminal request it checks whole witnesses directly. Inductively, an action is feasible exactly when every observation admits a compatible witness and a feasible child strategy. This gives the minimum worst total by adding the current cost to the child value, maximizing over observations and minimizing over actions. For peak bytes replace addition with maximum. For L uses add only the L count. Each objective gets its own strategy.

A single initial intersection of known-batch answers is insufficient for longer horizons. Consider one mandatory B signature, then a choice of A.F or A.L, then an unknown request requiring exactly one of those modes. A has one use of each. Both known batches agree on B. If the last requirement stays hidden through A's choice, no strategy works. The [test](tests/test_uncertainty.py) checks both disclosure times.

## Limits

The [recovery experiment](RECOVERY.md) relaxes the retention assumption for one observation. It checks a transaction revision and a reservation that produced no recorded response.

- All cases are supplied explicitly. Only the next observation becomes known. Futures are alternatives, never invitations to sign every branch.
- Each stage represents a distinct fresh message with fixed signed fields, apart from selecting its leaf. The test holds the tree and transaction fixed within a stage. In a real signing flow verify the [actual digest and key version][ops] before reusing any response.
- The model requires every early signature to be retained. It excludes abandoned partial signatures, changes to the current transaction, competing reservations and unlisted changes to signer availability. Replan from the actual ledger if a premise changes. [Persist state before issuing F][state].
- These are bounds on input witness bytes and authorized uses. They give no assurance of transaction fees, chain maturity, wallet integration, secure storage or relay.

[sig]: https://bips.dev/342/#common-signature-message-extension
[ops]: https://github.com/bitcoin-hashcover/bips/blob/a38ff544a5ccfe96fea45fcbaf6b53d0b0e5ddbd/bip-checkshrincs.md#specification
[state]: https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX/docs/state.md#store-then-sign
