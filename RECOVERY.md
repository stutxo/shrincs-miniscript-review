# How many spare SHRINCS signatures does a wallet need?

[Planner example](IMPLEMENTATION.md#check-recovery-before-signing) · [Minimum allowances](results/recovery.txt) · [Test spends](results/recovery-spends.txt) · [Reproduce](REPRODUCE.md#recovery-after-issuance)

**A wallet needs to know whose signature was charged, which responses are still usable and which requests the signer will accept again.** Two wallets with the same number of remaining signatures can have different recovery options.

The [previous experiment](UNCERTAINTY.md) kept every early signature. Here the wallet also has to handle a change to a signed output or an interruption after a reservation. These events have different effects even when they cost the same number of slots.

**For a Miniscript implementation**, keep the remaining-use counters on the actual signing material and mode. Record the signed leaf and receipt status alongside the plan. The four tested layouts give the same reserve requirements for composite and separate keys at a fixed tree shape. The key representation still affects witness size and who can authorize recovery.

## The experiment

Alice, Bob and Carol control two outputs under the same 2-of-3 policy. All three can sign the current spend. Only AB, AC or BC will be available for the next spend. The wallet learns that pair and the outcome of the early request together, before it finishes the current spend.

- Each owner starts with at least one stateful use (F). `211` means two for Alice, one for Bob and one for Carol. The first three raw F lengths in the UXMSS(3) test fixtures are 548, 564 and 580 bytes in order.
- Each owner can use stateless recovery (L), with **one L authorized across the entire exercise**, including abandoned issuances. An L is 5,777 bytes. Both modes are available from the beginning.
- Each input witness must fit 7,000 bytes. These limits are wallet policy. The test uses DEFAULT sighash, no annex and the [draft verifier][ops] with 48-byte keys.

| Early outcome | What the wallet still has | What the wallet may do |
|---|---|---|
| Retained, including lost delivery with a verified receipt | All early responses | Reuse the exact bytes on the same message. No extra charge |
| Revised after signing | No response valid for the revised transaction | Keep every charge and plan two fresh witnesses from the new balances |
| Interrupted on the last early request | All earlier responses, plus a reservation with no recorded response | Keep earlier signatures, charge the unresolved reservation and exclude that exact request on the current message |

In this [simulator](reference/simulator.py), an unresolved request blocks that public key and mode for the same digest and hash type. This is a local retry rule. SHRINCS requires [safe state management][state]. Neither Script nor the draft specifies this simulator's receipt policy. A signer that disables the whole F pool, or one that permits a new slot on the same digest, needs a different availability model.

## Why the spare must belong to the right person

Alice issues A.F first. Reduce the change output by one satoshi. With [DEFAULT sighash][outputs] the message changes even on the same leaf. Alice's old signature fails verification on it. The slot stays spent. Four votes remain to fill with at most one L, so the wallet still needs at least three usable F signatures.

| Initial F allowances | Remaining F after revision | Next AB | Next AC | Next BC |
|---|---|---|---|---|
| `211` | `111` | Yes | Yes | Yes |
| `121` | `021` | Yes | **No** | Yes |

With `021` left and AC next, Bob can participate only in the current spend. His two F slots can supply just one vote there. Alice has no F left and Carol has one. The maximum is two F votes, one short. The [interpreter experiment](results/recovery-spends.txt) stops at the planner in this case. It never requests additional signatures to find out.

With `111` left and AC next, use A.F and B.F now, then A.L and C.F. Alice's new F is 564 bytes. For the composite threshold the two completed witnesses cost `1,275 + 6,488 = 7,763` bytes. The abandoned 548-byte response consumes a slot and contributes zero witness bytes.

## What if the transaction stays the same?

Suppose Alice starts with `211` and her A.F reservation is interrupted. BC will sign next. Alice must contribute her remaining F now because she cannot contribute it later.

| Layout | What happens on the current message |
|---|---|
| One threshold leaf | A.F is unresolved on the only leaf. B and C together have only two F uses across both spends. Recovery fails |
| Pair leaves, opening on AB | The AC leaf has a different [signed leaf hash][leaf]. Use Alice's **next** slot on AC with C.F, then B.F and C.L on BC. Both spends fit |

A different proof of the same leaf cannot do this. The signer still sees the same digest. Switching leaves here is possible because no other signature needs to survive. It requires permission for the new signing request.

### Once another response must survive

Start instead with `121`. Alice signs A.F successfully, then Bob's B.F reservation is interrupted. AB will be needed next.

- On the threshold, keep Alice's bytes and finish with C.F. Use A.L and Bob's second F for AB next. Total witness size is 7,763 bytes.
- On an AB leaf, keeping A.F commits the current spend to AB. Bob could finish it with B.L. The next spend still needs A.L, which exceeds the shared allowance. Moving to AC would discard Alice's response.

Here the threshold preserves a choice of partners. In the earlier example a different leaf gave the signer a different message. **The value of an extra leaf depends on which signatures the wallet must keep.**

## Minimum reserves for one early F

The entries are the fewest starting F uses **in total** across the three owners. The first three columns fix Alice as the first signer and add requirements from left to right. The last lets the caller name any first F signer before the wallet selects a leaf. Every guarantee includes every next pair.

| Fixed layout | Retain | Also handle revision | Also handle interruption | All three, any starter |
|---|---:|---:|---:|---:|
| One composite threshold | 3 | 4 | 5 | 5 |
| Three composite pair leaves | 4 | 4 | **4** | 5 |
| One threshold of separate-key selectors | 3 | 4 | 5 | 5 |
| Three separate-key pair leaves | 4 | 4 | **4** | 5 |

The [full results](results/recovery.txt) list every feasible starting allocation that cannot be reduced in any coordinate. For example `122` is useful when Alice has no spare. It works for revisions even though `211` needs one fewer slot in total.

### Why these minima hold

1. **Retain.** With `111`, Alice's F must still work with either partner. A threshold permits this. A pair leaf may have to repeat the same pair, requiring one of them to have a second F. One spare on either member is sufficient.
2. **Revise.** One abandoned F plus three more requires at least four. With the spare on Alice, `211` leaves `111` after the loss. If Alice has no spare, AB next needs Bob to supply F twice and AC next needs Carol to supply F twice. Thus `122` is the other minimal allocation. It works by using B.F and C.F now, then a remaining F with A.L or both remaining F signatures.
3. **Interrupt on one leaf.** If BC is next, the pending A.F cannot be used on either spend. At least one of Bob and Carol must have a spare. Together with the revision rule, this requires two different owners to have spares. With `221` or `212` use B.F and C.F now, then at least one F and at most one L for any next pair. The `122` schedule also works.
4. **Interrupt on pair leaves.** With `211`, start on AB. For AB or BC next, use A.F and C.F on AC now. Finish with A.L and B.F or B.F and C.L respectively. For AC next, use A.L and B.F on AB now, then A.F and C.F. This covers all three cases with four starting F uses.
5. **Any starter.** With only one spare the caller can always name someone else to start. The revision rule then fails for some next pair. Two spares on different owners work for all starters by the cases above. With a pair tree the wallet can choose a partner with a spare when the starter has none.

The [enumerator](checks/recovery.py) checks all 27 allocations with one to three F uses per owner. No larger value can help here. One owner can lose one early use and cast at most one vote on each of two final messages. The [independent schedule test](tests/test_recovery.py) also tries zero balances and two early signatures.

## What if either of two calls can fail?

Fix the signing order before choosing a leaf. The next pair becomes known after a revision or interruption at either call, or after both calls succeed. For each order, match the one-call and two-call plans on **the same first pool and leaf hash**. The earlier decision must work in either history.

| Order known at the start | Minimum initial F allocation | Composite threshold | Composite pairs | Separate selectors | Separate pairs |
|---|---|---:|---:|---:|---:|
| Alice then Bob | `221` | 7,779 | 7,769 | 8,133 | 7,997 |
| Any of the six designated orders | `222` | 7,779 | 7,801 | 8,133 | 8,029 |

Numbers are worst total witness bytes at the minimum reserve. A revision after both signatures costs two F uses before the four final votes. At least five initial F uses are necessary. With exactly five, the three remaining uses must be distributed `111`. Otherwise the next pair could exclude the person with two uses, leaving at most two usable F votes. Hence the two extra slots must belong to the two people who started. Covering every possible starting pair requires at least six in total.

The [search](checks/recovery.py) attains both bounds. With `221`, a revision after A.F and B.F leaves `111`. If Bob's reservation stalls instead, keep A.F and use B.L now. Every owner still has one F for the next pair. The one-call cases work on the same opening leaf. With `222` the wallet can apply this schedule to any designated order. The table does not cover a change of designated partner after the first call.

## How much does recovery cost?

Returning to one early signature, the table uses the smallest total starting stock for Alice first and all three outcomes in each row. It reports the minimum worst sum of both completed input witnesses, in bytes. AB is the shallow pair at depth one. AC and BC are at depth two.

| Layout | Starting F uses | Worst total |
|---|---|---:|
| Composite threshold | `221` | 7,763 |
| Composite pairs | `211` | 7,785 |
| Separate-key selectors | `221` | 8,117 |
| Separate-key pairs | `211` | 8,013 |

The [hand translations](COMPARISON.md#what-does-exposing-a-path-cost) use `pk(shr(X))` for a composite vote and `pk_by_mode(shr(X),shr(RX))` for a vote with separate primary and recovery keys. The composite triple is `multi_a(2,shr(A),shr(B),shr(C))`. For separate keys use `thresh(2,D_A,s:D_B,s:D_C)` with the selectors as D. Each pair uses `and_v(v:X,Y)` with its two votes.

In the four-slot pair recovery on AC then BC, the signature items with prefixes cost `567 + 551 + 551 + 5,780 = 7,449`. Two depth-two composite pair proofs and scripts add `2 × 168` bytes including the other witness fields. With selectors they add `2 × 282`. For the single leaves the corresponding overheads are 157 and 334 per witness.

Holding the stock fixed changes the comparison. At `221` with Alice first, the composite pair tree can open on AB and guarantee 7,753 bytes. The threshold guarantees 7,763. The [results by next pair](results/recovery-spends.txt) show why a comparison of witness sizes should specify the spare capacity too.

## Planner contract and limits

The [reference planner](reference/recovery.py) starts from **pre-issuance** balances. It considers every early commitment that the [retained-response planner](UNCERTAINTY.md) can finish across all next requests. For each possible last signer it computes the following.

- A revision debits all early uses and considers every permitted current leaf again.
- An interruption debits the last reservation separately. If any earlier responses must stay, the current completion must contain all those pools on the original leaf. Exclude the unresolved pool on that leaf. The following message is distinct.
- Retained uses count once in their final witness. Every lost use advances the appropriate counter and counts toward every overlapping allowance. The next F length and each size cap are checked again.

For a fixed observation, each remaining current witness determines the balances for the next request. The cheapest next witness at those balances minimizes their sum. Filtering the resulting schedules by compatibility and taking the least total gives the exact cost for that observation. The wallet can choose this completion after disclosure. It must select its initial commitment beforehand, so one infeasible required observation rules out the opening.

This is a bounded experiment with one observation and two final messages. Only the last early request may be interrupted. A revision abandons the entire early set and changes every relevant digest while preserving eligibility, tree, transaction shape and size limits. An interruption preserves all earlier responses. The model excludes simultaneous failures, repeated revisions, an unavailable signer, unknown counters, conflicting spends and late delivery after replanning. A new plan does not revoke any authorization previously issued. Check the actual digest, ledger, approvals and fee bounds before every issuance. These results establish no relay, confirmation or storage guarantees.

[outputs]: https://bips.dev/341/#common-signature-message
[leaf]: https://bips.dev/342/#common-signature-message-extension
[ops]: https://github.com/bitcoin-hashcover/bips/blob/a38ff544a5ccfe96fea45fcbaf6b53d0b0e5ddbd/bip-checkshrincs.md#specification
[state]: https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX/docs/state.md#store-then-sign
