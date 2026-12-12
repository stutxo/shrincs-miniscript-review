# Implementing SHRINCS leaves in Miniscript

[Try the example](README.md#try-the-planner) · [Portable fixtures](vectors/README.md) · [Design rationale](DESIGN.md) · [Limits of the Hashcover tests](REVIEW.md)

This is a proposed subset for [SHRINCS v0.2.0][shr], the pinned [opcode draft][ops] and [P2MR][mr]. The [Python compiler](reference/script.py) and [planner](reference/planner.py) are small enough to port independently. They accept synthetic public data, contain no signing operation and implement no consensus changes. Never fund these examples.

## Start with one vote

Implement `pk(shr(A))` first. A single 48-byte public key accepts either one stateful FXMSS signature (F) or one stateless SLH-DSA signature (L). The witness contains **one** of these. Putting both on the stack fails cleanstack in `pk/both`. Keep the following data separate.

| Data | Where it belongs | Example |
|---|---|---|
| Verifier and public bytes | Typed key in the expression | SHRINCS, 48 bytes |
| Which modes may satisfy a check | Compiled fragment | Both for `pk`, F only for `pk_f` |
| Who counts as one vote | Wallet policy | A and RA occupy the same threshold position |
| Lifetime limits and next available sizes | Authoritative signer, by material and mode | UXMSS(3) offers 548, 564, 580, 580 bytes in order |
| Fresh issuance | One selected plan | `{A.F: 1, B.L: 1}`, or just `{B.L: 1}` if A is cached |
| Execution charge | Every nonempty check, including cache hits | 75 for F, 750 for L |

A number of signatures remaining is useful as a signer quote. It is unsafe as a static Miniscript type property. The same material can appear in multiple outputs and off-chain requests. A 564-byte cap can exclude the next F even with two slots left. A wallet can identify each pool by an opaque signer identifier and a mode. Resolve aliases across descriptors before adding usage counts. Only the signer can establish the state of that pool.

### Minimal port into an existing implementation

The code locations below refer to Hashcover `f546324`. Keep existing Bitcoin descriptor meanings stable.

1. **Gate the context.** Introduce an explicit draft context and typed key provider. The pinned [descriptor adapter][desc] resolves integer key references through ordinary public keys. Carry SHRINCS bytes in a separate variant. Reject unrecognized combinations of key, verifier, opcode and context. In particular, a nonzero 32-byte key selects draft unknown-key semantics. The [32-byte comparisons](ANALYSIS.md#b-what-does-exposing-the-modes-cost) require new schemes.
2. **Parse and emit.** Extend [fragment and context handling][frag], the type and length tables in [miniscript.cpp][types], text parsing, script production and recognition together. Preserve exact key order and minimal pushes. Compare all 16 compiled byte strings and leaf hashes against [leaves.json](vectors/leaves.json). Require byte-for-byte re-emission from any reverse parser. Ownership and usage metadata cannot be recovered from Script.
3. **Measure.** Replace fixed Schnorr assumptions in [size accounting][size] with verifier-specific bounds. Track peak stack, element sizes, conditional locks and validation cost for each alternative. Preserve the other [BIP 379][ms] checks. Test both CompactSize boundaries below.
4. **Plan using quotes.** Implement a side-effect-free counterpart to [ProduceInput][produce]. Pass eligible modes, slots, exact sizes and verified cache entries. Return a template and a list of prospective requests. Compare against [plans.json](vectors/plans.json) before connecting a signer.
5. **Integrate deliberately.** The pinned [wallet adapter][wallet] lacks P2MR signing. Give final issuance a separate operation. Verify the resulting bytes and transaction with the intended flags. Run [the adapter](vectors/README.md#replay-with-the-draft-interpreter) against all 214 cases. Then test durable state, PSBT handling, chain maturity and relay independently.

## Fragment contract

The notation below is local to this repo. `K` stands for `shr(label)` and `P` for its minimal push `30 || public_key` in hex. Labels and owner IDs match `[A-Za-z][A-Za-z0-9_]*`. Numbers are canonical positive decimal. The reference parser accepts no whitespace. The registry maps a label to exactly `hex` (96 hex characters) and `owner` (a vote ID). Every referenced key must have distinct bytes. Each vote has a distinct owner, and two keys in the same vote must share that ID. This is a local policy check. Honest metadata and independent custody require separate verification.

Use `C` = `CHECKSHRINCS` (`d2`), `V` = `CHECKSHRINCSVERIFY` (`d3`) and `A+` = `CHECKSHRINCSADD` (`d4`). Numbers in angle brackets are minimally pushed Script numbers. `<5777>` is `02 91 16`. Script names omit `OP_`. CSV means `CHECKSEQUENCEVERIFY`.

| One-item terminal X | Script | Signed alternatives |
|---|---|---|
| `pk(K)` | `P C` | F, L |
| `pk_f(K)` | `SIZE <5777> LESSTHAN VERIFY P C` | F |
| `pk_l(K)` | `SIZE 1 <5777> WITHIN NOT VERIFY P C` | L |
| `pk_cap(K,b)` | `SIZE <b> LESSTHANOREQUAL VERIFY P C` | Complete element length ≤ b, 548…5778 |
| `pk_later(K,t)` | `SIZE <5777> GREATERTHANOREQUAL IF <t> CSV DROP ENDIF P C` | F, or L with a block delay t, 1…65535 |
| `pk_by_mode(K,R)` | `SIZE <5777> LESSTHAN IF P ELSE P_R ENDIF C` | F under K, L under R |

For these terminals propose **B** with `o n d u` and `s e` under the [Miniscript signature assumptions][ms]. Each consumes one item. A satisfaction needs a nonempty signature and leaves exactly 1. The unique unsigned dissatisfaction is the empty vector ε, which leaves false. Every guard preserves ε. Invalid nonempty signatures abort. A length check alone cannot validate a signature. The verifier enforces the encoding and key. The two eligible signed choices do not establish signature uniqueness or prove cryptographic security.

| Other supported shapes | Type and compilation rule | Canonical arguments, bottom to top |
|---|---|---|
| `v:T` within `and_v`, where T is `pk`, `pk_f`, `pk_l` or `pk_by_mode` | V, retain the guard or selector and replace the final C with V | One signature, no dissatisfaction |
| `Y = or_d(pk_f(K),pk_l(R))` | Bdu, emit F child, `IFDUP NOTIF`, L child, `ENDIF` | F uses `[F]`, L uses `[L,ε]`, false uses `[ε,ε]` |
| `multi_a(k,K1,…,Kn)` | Bdu, `P1 C P2 A+ … Pn A+ <k> NUMEQUAL` | Reverse key order, exactly k signatures and ε elsewhere |
| `thresh(k,X1,s:X2,…,s:Xn)` | Bdu, `s:` uses `SWAP` on a Bo child | Reverse child order, exactly k satisfied children |
| `thresh(k,Y1,a:Y2,…,a:Yn)` | Bdu, `a:` uses `TOALTSTACK … FROMALTSTACK` | Reverse the groups, preserve order inside each Y |
| `and_v(v:T,Z)` | Concatenate the V child and Z, which is X, Y or `older(t)` | Arguments of Z followed by T's signature. `older` needs none and emits `<t> CSV` |

For `thresh` the first child must be Bdu and later children Wdu. Append `ADD` after every later wrapped child, then `<k> EQUAL`. The variable argument count of Y rules out `s:`. The reference restricts thresholds to one family at a time. Require `1 ≤ k ≤ n`. It limits `multi_a` to 999 keys and conservatively reserves three transient stack positions beyond the maximum argument count for `thresh`. These subset restrictions leave general descriptor parsing, reverse parsing, type inference and arbitrary recursion open.

### Timelocks are per path

For block CSV require version ≥ 2, sequence bits 31 and 22 clear and the low 16 bits ≥ t. Attach that constraint only to the L satisfaction of `pk_later`. Treat it as a possible relative height lock during compositional timelock checks. `older` requires it on every path through that fragment. Track [BIP 68][b68] separately for the whole input. The [node tests](results/regtest.txt) confirm that sequence 144 delays F too, even if the guard skipped [CSV][csv]. A plan does not check chain age.

## Plan one input

`plan(request)` accepts the structure in [mixed.json](examples/mixed.json). The request contains public `keys`, an `expression`, a `context` and a list of `offers`. Optionally set `max_witness_bytes` for this input. Malformed inputs raise `ValueError`. Unsatisfied constraints return `unavailable` with no fresh requests.

- `context` supplies the caller-computed 32-byte lowercase hex `digest`, unsigned 32-bit transaction `version` and input `sequence`, P2MR tree `depth` (0…128) and `hash_type` (0 for DEFAULT or 1 for ALL). Use a single hash type for this subset. The caller must establish that the digest, leaf, prevouts and transaction agree. The fixture checker independently recomputes the digest for its fixed transaction shape.
- An offer contains `key`, `mode`, total element `length` and either `remaining` or `cached_for`. Positive remaining capacity authorizes consideration for one new use. An absent or zero offer supplies none. Omit F when state is uncertain. The reference accepts unsigned 64-bit F counts and limits L quotes to the draft's 2⁴⁰ lifetime budget. Apply the actual remaining budget and any stricter operational limits before quoting. No fallback is inferred from exhaustion.
- `cached_for` names a digest for an already verified response under that key and mode. An exact match supplies a zero-issuance choice with full witness bytes and execution cost. A stale entry is ineligible. Supply at most one fresh quote and one cache entry per key and mode. The planner receives no signature bytes and cannot authenticate a cache claim.
- `encoding_range` gives the smallest and largest canonical witnesses for the context and script, before filtering by offers or the input budget. Its endpoints allow all draft encodings consistent with those constraints. A particular key's profile may attain neither. A null range means no legal encoding in that context.
- `planned` describes a template. `arguments` are in witness order, with `null` for ε. `votes` are in script order. `fresh_requests` identify the signatures still needed, and `uses` counts them per key and mode. Never treat the template as authority to issue.

The example chooses `FL-`. The shortest encoding permitted by the script is 1,259 bytes. The cheapest one currently offered is **6,488 bytes**. The largest encoding for this context is 11,717. Lowering the limit by a byte makes the request unavailable. Allowing C one fresh 548-byte F gives `F-F` at 1,259. These choices leave every input quote unchanged.

### Cost and selection

For F, the indicator byte b implies depth `d = 255 − b` in 1…255. Its raw size is `531 + ceil(min(d,64)/8) + 16d`. For L, b is 255 and the raw size is 5,777. A nondefault hash type adds one byte. An explicit zero suffix is invalid. A fee estimator covering both settings must include the possible suffix. Use the [pinned draft rules][ops] for the 0x03 signing extension and the `bitcoin/tapscript` verification context.

Let `p(n)` be the number of bytes to encode n as CompactSize. For m arguments, script S, and control length `c = 1 + 32 × depth`, with no annex, compute

```text
W = p(m+2) + sum(p(len(arg)) + len(arg)) + p(len(S)) + len(S) + p(c) + c
validation charge = 75 × F votes + 750 × L votes
validation allowance = 50 + W
```

An empty item costs one byte. A nonempty item here costs its length plus three. Depth 7 to 8 adds 34 bytes. Going from 250 to 251 arguments adds two bytes to the item-count prefix alone. Check total transaction weight and actual fees after assembling all inputs.

For this restricted grammar, start from the all-empty argument cost and pick the cheapest permitted option per owner. Replacing ε costs `length + 2` extra. For a paired F subtract one more byte because it also removes the second ε. Select the k smallest increments, breaking ties by fewer fresh uses then earlier slot. A paired F always costs less than a paired L and can only reduce the count prefix. Thus a count boundary cannot reverse their order. Taking the largest increments instead gives the upper encoding bound. The all-empty baseline is accounting only, including on paths where a signature is mandatory.

This argument uses independent owners and a single fixed leaf. For multiple inputs or future requests retain alternatives with their entire usage vectors. The [two-request counterexample](DESIGN.md#why-cheapest-first-can-fail), [flow model](checks/batch.py) and [changing caps](REVIEW.md#one-correction-to-the-planning-model) show where local minimization stops working.

## Check a proposed leaf before anyone signs

Use the [2-of-3 path model](PATHS.md) to filter a known tree by a group of alternatives. The first signer here is Alice in mode F. The pair tree lets Bob choose F or L. Keeping Carol available as well requires a different layout.

```python
from checks.paths import common_leaves

pair_tree = ("-DD", ("DD-", "D-D"))
alice_first = ("FDD", "LDD")
bob = ["FF-", "FL-"]
either = bob + ["F-F", "F-L"]
assert common_leaves("separate", pair_tree, bob) == [(282, "DD-", 2)]
assert common_leaves("separate", pair_tree, either) == []
assert common_leaves("separate", alice_first, either) == [(315, "FDD", 1)]
```

Results are sorted by structural overhead, leaf name and depth. This is a static filter for the [specified catalogs](docs/path-proofs.md#script-catalogs). Before issuing anything, plan each required continuation against actual public keys, the same transaction and leaf, and the relevant signer quotes. Check that the first response is reusable and every permitted witness fits its limit.

To count fresh requests across **explicitly requested alternatives**, keep the set of commitments per pool until the plan is settled. The following example assigns two witnesses to one leaf and a third to another. Alice needs two F issuances across the three alternatives.

```python
from checks.paths import response_sets

assigned = [("DD-", "FF-"), ("DD-", "FL-"), ("D-D", "F-F")]
needed = response_sets("separate", assigned)
assert needed["A", "F"] == {"DD-", "D-D"}
assert sum(map(len, needed.values())) == 5
```

This model assumes fixed keys per shape, a single fixed transaction and no prior cache. In a wallet, resolve labels to actual signing material, substitute exact signing digests and hash types for the shape names, and remove verified cache hits. Union the response identities before counting. Different leaf assignments may use different pools, so keep each feasible assignment intact. A hypothetical alternative is never permission to issue.

## Calculate capacity before requesting a quote

The [fixed-leaf calculator](reference/capacity.py) accepts a budget snapshot keyed by the 48 public bytes. An F run is a pair of raw signature length and remaining count, in issuance order. The caller trims the profile to the authorized remaining prefix. Pass an empty tuple if F is unavailable. Set the L count to zero unless L is eligible and budgeted. The answer concerns new messages with identical eligibility. Read [the assumptions and proof](COMPARISON.md#how-many-new-messages-can-finish) before combining policies.

```python
import json
from pathlib import Path
from reference.capacity import Budget, analyze

example = json.loads(Path("examples/mixed.json").read_text())
keys = example["keys"]
pub = {k: bytes.fromhex(v["hex"]) for k, v in keys.items()}
# Reuse the example's keys with a different, hypothetical budget.
remaining = {
    pub["A"]: Budget(((548, 1), (564, 1), (580, 2))),
    pub["B"]: Budget(((548, 1),), 1),
    pub["C"]: Budget(((548, 1),), 1),
}
result = analyze(example["expression"], keys, remaining)
assert (result["max_fresh"], result["only_f"], result["only_l"]) == (4, 2, 1)
```

## Analyze a nested policy

Use [the nested calculator](reference/composition.py) for read-once trees of `and_b`, `or_b` and `thresh` over the one-item terminals. It takes `a:` on every later child. It returns a separate policy object because a flat list of signers would lose the grouping. Each satisfaction of the inner AND supplies one vote to the outer threshold.

```python
from reference.capacity import Budget
from reference.composition import analyze_tree, compile_tree, completions

keys = {k: {"hex": f"{i:096x}", "owner": k} for i, k in enumerate("ABCD", 1)}
expr = "thresh(2,pk(shr(A)),a:pk(shr(B)),a:and_b(pk(shr(C)),a:pk(shr(D))))"
tree = compile_tree(expr, keys)
one = Budget(((548, 1),))
two = Budget(((548, 1), (564, 1)))
budgets = {pub: one if k in "AB" else two for k, pub in tree.public.items()}
report = analyze_tree(tree, budgets, horizon=2)
assert report.max_fresh == 2
assert report.costs[1].byte_schedule == ("FF--",)
assert report.costs[2].byte_schedule == ("F-FF", "-FFF")
assert report.costs[2].witness_bytes == 3770

# A different snapshot with both modes authorized.
mixed = {pub: Budget(((548, 1),), 1) for pub in tree.public.values()}
report = analyze_tree(tree, mixed, horizon=3)
assert (report.max_fresh, report.only_f, report.only_l) == (3, 1, 1)
assert [row.min_long for row in report.costs] == [0, 0, 1, 4]
assert [row.witness_bytes for row in report.costs] == [0, 1319, 8417, 25973]
offers = [
    dict(key=k, mode=m, length=n, remaining=1)
    for k in keys for m, n in [("F", 548), ("L", 5777)]
]
assert completions(tree, offers, "00" * 32) == 20
assert completions(tree, offers, "00" * 32, require=["A.F"]) == 6
```

`costs[r]` describes r distinct fresh messages under [fixed conditions](COMPOSITION.md#when-the-capacity-rule-works). The table stops at the smaller of the horizon and capacity. Use `horizon=0` to skip cost optimization. Each row optimizes total witness bytes and separately reports the fewest L uses. The schedule realizes the byte minimum. Its first word can change with r. Words are in terminal order. Map each mode to that terminal's actual public key before debiting a pool.

`completions` answers a single-message question with the same offer format as `plan`. It counts canonical patterns containing every required label. A requirement filters patterns without authenticating a response. Supply verified cache entries for any responses already issued and account for their debits before quoting again. Neither query signs or reserves. The nested prototype shares the terminal encoder with the flat planner and has its own parser. The JSON planner and `preview` still accept only their original grammar.

## Plan several fresh messages

Use [the batch planner](reference/shared.py) for a short, ordered list of distinct fresh signing messages. A `Request` contains one expression or a binary tuple of subtrees. Each leaf accepts the flat or nested syntax above. The planner enumerates whole leaves and debits the same public-key and mode pool wherever it appears. The [worked comparison](SHARED.md) explains why summing leaf capacities and merging per-owner mode lists can both overestimate the result.

```python
from dataclasses import replace
from reference.capacity import Budget
from reference.shared import Allowance, Request, analyze_batch

keys = {k: {"hex": f"{i:096x}", "owner": k} for i, k in enumerate("ABC", 1)}
pub = {k: bytes.fromhex(v["hex"]) for k, v in keys.items()}
tree = "multi_a(2,shr(A),shr(B),shr(C))"
budgets = {p: Budget(((548, 1),), 1) for p in pub.values()}
requests = [Request(tree, max_witness_bytes=6488)] * 3
result = analyze_batch(requests, keys, budgets)
assert (result.min_peak, result.min_long, len(result.first)) == (6488, 3, 6)
assert [step.witness_bytes for step in result.cheapest] == [6488] * 3

# Choose the first pair and both modes before anyone signs.
ab = frozenset(((pub["A"], "F"), (pub["B"], "L")))
requests[0] = replace(requests[0], allowed=ab)
fixed = analyze_batch(requests, keys, budgets)
assert [step.uses for step in fixed.first] == [("A.F", "B.L")]

# Authorize at most two F uses across three separate state counters.
limit = Allowance(frozenset((p, "F") for p in pub.values()), 2)
assert analyze_batch(requests, keys, budgets, allowances=[limit]) is None
```

`allowed` optionally restricts a single request to a frozenset of `(public_bytes, mode)` pairs. Omission considers all budgeted modes permitted by the policy. An empty set permits none. Each `Allowance` caps fresh issuances across its members throughout the batch. Overlapping groups all apply. List only pools referenced by the batch. Always supply per-key budgets as well. A group limit never grants a key additional signatures.

The F and L balances describe separate resources even if the wallet sets an overall authorization limit. For example, with two L uses and one F per person, all three requests are possible under the two-F allowance if the size limits are lifted. The required peak grows to 11,717 bytes. The wallet must permit the relevant L uses before computing this schedule.

To try different leaf choices under a shared F counter, reuse the example's registry with two sibling leaves.

```python
from reference.capacity import Budget
from reference.shared import Request, analyze_batch

keys = {k: {"hex": f"{i:096x}", "owner": k} for i, k in enumerate("ABC", 1)}
public = {k: bytes.fromhex(v["hex"]) for k, v in keys.items()}
strict = "and_v(v:pk_f(shr(B)),pk_cap(shr(A),548))"
other = "and_v(v:pk_f(shr(C)),pk(shr(A)))"
request = Request((strict, other))
budgets = {p: Budget(((548, 1),)) for p in public.values()}
budgets[public["A"]] = Budget(((548, 1), (564, 1)))
one = analyze_batch([request], keys, budgets)
two = analyze_batch([request, request], keys, budgets)
assert one.cheapest[0].expression == other
assert [step.expression for step in two.first] == [strict]
assert [step.witness_bytes for step in two.cheapest] == [1250, 1260]
```

Each entry denotes a different signing message, even when the settings repeat. No digest or cache checks run in this planner. Use the exact leaf commitment, hash type and digest to handle earlier responses separately.

| Result | Interpretation |
|---|---|
| `None` | No complete schedule meets the supplied constraints |
| `first` | Every first leaf and mode choice with a feasible continuation, including more expensive ones |
| `cheapest` | Minimum total witness bytes, breaking ties by smaller peak |
| `min_peak` | Smallest achievable largest witness. To realize it, rerun with each limit reduced to the smaller of its original limit and this value |
| `min_long` | Fewest L signatures across feasible schedules. The byte optimum may use more |

Each selection records its expression, bottom-up sibling hashes, key and mode labels in script order, witness arguments in serialization order and size. Recheck the actual transaction and current quotes before issuance. The [test runner](checks/shared_spends.py) exercises this step for flat leaves. The output alone cannot authorize a signature.

This small exact search supports 1–8 requests, tree depth up to 8, at most six terminals per leaf, 1,024 templates per request and a search budget of 500,000 candidate transitions. Exceeding a bound raises `ValueError`. A search limit says nothing about feasibility. Use the [recursive rules](COMPOSITION.md) for larger independent subtrees with fixed conditions.

## Plan before the next request is known

Use [the scenario planner](reference/uncertainty.py) when different future requests would call for different decisions now. Each `Stage` describes a fresh message, the next requests the wallet could observe and the point when it learns which one applies. The wallet must choose the same initial action for every case still possible. [Worked example and decision rule](UNCERTAINTY.md).

| `reveal_after` | What is fixed before the next observation |
|---|---|
| `0` | No response. Choose the current leaf and witness once the next request is known |
| Positive integer k | Exactly k distinct responses on one signed leaf. Every completion retains them |
| `None`, the default | The entire current witness |

This example allows one L across both spends. The next pair will be AB, AC or BC. A single early F keeps all three possibilities open on a threshold leaf.

```python
from dataclasses import replace
from reference.capacity import Budget
from reference.shared import Allowance, Request
from reference.uncertainty import Stage, protect

keys = {k: {"hex": f"{i:096x}", "owner": k} for i, k in enumerate("ABC", 1)}
pub = {k: bytes.fromhex(v["hex"]) for k, v in keys.items()}
budgets = {p: Budget(((548, 1),), 1) for p in pub.values()}
limit = Allowance(frozenset((p, "L") for p in pub.values()), 1)
request = Request("multi_a(2,shr(A),shr(B),shr(C))", max_witness_bytes=7000)
cases = tuple(
    Stage(replace(request, allowed=frozenset((pub[k], m) for k in pair for m in "FL")))
    for pair in ("AB", "AC", "BC")
)
root = Stage(request, cases, reveal_after=1)
advice = protect(root, keys, budgets, allowances=[limit])
assert advice.strategy.worst == 7747
assert {c.pools for c in advice.first} == {((p, "F"),) for p in pub.values()}
alice = next(d for d in advice.options if d.now.pools == ((pub["A"], "F"),))
assert alice.outcomes[0].witness.uses == ("A.F", "C.F")  # AB next
assert alice.outcomes[0].future.now.complete.uses == ("A.L", "B.F")

late = replace(root, reveal_after=None)
assert protect(late, keys, budgets, allowances=[limit]) is None
assert protect(late, keys, budgets, objective="long").strategy.worst == 2
```

`protect` minimizes worst total witness bytes by default. Use `objective="peak"` for largest single witness or `"long"` for L count. An answer of `None` means no strategy covers every supplied future under these rules. Each objective may select a different strategy.

- `advice.first` lists every feasible initial commitment. `advice.options` gives its best continuation. `advice.strategy` picks a minimum-cost option.
- `decision.now` gives the early leaf hash and public-key/mode pairs. It includes `complete` when the whole current witness must be fixed. Before any response there is no leaf commitment.
- `decision.outcomes[i]` gives the current witness and the next decision for `cases[i]`. A terminal decision has one outcome with no future. Issue only the approved commitment and the continuation for the observation that actually occurs.

For a partial response the reference groups by leaf hash and actual public bytes and mode. The transaction, hash type, counter snapshot and other signing fields are fixed within the stage. A second proof for an identical leaf can still use the same response. Resolve the actual signing digest and verify cached bytes before treating responses as interchangeable. Each retained response consumes exactly one use in the resulting witness.

Put indistinguishable futures under a common stage until the wallet can tell them apart. The planner rejects equal sibling requests. Normalize equivalent labels, trees and permission sets before building the input. The wallet learns only the next case at each disclosure. A terminal stage takes the default timing.

The planner shares the batch grammar and budget checks. It supports up to 64 stage occurrences, eight messages per path and 500,000 units of search work counting candidate templates and continuation comparisons. Invalid inputs or exceeded bounds raise `ValueError`. The prototype assumes all committed responses remain usable. It cannot predict unlisted future restrictions or recover lost signing slots.

## Check recovery before signing

Use [`assess`](reference/recovery.py) before committing the first response when the wallet needs to handle an output revision or an interrupted reservation. Start with balances **before** issuance. The [worked comparison](RECOVERY.md) uses one shared L allowance and a 7,000-byte cap per witness.

```python
from dataclasses import replace
from reference.capacity import Budget
from reference.recovery import assess
from reference.shared import Allowance, Request
from reference.uncertainty import Stage

keys = {k: {"hex": f"{i:096x}", "owner": k} for i, k in enumerate("ABC", 1)}
pub = {k: bytes.fromhex(v["hex"]) for k, v in keys.items()}
once = Budget(((548, 1),), 1)
twice = Budget(((548, 1), (564, 1)), 1)
budgets = {pub["A"]: twice, pub["B"]: once, pub["C"]: once}
limit = Allowance(frozenset((p, "L") for p in pub.values()), 1)
request = Request("multi_a(2,shr(A),shr(B),shr(C))", max_witness_bytes=7000)
next_pairs = tuple(
    Stage(replace(request, allowed=frozenset((pub[k], m) for k in pair for m in "FL")))
    for pair in ("AB", "AC", "BC")
)
root = Stage(request, next_pairs, reveal_after=1)

def alice_first(stock):
    options = assess(root, keys, stock, allowances=[limit])
    return next(p for p in options if p.opening.pools == ((pub["A"], "F"),))

plan = alice_first(budgets)
assert plan.revised[2].total == 7763         # BC next, distinct digest
assert plan.interrupted[2] is None          # BC next, unresolved A.F on this leaf
assert plan.worst is None                   # fails the full guarantee
extra = alice_first(budgets | {pub["B"]: twice})
assert extra.worst == 7763
assert extra.interrupted[2].current.uses == ("A.L", "B.F")
```

The input is a `Stage` with a positive `reveal_after` and terminal next cases. The output lists every early commitment that can finish all cases when its responses are retained. Each possible last early pool gets its own entry. A result of `()` means even that basic requirement fails.

1. Read `opening.leaf_hash` and `opening.pools` together. `last` identifies the final early request. For two early responses, the other pool signs first. For more than two the planner assumes the earlier requests all succeed independently.
2. In `retained`, `revised` and `interrupted`, index `i` corresponds to `root.cases[i]`. Each feasible schedule has `current` and `following` selections and their `total` witness bytes. A missing schedule is `None`. A verified cached response after lost delivery belongs in `retained`.
3. If all three outcomes must work, discard entries with `worst is None`. Minimize `worst` over the remaining authorized entries. The example has only one possible leaf for Alice's F. With several leaves, compare all eligible entries.
4. Verify the actual receipt status and digest at the signer. A revision requires fresh approval. For an interruption, the example blocks the unresolved key, mode and digest while keeping earlier responses. Check this assumption against the signer before relying on a schedule.

The function handles two messages and one disclosure. To [cover either of two early calls](RECOVERY.md#what-if-either-of-two-calls-can-fail), assess both prefix lengths and match the opening leaf and first pool across them. The [example search](checks/recovery.py) does this for all six designated orders.

The function inherits the scenario planner's input bounds and allows another 500,000 units of search work for recovery. Search limits raise `ValueError`. If an event already happened, take the signer's actual new snapshot before planning fresh requests. Never debit an already advanced snapshot a second time.

## Test issuance separately

The [synthetic builder](reference/spend.py) computes the digest and calls the same planner used by the JSON example. `preview` takes explicitly permitted key and mode pairs and returns a report plus an immutable order, or no order on failure. Passing that order to `complete` simulates explicit approval inside a trusted test process. The order is not an authenticated wallet message. The experiment assembles witness arguments in reverse execution order and checks the input size against the plan. See [the test harness](checks/fresh_spends.py) and [run instructions](REPRODUCE.md#fresh-spends-and-signer-simulation).

The [SQLite simulator](reference/simulator.py) indexes a pool by public bytes and mode. A receipt also includes the digest and hash type. It accepts only the UXMSS(3) schedule, with optional smaller quotas. A fresh quote has an opaque token. A verified cache hit does not. The following behavior is tested.

| Event | Result |
|---|---|
| Candidate comparison or failed witness limit | No reservation |
| Stale token, even with the same length | Replan unless a verified response already exists for the exact request |
| Successful reservation | Advance the counter, rotate the token and commit a pending receipt before signing |
| Crash or invalid reply after reservation | Leave the use consumed and the exact request pending. This simulator has no pending-request recovery protocol |
| Delivery lost after recording a verified response | Return identical bytes without a new use |
| A later participant becomes unavailable | Preserve earlier receipts, replan the remaining work and account for every committed use |

Two local processes can share the ledger. The snapshot and preflight across multiple signers are not atomic. Deactivating F models a known loss of trustworthy state. The simulator cannot detect a malicious rollback of the database.

## Before connecting a wallet signer

Recompute and authorize the exact message, modes and fee ceiling. Revalidate opaque quote tokens at the signer under exclusive access. Commit the F state advance durably before signing. Treat uncertain outcomes as consumed. Require explicit approval for an intentional partial PSBT contribution, and never request signatures for branches just to compare costs. Check returned modes, lengths and signatures against the plan. A different leaf or sequence can invalidate existing responses. A changed fee can do the same. Replan without refunding earlier slots.

Repeat [the simulation tests](tests/test_simulator.py) on the actual signer and storage stack. The [callback evidence](SIGNING.md) motivates these tests. The prototype leaves wallet integration, rollback-resistant storage, distributed reservations, PSBT encoding, relay policy and independent cryptographic assurance open.

[shr]: https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX.md
[ops]: https://github.com/bitcoin-hashcover/bips/blob/a38ff544a5ccfe96fea45fcbaf6b53d0b0e5ddbd/bip-checkshrincs.md#specification
[mr]: https://bips.dev/360/
[ms]: https://bips.dev/379/#type-system
[b68]: https://bips.dev/68/
[csv]: https://bips.dev/112/
[desc]: https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/script/descriptor.cpp#L1555-L1596
[frag]: https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/script/miniscript.h#L213-L264
[types]: https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/script/miniscript.cpp#L39-L53
[size]: https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/script/miniscript.h#L1193-L1219
[produce]: https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/script/miniscript.h#L1247-L1293
[wallet]: https://github.com/bitcoin-hashcover/bitcoin/blob/f546324fd461e0794273c7cbe0f2c5e1cf1195ce/src/script/sign.cpp#L661-L665
