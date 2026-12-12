# SHRINCS Miniscript test vectors

[Implementation guide](../IMPLEMENTATION.md) · [Source of the scripts](../checks/transactions.py) · [Mode selector](../checks/mode_select.py) · [Fixture exporter](../checks/export_vectors.py)

Use these fixtures to compare a compiler, a planner or an interpreter independently. All key material is disposable and public. Run commands from the repository root with Python 3.10 or newer, without `-O`.

## Start with one case

```sh
python3 -m reference examples/mixed.json
python3 -m reference.vectors --case composite/FL- > /tmp/shrincs-mixed.json
python3 -m reference.vectors
python3 -m unittest discover -s tests
```

Locate `composite` in [leaves.json](leaves.json). Compile `multi_a(2,shr(A),shr(B),shr(C))` with those exact key bytes in order. The script is 152 bytes. In `composite/FL-` the arguments from bottom to top are an empty item, B's L and A's F. The serialized witness also contains the script and a one-byte control block. Its size is `1 + 1 + 5780 + 551 + 153 + 2 = 6488`. The transaction is 1,717 vB. The [planner example](../examples/mixed.json) supplies synthetic offers for this message.

## Compiler and planner inputs

[leaves.json](leaves.json) maps each fixture label to a proposed `expression`, `keys`, exact `script_hex` and `leaf_hash`. Keys are local labels. Each entry gives public bytes as `hex` and a wallet policy `owner`. Compare compiled bytes before checking the hash. The hash is the [TapLeaf tagged hash](https://bips.dev/341/#constructing-and-spending-taproot-outputs) of `c0 || CompactSize(script length) || script`. P2MR uses `c1` as the first control byte here. Keep that byte distinct from the leaf version.

[plans.json](plans.json) gives 12 hand-authored scenarios. `context_from` names a transaction fixture. Take the registry and expression from that fixture's leaf, its digest, version, sequence and hash type from the transaction row, and its depth from the control length. Use the supplied offers and optional witness limit. These are hypothetical signing budgets. The transaction's original verdict does not constrain which new offers the planner can consider.

To skip those joins, export one self-contained object per line. The exporter only reads fixtures and does not invoke the planner.

```sh
python3 -m reference.vectors --plans > /tmp/shrincs-plans.jsonl
```

Each line has `id`, `request` and `expect`. Pass `request` to the candidate planner. Compare every field listed under `expect` by value, allowing additional result fields. The [reference tests](../tests/test_reference.py) also compare the cheapest plan with the set of accepted witnesses for every availability mask across three 2-of-3 layouts.

## Wire fixtures

[transactions.jsonl.gz](transactions.jsonl.gz) is gzip-compressed JSON Lines. The SHA-256 of the **decompressed** bytes including trailing newlines is `dfeabf200d732e26e7fe6b910e6022ed73811739d75f4b4ca5b29068455f7726`. A row describes a single synthetic input with an empty scriptSig, one output and no annex.

| Fields | Meaning |
|---|---|
| `id`, `leaf` | Unique case ID and key into `leaves.json` |
| `prevout_hex`, `tx_hex` | Serialized spent `CTxOut` including amount and script length, then the full spending transaction including witness |
| `version`, `sequence`, `control_hex` | Transaction version, input sequence, entire P2MR control block |
| `hash_type`, `digest` | Intended signing mode for the row (0 DEFAULT, 1 ALL) and the 32-byte signing message for the current transaction and leaf, in digest byte order |
| `argument_lengths` | Lengths of witness arguments in wire order, excluding script, control block and length prefixes |
| `votes` | For accepted rows, one character per owner in script order. F and L are signed votes, `-` is an abstention. Null for rejected rows |
| `witness_bytes`, `tx_vbytes` | Entire serialized witness size and transaction virtual size. Here the stripped transaction is 94 bytes and the marker and flag add two weight units |
| `valid`, `error` | Pinned `VerifyScript` verdict and failure string. Success has a null error |

The [offline checker](../reference/vectors.py) re-encodes the leaf, checks the P2MR commitment, decodes the witness and recomputes the [signature message](https://bips.dev/342/#common-signature-message-extension) with the [draft](https://github.com/bitcoin-hashcover/bips/blob/a38ff544a5ccfe96fea45fcbaf6b53d0b0e5ddbd/bip-checkshrincs.md#opcode-semantics) key version `03` and code separator position `ffffffff`. For stale signatures the digest is the one required **now**. Empty-only rows use DEFAULT for reference. The decoder is specific to this fixture layout.

| Cases | Accepted | Rejected | What to compare |
|---|---:|---:|---|
| `pk/*`, `guard0/*`, `guard1/*` | 4 | 4 | Empty, both signatures, mode guards and explicit hash types |
| `composite/*`, `pairs/*` | 24 | 30 | Exactly two votes for all 27 assignments per layout |
| `delay/*`, `tree/*` | 5 | 6 | Conditional CSV, changed sequence and sibling leaf commitments |
| `cap/*` | 6 | 5 | Two signing profiles, exhaustion, optional suffix |
| `selected/*`, `select-one/*` | 14 | 116 | Six-key length selector and signatures made under the other key |
| **Total** | **53** | **161** | **214** |

For `selected` and `select-one` IDs, lower-case `f` means an F signature from the L key, and `l` an L signature from the F key. Rejection is intentional. Offline checks reproduce the 53 accepted templates and inspect all 214 encodings. Cryptographic and Script verdicts require the next step.

## Replay with the draft interpreter

The [full build](../REPRODUCE.md#interpreter-and-callback-checks) runs this automatically. Set `run` to the temporary build directory it prints to replay without regenerating signatures.

```sh
python3 -m reference.vectors --replay "$run/check_tx"
```

The [C++ adapter](../checks/check_tx.cpp) reads one line per input, with `prevout_hex`, a space, `tx_hex` and a newline. It prints `0` or `1`, the serialized witness length and the pinned error text (or `No error`), separated by spaces. A different interpreter can compare verdicts and sizes even if its diagnostics differ. The flags include the draft P2MR and SHRINCS rules. Chain age, wallet behavior and mempool policy have [separate tests and limits](../REVIEW.md#block-acceptance-and-relay).

## Rebuild the fixtures

Use the same `run` directory. The hand translations build scripts and synthesize test signatures independently of the proposed compiler. The exporter checks the expected verdicts and sizes with the pinned interpreter before comparing the files.

```sh
PYTHONPATH="$run:$run/bitcoin/test/functional" python3 -B checks/export_vectors.py "$run/check_tx"
```

The default compares the leaf index and decompressed transactions byte for byte. Append `--write` only to update those two files deliberately. The planner expectations are maintained by hand. See [the review](../REVIEW.md#what-hashcover-actually-implements) for the separate replay of the original 84 cases using Hashcover's copy of the test signer.
