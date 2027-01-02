# sequentia-oracle

Signed price attestations for [Sequentia](https://github.com/ConcatenaLabs/Sequentia),
a Bitcoin sidechain for asset tokenization and disintermediated exchanges.

A contract that settles against a price, a loan liquidated below its strike,
an option, a stable asset, checks an oracle's signature over that price
itself, in a Simplicity program or a tapscript leaf, against a key it pins.
This repository defines the bytes that signature is over and runs the process
that signs them.

| Path | What |
|---|---|
| [`doc/format.md`](doc/format.md) | The attestation formats: format 2, a fixed 142-byte message that Simplicity and tapscript both check, and format 1, which Pignus loans originated against; with the reasoning for every field and what a signature can and cannot authorise |
| `sequentia_oracle/attestation.py` | The reference implementation of both formats and of BIP340, Python standard library only, in one file that other projects vendor |
| [Format 3](doc/format.md#format-3) | Perpetual market roots, catalog, quorum checkpoints and pricing in `sequentia_oracle/perp_*.py`. `bin/sequentia-oracle-signer` publishes formats 1 and 2 |
| `bin/sequentia-oracle-perp-signer`, `sequentia_oracle/perp_signer.py` | The format-3 signer: one root over all 25 markets and one quorum vote a minute, under a staggered pool of beacon coins ([runbook](doc/runbook.md#the-format-3-signer)) |
| `bin/sequentia-oracle-perp-watcher`, `sequentia_oracle/perp_watcher.py` | Assembles 5-of-7 bundles and step certificates from seven signers' logs, and builds the `seqdex/oracle-bond-v2` slash for each equivocation ([runbook](doc/runbook.md#the-format-3-watcher)) |
| `vectors/attestations.json` | Golden vectors, written by `tools/gen_vectors.py`. The Rust reader in [`sequentia-contracts`](https://github.com/ConcatenaLabs/sequentia-contracts) reproduces them byte for byte, and its harness tests `o1` and `o2` spend them through a Simplicity leaf and a tapscript leaf on regtest, `o2` across a beacon rotation |
| `bin/sequentia-oracle-signer`, `sequentia_oracle/signer.py`, `sequentia_oracle/feed.py` | The signer: holds the key, reads a price feed, writes both formats to append-only logs, and signs its beacon's rotations. It serves nothing |
| [`doc/runbook.md`](doc/runbook.md), `deploy/` | Configuration, the systemd unit, and how it runs beside the web process that publishes the logs |
| `sequentia_oracle/bond.py`, `bin/sequentia-oracle-bond` | The oracle's bond: its scripts from the key, the asset and the notice; the bond log; posting, topping up, notice and withdrawal from a named wallet, each spend run through the bond's program by `seqc`. Holds no key: the signer signs a bond coin's notice or withdrawal with `--bond-notice` or `--bond-withdraw` |
| `sequentia_oracle/registry.py`, `vectors/registry-record.json` | The key's record in a Sequentia registry (its feeds, beacon asset and bond's terms), which the signer signs with `--sign-registry-record`, and a record signed with a public test key that the registry's tests verify |
| `sequentia_oracle/watcher.py`, `bin/sequentia-oracle-watcher` | Reads oracles' public logs and slashes a bond on two prices for one pair, precision and time |
| `sequentia_oracle/sequentia_contracts/` | sequentia-contracts' oracle bond template and its Python address mirror, vendored and pinned by `PIN.json` |
| `sequentia_oracle/tx.py`, `sequentia_oracle/rpc.py` | Sequentia transactions with explicit outputs, and a node's JSON-RPC |
| `tools/` | `gen_vectors.py`; `resolve_assets.py` (asset ids from a registry); `o1_set.py` and `o2_set.py` (a signer's records as a set for the regtest proofs) |

## Format 2 in one paragraph

    message = 0x02 || key (32) || base (32) || quote (32) || price (8, LE)
              || precision (1) || time (4, LE) || beacon (32)
    signature = BIP340(SHA256(SHA256(T) || SHA256(T) || message)),  T = "Sequentia/oracle/price"

`base` and `quote` are Sequentia asset ids in internal byte order, or the ids
of two units that are not Sequentia assets: native bitcoin (`BTC`) and the US
dollar (`USD`). The value is `price / 10^precision` quote atoms per base atom.
`beacon` is the program of the output script where the signer's beacon coins
sit now. A contract that needs a fresh price spends one of those coins and
hands it back; when the signer rotates, it moves them to a new script, and
every attestation naming the old one stops verifying. All zero means no
beacon. `doc/format.md`, "The beacon", has the script and the rule.

## Verifying an attestation

```python
from sequentia_oracle.attestation import AttestationV2

att = AttestationV2.from_dict(record)          # refuses a malformed record
assert att.verify(pinned_key)                  # the key you trust, as bytes
assert (att.base, att.quote, att.precision) == expected
# fresh: att.beacon must hold a coin of the oracle's beacon asset now,
# at output script 0x5120 || att.beacon (doc/format.md, "The beacon")
price_num, price_den = att.value()
```

## Running the signer

```sh
python3 bin/sequentia-oracle-signer --config signer.json --create-key --once   # a new oracle
python3 bin/sequentia-oracle-signer --config signer.json                       # sign every interval
python3 bin/sequentia-oracle-signer --config signer.json --print-pubkey
```

[`doc/runbook.md`](doc/runbook.md) covers the configuration, the key, the unit
file, the bond, the watcher and retiring format 1.

## The bond

An oracle can stand behind its attestations with a bond: coins of any asset
in a covenant that anyone slashes with two of the oracle's attestations of one
pair, precision and time at two prices, half burned and half to whoever shows
them, and that the oracle's key withdraws only after giving notice and waiting
it out. `doc/format.md`, "The bond", says what the key signs for it and what a
bond does and does not deter.

```sh
sequentia-oracle-bond --config bond.json post --amount 1000     # from a named operating wallet
sequentia-oracle-bond --config bond.json status
sequentia-oracle-watcher --config watcher.json                  # slash any oracle's conflict
```

## Tests

```sh
python3 tests/test_attestation.py     # BIP340's own vectors, the golden vectors, every refusal
python3 tests/test_perp_format3.py    # portfolio roots, catalog, certificates and minute steps
python3 tests/test_perp_daemon.py     # the format-3 signer and watcher, restarts and slashes, offline
python3 tests/test_perp_e2e.py        # 5-of-7 committee across all 25 markets, rotations and slashes, offline
python3 tests/test_signer.py          # the signer against a local feed
python3 tests/test_bond.py            # the bond's rule, signatures and scripts, the watcher's index, the codec
python3 tests/test_registry.py        # the registry record the signer signs, and what it refuses
python3 tests/test_watcher_rounds.py  # watcher incremental log verification without a node
SEQUENTIAD=… SEQC=… python3 tests/test_bond_regtest.py   # bond, notice, withdrawal and slash on regtest
```

With `SEQUENTIA_SRC` pointing at a [`Sequentia`](https://github.com/ConcatenaLabs/Sequentia)
checkout, `tests/test_attestation.py` also compares BIP340 over arbitrary
message lengths with the node's test framework (CI runs this check). Changes to
the bond, the signer's guards, or the watcher should also be tested with
`tests/test_bond_regtest.py`, which requires a built `sequentiad` and `seqc`
and does not run in CI.

Python 3.10 or later, standard library only. The bond tool and the watcher
also need a node's RPC and sequentia-contracts' `seqc`.

## Development notes

- **Format stability and downstream pins.** Contracts compile the format-2
  message layout into their programs, and addresses commit to those programs. A
  change to format-2 bytes requires a new format version, never an in-place
  edit. Regenerate `vectors/attestations.json` with `tools/gen_vectors.py`
  rather than editing it by hand; updates to the vectors or to
  `sequentia_oracle/attestation.py` also need matching updates in
  [`sequentia-contracts`](https://github.com/ConcatenaLabs/sequentia-contracts)
  (`vectors/`, pinned by `vectors/PIN.json`) and Pignus
  (`pignus/sequentia_oracle/`, pinned by `PIN.json`).
- **Self-contained attestation module.** `sequentia_oracle/attestation.py`
  remains Python standard-library only and must not import anything else in
  this package, since downstream projects vendor it as a single file.
- **Signing boundaries and key safety.** The key signs only messages and
  digests constructed by the signer itself—never add a path that signs an
  externally supplied 32-byte hash (`doc/format.md`, "What a signature means").
  The signer serves no network traffic: keep publishing in a separate web
  process without access to the key. Use test keys only in vectors and tests;
  never commit real keys, machine-specific key paths, or logs signed by a real
  key.
- **Beacon and slash-prevention invariants.** Each beacon epoch draws a fresh
  nonce, and `beacon_epochs` refuses any log that revisits an earlier program
  (`doc/format.md`, "The beacon"). To prevent slashable conflicts
  (`doc/format.md`, "The bond"), keep all three signer safeguards—refusing a
  second price for an already-signed pair and time, refusing duplicate markets
  for one pair, and locking the key file—and never run one key in two signers.
- **Vendored bond covenant.** `sequentia_oracle/sequentia_contracts/` is a
  pinned copy from `sequentia-contracts` (`PIN.json`). Update it only from
  upstream `sequentia-contracts` with every hash in `PIN.json` updated (checked
  by `tests/test_bond.py`), never by editing the vendored files here.
- **Testing refusals.** Every guard (precisions, asset ids, jump guard,
  frozen-feed guard, key file mode, one signer per log) lands with a test
  showing that it refuses invalid input. Pull requests target `main`.

## License

MIT
