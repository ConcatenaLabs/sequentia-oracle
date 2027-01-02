# Running the signer

The signer holds one oracle key, reads a price feed, and every `interval`
seconds signs each new price in format 1, format 2 or both, appending each
record to an append-only log. With a beacon it also rotates the beacon its
format-2 records name. It listens on nothing. A web process publishes
the logs; on the Sequentia testnet that is Pignus's `pignus-oracle` with a
`signer` section in its configuration, which reads the signer's logs and
status file and never reads the key.

```
price feed ──► sequentia-oracle-signer ──► attestations.log      (format 1)
                (holds the key)        ──► attestations-v2.log   (format 2)
                                       ──► signer-status.json
                                       ──► beacon.log            (rotations)
                                       ──► bond.log              (the bond's terms, notices, withdrawals)
                                                 │
                                                 ▼
                                   pignus-oracle (web, no key) ──► /v1/…, /v2/…
```

## Layout

The unit file `deploy/sequentia-oracle-signer@.service` is written for this
layout, one instance per oracle key; instance `1` is the primary:

| Path | What | Who writes it |
|---|---|---|
| `/root/sequentia/sequentia-oracle` | this repository, checked out | `git` |
| `/root/sequentia/oracle-signer/1.json` | instance 1's configuration | the operator |
| `/root/sequentia/oracle-signer/1/oracle.key` | instance 1's key, mode 0600, its directory 0700 | the signer, once |
| `/root/sequentia/pignus-data/attestations.log` | format-1 records, one JSON line each | the signer |
| `/root/sequentia/pignus-data/attestations-v2.log` | format-2 records | the signer |
| `/root/sequentia/pignus-data/signer-status.json` | the last round: per market its time, price or error; the feed's state; the key; the current beacon | the signer |
| `/root/sequentia/pignus-data/beacon.log` | one line per beacon epoch: nonce, program, rotation signature | the signer |
| `/root/sequentia/pignus-data/beacon-rotate.request` | present when someone asked for a rotation; removed once it is done | the publisher or the operator |
| `/root/sequentia/pignus-data/bond.log` | one line per bond declaration, notice and withdrawal the key signed | the signer |

The web process's unit makes `/root/sequentia/oracle-signer` inaccessible to
it (`InaccessiblePaths=`), so it cannot read a key even by mistake. Other
instances use `2.json`, `2/oracle.key` and paths of their own for every file
in the table: `attestations-2.log`, `attestations-2-v2.log`,
`signer-status-2.json`, and, in the `beacon` section, `"log":
".../beacon-2.log"` and `"request": ".../beacon-rotate-2.request"`. The beacon
log and the request file default to fixed names beside `log_v2`, so instances
whose logs share a directory would otherwise share them: a second signer
refuses a beacon log that holds another key's epochs, and a request file is
taken by whichever signer reads it first, which rotates that signer's beacon
rather than the one asked for.

## Configuration

`deploy/signer.example.json` is a complete example. A key the signer does not
read is refused at start; keys that start with `_` are comments.

| Key | Default | What |
|---|---|---|
| `keyfile` | required | the secret key, 64 hex characters; its mode is checked on every start |
| `log_v1`, `log_v2`, `status` | beside the key | where the records and the status go |
| `interval` | 60 | seconds between rounds |
| `formats` | `[1, 2]` | which formats to sign. Drop 1 once no loan that expects it is open |
| `markets` | required | `BASE/QUOTE` names |
| `assets` | required for format 2 | each symbol's asset id as the node prints it, or `unit:BTC` (native bitcoin) or `unit:USD` |
| `precisions` | required | each symbol's decimal places. A wrong one signs a price wrong by a power of ten |
| `precision` | 5 | format 2's precision; format 1's `price_scale` is `10^precision` |
| `symbols` | `{}` | the ticker the feed uses for a symbol, where it differs (`{"BTC": "tBTC"}`) |
| `max_jump`, `jump_rounds` | 0.5, 3 | a price that moves by more than that fraction is signed only after it has held for that many rounds |
| `flat_rounds` | 30 (0 for `static`) | after this many rounds in which every market came back unchanged, the feed is called frozen and nothing is signed |
| `source` | required | `{"type": "http_bulk", "url": …, "max_age": 300, "feed_max_age": …}`, `{"type": "http", …}` or `{"type": "static", "prices": {…}}` |
| `beacon` | none | `{"rotate_every": 3600, "log": …, "request": …}`: sign under a beacon (below). Without it, format-2 records carry a zero beacon |
| `bond` | none | `{"asset": …, "notice": 2592000, "log": …}`: the bond this key stands behind its format-2 records with (below) |

A price is the reference price of one whole BASE unit divided by one whole
QUOTE unit, converted to atoms per atom with the two precisions and multiplied
by `10^precision`. A round prices every market from one snapshot of the feed.
An observation (the feed's own `_meta.updated`, else the time it was read)
is signed once, so a feed that stops moving produces nothing that looks
fresh. A feed that changes a price without changing its time is not signed
again at that time: two prices for one pair and time are the conflict that
slashes the bond, so the signer says so and waits for the feed's time to move.
Two markets that name the same pair of assets are refused at start for the
same reason. A plain-http feed on another machine is refused unless the source says
`"insecure": true`.

`tools/resolve_assets.py` reads asset ids from an asset registry's minimal
index; check what it prints before it goes into `assets`, because those ids
are what format 2 signs:

    python3 tools/resolve_assets.py --registry http://127.0.0.1:3005 \
        GOLD SILVR OILX SEQ=tSEQ EURX USDX BTC=unit:BTC

## The key

- **New oracle.** `sequentia-oracle-signer --config 1.json --create-key --once`
  makes the key (0600, in a 0700 directory) and signs one round. It refuses to
  make one when either log already holds records: a signer that has signed
  before and lost its key needs the backup, because contracts and loans pin the
  old key and a new one signs for nothing they accept. Back the key up offline
  at once.
- **An existing oracle.** Move its key file into place (`mv`, then
  `chmod 600`), and point `log_v1` at the log it already writes, so the record
  of everything it signed stays one file. The signer reads the end of its logs
  at start, so it neither signs an observation twice nor forgets the jump
  guard's last price.
- `--print-pubkey` prints the x-only key that contracts and loans pin.
- Never sign anything else with this key.

## Running it

    systemctl enable --now sequentia-oracle-signer@1
    journalctl -u sequentia-oracle-signer@1 -f

The journal says each transition once: a market that stops being signed and
why, a feed that stops answering or freezes, and their recovery. Five failed
rounds in a row exit the process for systemd to restart. A second signer on the
same logs, or on the same key file, is refused (`another signer holds …lock`).
Never run one key in two signers, on one machine or two, nor on two chains:
the first time their feeds disagree they sign two prices for one observation,
and a price of two units (BTC in USD) is the same fact on every chain.

Checks:

    cat /root/sequentia/pignus-data/signer-status.json   # last_round, per-market errors
    tail -n 2 /root/sequentia/pignus-data/attestations-v2.log

## The beacon

With a `beacon` section, every format-2 record names the signer's current
beacon (`doc/format.md`, "The beacon"), and contracts that check freshness
accept a record only while its beacon's coins are where it says.

| `beacon` key | Default | What |
|---|---|---|
| `rotate_every` | 3600 | seconds between scheduled rotations; 0 rotates on request only |
| `log` | `beacon.log` beside `log_v2` | the beacon log; back it up with the key, though it holds no secret |
| `request` | `beacon-rotate.request` beside `log_v2` | a file whose existence asks for a rotation |

- **The first round** with a `beacon` section starts epoch 0 with a fresh
  nonce and says its program in the journal and in the status file
  (`beacon.program`).
- **Funding.** Issue a beacon asset once, with no reissuance token, and pay
  its whole supply as a few one-atom coins to `OP_1 <epoch-0 program>` in the
  issuing transaction, so no coin of it is ever anywhere else. The asset id is
  what contracts pin beside the key: publish it with the key. On the Sequentia
  testnet, Pignus's `pignus-oracle --fund-beacon` does this from its node
  wallet.
- **Rotation.** At each round the signer rotates when the epoch is
  `rotate_every` old or the request file exists: it signs the move from the
  current program to a new one, writes it to the beacon log, removes the
  request, and signs every later record (and the current observation again,
  in format 2) under the new beacon. It holds no node connection, so it does
  not move the coins itself: a publisher replays the rotation from the log.
  Pignus's `pignus-oracle` with a `beacon` section does that every round,
  paying the fee from its node wallet, and `pignus-oracle --rotate-beacon`
  writes the request file.
- **A rotation by hand:** `touch /root/sequentia/pignus-data/beacon-rotate.request`.
- The signer refuses to start when its beacon log has been edited (a broken
  chain of rotations) or is missing while its format-2 log names a beacon:
  restore it from the backup or from a publisher's copy (`/v2/beacon/log` on
  `pignus-oracle`).

## The bond

A bond is coins of any asset at sequentia-contracts' `templates/oracle_bond`
for this key ([`format.md`](format.md), "The bond"). Anyone who shows two of
the key's format-2 attestations of one pair, precision and time with two
prices burns half of every coin and keeps the rest; the key takes the coins
back only after giving notice on chain and waiting `notice` seconds by each
coin's own relative lock. It deters the conflict and nothing else: a single
consistent false price is no conflict.

| `bond` key | Default | What |
|---|---|---|
| `asset` | required | the asset the bond is held in, as the node prints it |
| `notice` | required | seconds between notice and withdrawal, rounded up to 512; at most about 388 days. The signer warns below a week, the least a watcher should be given |
| `log` | `bond.log` beside `log_v2` | the bond log, published with the other logs |

At start the signer writes the bond's terms to the bond log (a `"kind":"bond"`
line with the key, the asset, the notice, the template hash and the two
scripts) unless they are the last ones there. Readers derive the bond's
scripts from that line and find its coins on chain. New terms are a new line;
coins at the old scripts stay the old bond's until they move.

The coins move through `bin/sequentia-oracle-bond`, which holds no key: it
reads the bond's terms from the bond log, and the key's signatures from the
same log. Its configuration (`deploy/bond.example.json`) names the node's RPC
(a cookie file, or a user and a file holding the password), the wallet that
pays (`wallet`; a name containing reserve, sbtc, bridge, treasury, compages,
seqpal, escrow, beacon or faucet is refused), `bond_log`, `signer_config` (for the commands it prints), the
`fee_asset` (default: the bond's asset; nothing falls back to another) and
`seqc`, sequentia-contracts' command line, which runs the bond's program
against each spend before it is sent, and `feerate`, in the fee asset's
reference units per 1,000 vB (default 2000): every send states it, so a node
with no fallback fee takes it.

    sequentia-oracle-bond --config bond.json status               # coins by state; when each in notice can go
    sequentia-oracle-bond --config bond.json post --amount 1000   # the first coin
    sequentia-oracle-bond --config bond.json top-up --amount 250  # another coin at the same script

Notice and withdrawal take two steps, because the key signs on the signer's
machine and nothing else holds it. The tool prints the signer command when the
signature is missing (exit 3); run it, then the tool again:

    sequentia-oracle-bond --config bond.json notice --coin TXID:VOUT
    sequentia-oracle-signer --config 1.json --bond-notice TXID:VOUT --genesis GENESIS
    sequentia-oracle-bond --config bond.json notice --coin TXID:VOUT

    sequentia-oracle-bond --config bond.json withdraw --to ADDRESS --coin TXID:VOUT
    sequentia-oracle-signer --config 1.json --bond-withdraw TXID:VOUT --to SCRIPT --genesis GENESIS
    sequentia-oracle-bond --config bond.json withdraw --to ADDRESS --coin TXID:VOUT

The signer one-shots write the signature to the bond log before they print it,
and sign a digest they build from the outpoint, the genesis hash and the
destination script; they sign nothing they are handed. `withdraw` refuses a
coin whose notice has not run (the chain would too: `non-BIP68-final`), and
a coin in notice can still be slashed until it is withdrawn.

## The registry record

A Sequentia registry (sequentia-registry, "Oracle keys") lists this key with
its feeds, its operator, where its attestations are published, its beacon
asset and its bond's terms. The record is signed by the key, so the signer
signs it:

    sequentia-oracle-signer --config 1.json --sign-registry-record record.json > signed.json

It signs a version 2 record only: one that names this signer's key, its
`attestation_tag` (`Sequentia/oracle/price`), a `beacon_asset`, and, when the
config has a `bond`, that bond exactly as the bond log declares it
(`template`, `asset`, `notice`, `notice_seconds`, and the two scripts
`bonded` and `noticed`), with an optional `log`, the https URL where the bond
log is published. A record that names another key, misstates the bond or
leaves it out is refused (`not signed: …`) and nothing is printed. The
signature is BIP340 over the tagged hash (tag
`sequentia-registry/oracle-key/v1`) of the record's canonical JSON (keys
sorted, no whitespace); no attestation, bond digest or beacon rotation is
signed under that tag. `vectors/registry-record.json` is a record signed with
a public test key, which the registry's tests verify. Post the output to the
registry's `POST /oracles` (with the domain proof) or, as its operator,
`POST /admin/oracles`; the registry derives the bond's scripts again from the
key, the asset and the notice and refuses a record whose scripts differ.

## The watcher

`bin/sequentia-oracle-watcher` reads oracles' public logs and slashes a bond
when it finds two of the key's attestations of one pair, precision and time
with two prices. It holds no oracle key. For each oracle its configuration
(`deploy/watcher.example.json`) gives the key, the places its format-2 records
are published (a path, a publisher's `/v2/log/raw`, or any other record of
attestations, such as one copied out of a liquidation) and its bond log. It
counts a record only when its signature is the key's over its message, keeps
every record it has seen for `retain_days` (40), and on a conflict slashes
every coin of every bond the oracle declared: half burned, the rest to
`pay_to` (or a new address of its wallet), the fee paid in the bond's asset
from that half, or in `fee_asset` by the wallet when the node does not take
the bond's asset.

    sequentia-oracle-watcher --config watcher.json --once   # one round; prints what it slashed
    sequentia-oracle-watcher --config watcher.json          # every `interval` seconds

Its `state` file holds the records seen, the conflicts and the coins slashed;
losing it costs only a re-read of the logs.

## The format-3 signer

`bin/sequentia-oracle-perp-signer` signs the 25 perpetual markets
([`format.md`](format.md#format-3)): once a minute, one root over all of them
and one `QuorumStepCert` vote. It is a separate process from the signer above,
with a key of its own, and shares no file with it.

    sequentia-oracle-perp-signer --config perp-signer.json --create-key     # make the key, print its public key
    sequentia-oracle-perp-signer --config perp-signer.json --print-pubkey
    sequentia-oracle-perp-signer --config perp-signer.json --once           # one pass
    sequentia-oracle-perp-signer --config perp-signer.json                  # until SIGINT or SIGTERM

Make the key first: `committee` must list it. `--create-key --once` makes the
key and goes on to one pass, which works only once `committee` lists that key.
A key file that the group or others can read or write is refused: its mode is
0600, or 0400. The signer locks the key file and the state file themselves, so
a second signer on either is refused whatever its other paths are.

`--once` exits 2 if anything was refused, and also when a market had no usable
observation, even though the round was then signed with that market halted. Its
output has `signed` and `errors`.

| Key | Default | What |
|---|---|---|
| `keyfile` | required | the secret key, 64 hex characters, mode 0600. The signer keeps `keyfile` with `.initialized` added beside it (below) |
| `committee` | required | the seven x-only keys in committee order, this one among them |
| `chain_id`, `epoch` | required | as checkpoints carry them: 64 hex characters, and an integer |
| `seq_asset` | required | the issued SEQ asset id, as the node prints it |
| `source` | required | `{"type": "http", "url": ...}`, `{"type": "file", "path": ...}` or `{"type": "static", "markets": {...}}` |
| `beacon` | required | the beacon pool (below) |
| `certs` | none | the watcher's `perp-certs.log`, a path or a URL. Exact `step - 60` authorizes funding accrual and roll progress; an older valid certificate sets the held baseline without accruing. Without `certs`, funding never accrues and a futures roll never advances |
| `peers` | none | the signers' `perp-rounds.log` paths or URLs for shared checkpoint-proposal agreement. Without `peers`, each round logs root and vote on one line; with `peers`, phase 1 flushes root and `proposal`, and phase 2 appends a separate `"kind": "vote"` line once the winning proposal verifies |
| `leader_timeout`, `max_deviation_bps` | 15, 100 | seconds after flushing this signer's phase-1 proposal before unlocking the next deterministic slot leader, and the largest basis-point mark/TWAP/leg deviation accepted on a peer proposal (also capping the three sub-tolerances below, with `1 bp = 10000` in `10^-8` units) |
| `max_premium_e8`, `max_funding_rate_e8`, `max_spread_bps` | 50000, 15000, 20 | tolerances on proposed premium (`50000 = 5 bps` in `10^-8` units), hourly funding rate (`15000 = 1.5 bps/hr` in `10^-8` units), and futures `F2 - F1` spread (`20 bps`); both default and explicit settings are capped by `max_deviation_bps` |
| `log`, `beacon_log` | `perp-rounds.log`, `perp-beacon.log` beside the key | what to publish |
| `state` | `log` with `.state` added | back it up with the key, and never restore an old copy |
| `poll`, `max_age`, `timeout` | 5, 120, 10 | seconds: between passes, the oldest minute to sign (0 for any), and for one read. A source that stops is reported once its minute is older than `max_age` |

### The snapshot

The `http` and `file` sources hold one object,
`{"step": minute, "markets": {symbol: observation}}`, where `minute` is a UTC
minute in Unix seconds. The signer signs that minute if it is later than the
last one it signed. Every price is an integer in 10^-8 USD per whole unit.

| Field | What |
|---|---|
| `open` | whether the session is open. Optional for crypto, which never closes |
| `halted`, `delisted` | booleans, false when absent |
| `price` | the closing observation, for every market but futures |
| `futures`, `open_seconds`, `cycle` | for WTI, Brent and copper: the two legs, the roll's progress and the contract cycle |
| `samples` | the eleven marks at 55 to 5 seconds before `minute`. Needed unless the market has just opened |
| `premium_e8` | the premium from `perp_feed.premium_ema`, 0 when absent |
| `split`, `dividend` | `[new, old]` and `[cum, cash]`, at the session open they take effect |

A market whose observation is missing or unusable is signed as halted at its
last leaf, and the reason is printed. A market that has never had a price stops
the round, as does a snapshot with no usable market. A `static` source repeats
its observations each minute and needs no samples. It is for tests.

### The beacon pool

The pool is at least 64 one-atom coins in six batches. Every 30 seconds a
batch falls due, and each batch moves once in 180 seconds.

| `beacon` key | Default | What |
|---|---|---|
| `coins` | required | a list, or the path of one: `{"txid", "vout", "nonce"}`. Each coin sits at `beacon_program(key, nonce)`. Read on the first run only |
| `events` | none | a JSON-lines file of what confirmed on chain. Without it every coin falls due within `tau_rot` and signing stops |
| `start`, `batches`, `tau_rot` | now, 6, 180 | the rotation grid |

Batches are dealt round robin over the coins sorted by txid and vout. Fund coin
`i` of that order at nonce `i mod 6`, so that each batch has its own program. A
published rotation signature moves any coin at the program it names, so batches
that share one can be moved early by anyone. Such a coin is written off.

The signer has no node. It appends each rotation (`from`, `to`, `nonce`,
`signature`, `coins`) to `beacon_log` for a publisher to send, and learns the
result from `events`, one object a line:

    {"event": "rotated",   "txid": ..., "vout": ..., "new_txid": ..., "input_index": ..., "program": ...}
    {"event": "recreated", "txid": ..., "vout": ..., "new_txid": ..., "input_index": ...}
    {"event": "aborted",   "txid": ..., "vout": ...}
    {"event": "spent",     "txid": ..., "vout": ...}

Events apply in order, and the signer signs and rotates nothing while one is
unread. It waits at the first line that is not an event, or that names a coin
the pool does not have, and says at which byte. Correct the file from that byte
on; never change what comes before. An event that names a coin of the pool but
does not fit it, such as a rotation this key never signed, writes the coin off,
and signing goes on at the next pass. An event for a coin that is already spent
changes nothing.

Each round names the program of the free coin that stays longest, and sets that
coin aside (`beacon_coin` in the record). A coin that is spent, rotating, due or
already set aside is never chosen. With none left, nothing is signed.

With `peers` set, phase 1 commits and flushes the Format 3 root and
`CheckpointProposal` before reading any peer log. If `step - 60` arrives in
`certs` only mid-minute (after phase 1 already committed held leaves), phase 2
refreshes the persisted certificate baseline without rewriting phase 1; at most
that single minute misses a certificate before the committee converges on the
held baseline at `step + 60` and resumes accrual after the next certificate.

### What a restart does

The state file is replaced before a log is appended, and holds the new lines.
After a crash the same bytes are published, or nothing was ever signed. The
signer refuses to start when the state is missing, corrupt or older than a log,
or when a log was moved, cut or edited: signing on from there could put two
roots on one sequence. If a write fails while it runs, the next pass starts
again from the state file, never from memory.

A crash in the middle of a commit can leave the new state beside the old one,
with `.tmp` added. If it is whole and exactly one pass later, the signer
finishes that commit when it starts. Otherwise it refuses to start, because the
file may hold signatures. Look at both files. If the state is the newest one and
the `.tmp` file is only cut short, nothing in it was published, and it can be
moved away.

The first commit also makes `keyfile.initialized` beside the key. With it there,
a signer whose state and logs are both gone refuses to start at sequence 1.
Restore them. Delete the file only for a key that never published anything. A
key restored on another machine needs its state, its logs and this file too.

## The format-3 watcher

`bin/sequentia-oracle-perp-watcher` reads the seven signers' `perp-rounds.log`,
each from where it last stopped. It holds no key, needs no node and sends
nothing.

    sequentia-oracle-perp-watcher --config perp-watcher.json --once
    sequentia-oracle-perp-watcher --config perp-watcher.json

| File in `output` | What |
|---|---|
| `perp-bundles.log` | five attestations within 120 seconds and the 25 median leaves, once per minute. Openings stay in the signers' logs, found by `seq_no` |
| `perp-certs.log` | each `QuorumStepCert`. Publish it: the signers' `certs` reads it |
| `perp-conflicts.log` | two signed messages that conflict, and whether the bond covers them |
| `perp-slashes.log` | a slash transaction for each bonded coin of a faulty signer |
| `perp-evidence.log.N` | every signed message, or those of the last `retain_days`; about 65 MB a day with proposals (35 MB without) |

Never move or cut these files: the watcher refuses to go on when one is shorter
than its state says.

| Key | Default | What |
|---|---|---|
| `committee`, `chain_id`, `epoch`, `seq_asset` | required | as the signers have them |
| `signers` | required | seven of `{"name", "logs": [...], "bonds": [...]}` in committee order. A log is the path of a regular file, or a URL whose server honours `Range` with a 206 |
| `state`, `output` | required, beside `state` | the state file, and where the logs above go |
| `pay_to` | required with a bond | the presenter's scriptPubKey in hex |
| `fee_atoms` | 0 | a fee in the bond's asset, out of the presenter's share. Leave it at 0 unless nodes take that asset for fees: a wallet then adds the fee (below). A coin too small to pay it is slashed without it |
| `interval`, `timeout`, `max_bytes` | 10, 20, 8388608 | seconds between rounds, and the bounds of one read of one log |
| `max_age` | 900 | seconds after which an observation or a vote no longer counts for a quorum. 0 for never |
| `retain_days` | none | how many days evidence is kept. None, or `null`, keeps it for ever. Pruning a message before the signer's bond expires can forfeit the slash, since a conflict published later finds nothing to meet. If memory forces a limit, keep it above the bond's notice. 0 does not turn pruning off: it forgets everything already past |
| `seqc`, `bond_source`, `genesis` | none | run the bond program on each slash (below) |

A bond is `{"asset", "notice", "receipt_cmr", "coins"}`: its terms under
`seqdex/oracle-bond-v2`, the notice in seconds, and its coins as
`{"txid", "vout", "amount", "state"}`, where `state` is 1 once notice is given.

### Sending a slash

Each slash spends one coin at input 0. Output 0 burns `floor(95%)` to
`OP_RETURN` and output 1 pays the rest to `pay_to`. With `fee_atoms` at 0 the
transaction has no fee, and a wallet must add an input, its change and the fee
after them. The bond program does not sign over the rest of the transaction.

The record holds the program's witness values, the control block and the coin's
output. To get a transaction that can be sent, set `seqc`, set `bond_source` to
the output of `seqc expand seqdex_oracle_bond_2.simf`, and set `genesis`. Each
slash is then run through the program, and `raw` is the transaction with its
witness.

Finding coins, checking beacons against the chain and broadcasting are left to
a program that embeds the watcher, as three optional hooks:

    PerpWatcher(cfg, find_coins=..., live_beacon=..., broadcast=...)

`find_coins` may be `lambda bond: B.coins(node, bond, min_atoms=20)` with this
repository's `bond` and `rpc` modules. Without `live_beacon` the watcher
believes the program an attestation names, and a bundle says
`"beacons_checked": false`. A consumer must then check the beacon coins itself.

## Retiring format 1

When no open loan expects format 1, remove `1` from `formats` and restart. The
format-1 log stays where it is, as the record of what was signed.

## Proving a deployment's attestations on regtest

The contracts repository's harness test `o1` spends a set of attestations
through a Simplicity leaf and a tapscript leaf. To run it on a signer's own
output, let it sign one market three times with the price rising, then

    python3 tools/o1_set.py --log-v1 attestations.log --log-v2 attestations-v2.log \
        --market GOLD/USDX --other SILVR/USDX > o1-set.json
    O1_SET=$PWD/o1-set.json python3 <sequentia-contracts>/harness/run.py o1

Do this with a test key on a test machine; the set file holds only public
records, but a test that needs more signatures than the logs hold would need
the key.

Test `o2` proves the beacon the same way: let the signer sign a market, rotate
once (the request file), and sign again, then

    python3 tools/o2_set.py --beacon-log beacon.log --log-v2 attestations-v2.log \
        --market GOLD/USDX > o2-set.json
    O2_SET=$PWD/o2-set.json python3 <sequentia-contracts>/harness/run.py o2

It puts beacon coins at the older of the last two programs, settles a
contract on the record naming it, replays the signer's own rotation, and
shows that record refused in a block and the one naming the new beacon
accepted.
