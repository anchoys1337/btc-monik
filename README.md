# BTC monik

A Bitcoin monitor that posts alerts to Discord. It parses every new block, watches the mempool in real time and writes to your channel when something unusual starts.

What it reports:

- **Mints** of Runes, BRC-20, Alkanes and Ordinals: while still in the mempool, in the first blocks, and once a mint takes a noticeable share of a block. Shows how much has been minted and whether it is a crowd or a single bot.
- **Fees**: spikes, expensive blocks, fast mempool growth and what is causing it.
- **Post-quantum transactions** (PQB, QSB, Binohash, PQSB) when they are sent in bulk.
- **Large swaps** on THORChain, Maya and LI.FI.
- **Unknown activity**: hundreds of transactions of the same shape, or one address paid by a large share of a block.

It also warns you when no new blocks arrive for a long time or an API stops responding, and sends a digest every 6 hours (can be turned off).

Python 3.11+, standard library only, no API keys. The mempool stream needs the `websockets` package; everything else works without it.

Alerts, logs and code comments are in Russian.

## Quick start

```shell
git clone https://github.com/anchoys1337/btc-monik
cd btc-monik
cp config.example.toml config.toml
```

Set `webhook_url` in the `[discord]` section of `config.toml`, then:

```shell
python -m pip install websockets
python monitor.py --test-discord
python monitor.py
```

The first run builds a baseline from the last 6 blocks (1–2 minutes), then waits for new ones. Ctrl+C stops it; the state is kept in `state.json`.

## Modes

| Command | What it does |
|---|---|
| `python monitor.py` | live monitoring |
| `python monitor.py --dry-run` | same, but alerts are printed to the console |
| `python monitor.py --block 840000` | detailed breakdown of a block and the alerts it would trigger |
| `python monitor.py --block 840000-840005 --warmup 6` | a range, with the baseline built from the 6 blocks before it; handy for tuning thresholds |
| `python monitor.py --block tip --send` | the latest block, alerts go to Discord |
| `python monitor.py --log-file monitor.log` | also write the log to a rotating file |

## Discord channels

Alerts can be split between channels (`[discord]`; if a webhook is empty, its alerts go to `webhook_url`):

| Setting | What goes there |
|---|---|
| `webhook_degen` | early signals, mempool mints, mint progress |
| `webhook_blocks` | block composition, post-quantum, large swaps |
| `webhook_fees` | fees and mempool floods |
| `webhook_url` | everything else plus service messages: start, watchdog, digest |

A ping (`mention`) is only added to messages with an important alert.

## Data sources

- `mempool.space`: fees of every transaction in a block, next block projection, mempool size, and the mempool stream over WebSocket (`track-mempool`);
- `blockstream.info`: raw blocks and transactions (mempool.space throttles heavy responses);
- `ordinals.com`: how many times a rune has been minted; mint terms (cap, amount, window) come from the etching transaction itself;
- Espo (`api.alkanode.com`): names and methods of Alkanes contracts.

All addresses are in `[source]`. Set `ord_api_base = ""` or `alkanes_api = ""` to turn off rune progress or Alkanes names.

## What it recognizes

| Category | Grouped by |
|---|---|
| Runes | mint of a specific rune (id → name), etching with its terms (cap, amount, window, premine), transfers, cenotaphs |
| Alkanes | contract call `block:tx` + opcode (`DIESEL mint`, `frBTC unwrap`), contract deploy, transfers |
| BRC-20 / JSON metaprotocols | `op` + `tick` (`brc-20 mint «ordi»`, `qbrc-20 mint …`), JSON both in inscriptions and in OP_RETURN |
| Inscriptions | collection by parent, delegate, metaprotocol, `.sats/.btc` names, bitmap, content type |
| Metaprotocols (envelope) | TACIT, SHORD, Atomicals, Charms, MetaID, PIPE… — any envelope with a text tag (`meta:TACIT`) |
| OP_NET | contract call (`opnet:<address>`) |
| Swaps / bridges | THORChain / Maya (`=:`, `OUT:`, `TRADE+`…), LI.FI; amount of the first output |
| Stamps / Counterparty | bare multisig (P2MS), Counterparty message type (`xcp:issuance`, `xcp:dispenser`…) |
| OP_RETURN | known prefixes (Babylon, Omni, Stacks, Core DAO, Rootstock, exSat, images…) or the first 4 bytes |
| CoinJoin, consolidations, batch payouts, plain payments | heuristics based on the transaction shape |
| Post-quantum | lock scheme: PQB v1 / PQB, QSB, Binohash, PQSB, plus creation or spend |

## Thresholds

Everything is set in `config.toml`; `config.example.toml` explains each option. The logic is the same everywhere: an **absolute threshold AND a rise over the baseline** (the average of the last 36 blocks). **One wave, one alert**: it repeats within a wave only after noticeable growth.

**Early signal** (`[early]`). The asset needs at least 40 transactions in a block and must be new (baseline below 0.2% of a block) or rising (baseline below 2% and a share at least 5× the baseline). An alert needs 3 points, a ping needs 5:

| Signal | Points |
|---|---|
| Passed the entry condition | +2 |
| At least 4× the entry threshold | +1 |
| At least 2× the previous block, if the asset was there | +1 |
| Crowd: 20+ wallets and at least 0.5 per transaction (100+ wallets) | +1 (+2) |
| Pays 1.5× the block median fee or more (3× or more); the median counts as at least 1 sat/vB | +1 (+2) |
| Single bot: 80%+ of transactions to one address, or fewer than 0.1 wallets per transaction | −1 |

There are at most 5 early alerts per block. Aggregates such as rune and Alkanes transfers or cenotaphs are not scored.

**Mempool mint** (`[stream]`). At least 50 transactions of one asset within 10 minutes, scored the same way, with wallets counted as distinct payers. It repeats after 3× growth or an hour of silence, and is skipped if a block alert for the asset has already been sent.

**Mint progress**. For runes it is read from the rune page on ordinals.com, once per block. For BRC-20 the monitor adds up valid mints itself, so it only works for tokens whose deploy it has seen. Milestones (50%, 90%, closed) are sent for mints that already had an alert.

The key of every alert (`item:alkanes:2:0:77`, `early:runes:mint:979042:6`, `progress:…`) is written to the log as `алерт <key> | <title>`. To silence something, add its key prefix to `mute` in `[homogeneity]`.

Every parsed block is also written as a line to `blocks.jsonl`: shares, wallets and fee premium for every protocol asset with 10+ transactions.

## Tests

```shell
python -m pytest -q tests
```

## Linux server (systemd)

The unit file is [`deploy/btc-monik-v2.service`](deploy/btc-monik-v2.service): service `btc-monik-v2`, directory `/opt/btc-monik-v2`, user `btcmon`. The mempool stream needs `websockets` 11 or newer (on Ubuntu 26.04, the `python3-websockets` package).

Update the code on the server (replace `SERVER` with its address):

```shell
scp -r monitor.py btcmon root@SERVER:/opt/btc-monik-v2/
ssh root@SERVER "chown -R btcmon:btcmon /opt/btc-monik-v2 && systemctl restart btc-monik-v2"
```

Service log:

```shell
ssh root@SERVER "journalctl -u btc-monik-v2 -n 50 --no-pager"
```

## Limitations

- Mainnet only.
- Inscriptions are visible only at reveal; inscription transfers look like plain payments.
- Stamps/SRC-20 are detected as a category (P2MS); the ticker is not decoded.
- OP_NET is detected by a marker from the protocol's source code and has not been confirmed on live blocks yet.
- BRC-20 progress works without an indexer, so a repeated (invalid) deploy of an old ticker cannot be told apart from a new one.
- Public APIs without keys: on bans and timeouts the monitor retries with backoff and keeps running. If ordinals.com or Espo is down, only the progress line and the names disappear.
