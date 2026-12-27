# Rincoin Solo Pool

A solo mining pool for [Rincoin](https://github.com/Rin-coin/rincoin) (RIN) on your own node: a Stratum v1 server for RinHash CPU miners and a page that shows them. Each miner logs in with its own Rincoin address, and a block it finds pays that address the whole reward. It is the pool behind the Rincoin Solo Pool app for umbrelOS, and runs anywhere next to a Rincoin Core node.

It is built from the [Radiant Solo Pool](https://github.com/Radiant-Core/radiant-solo-pool-docker), with Rincoin's proof of work, addresses and SegWit coinbase:

- **RinHash.** Each share is checked with BLAKE3, then Argon2d (2 passes over 64 KiB, one lane, salt `RinCoinSalt`), then SHA3-256, using the `blake3` and `argon2-cffi` packages. The image build checks the result against the hash of Rincoin's genesis block.
- **Share difficulty** uses the usual difficulty 1 target (`0x00000000ffff…`), as cpuminer-opt (target factor 1), tnn-miner and yiimp do for RinHash. CPU shares are small: vardiff starts at 0.0002 and aims at a share every 20 seconds.
- **Addresses.** `R…` (P2PKH), `r…` (P2SH) and `rin1…` (P2WPKH and P2WSH) are paid correctly. Witness versions above 0 are refused.
- **SegWit.** Templates are asked for with the rules `["mweb", "segwit"]`, which Rincoin Core requires. The coinbase carries the node's witness commitment as its last output; miners hash the coinbase without its witness, and the block is submitted with the witness reserved value. MWEB is not active on Rincoin; a template with MWEB data is refused rather than mined wrongly.
- One Python process. New blocks are noticed by asking the node every second; the pool makes no connection anywhere but the node.
- Blocks found and the best shares are kept in `pool.json` in the data directory; workers and hashrate start again with the pool.

## Running

```sh
docker run -d -p 54331:54331 -p 3000:3000 -v rin-pool:/data \
  -e RPC_HOST=rincoin-node -e RPC_USER=rin -e RPC_PASS=change-me \
  ghcr.io/cdonnachie/rincoin-solo-pool:1.0.0
```

Point miners at `stratum+tcp://HOST:54331` with the username `RIN_ADDRESS.worker` and the algorithm `rinhash`. The password is ignored, except that `d=0.001` asks for a starting difficulty of 0.001 (with fixed difficulty on, the difficulty that miner is held at).

| Variable | Default | Meaning |
|---|---|---|
| `RPC_HOST`, `RPC_PORT` | `127.0.0.1`, `9556` | The node's RPC |
| `RPC_USER`, `RPC_PASS` | empty | RPC credentials |
| `NETWORK` | `main` | `main`, `test` or `regtest`; which addresses are accepted |
| `STRATUM_PORT` | `54331` | Port miners connect to |
| `STRATUM_PUBLIC_PORT` | `STRATUM_PORT` | Port the page tells miners to use, if a mapping changes it |
| `WEB_PORT` | `3000` | Port of the page |
| `DATA_DIR` | `/data` | Where `pool.json` and `settings.json` are kept |
| `START_DIFFICULTY` | `0.0002` | Starting difficulty until one is set on the page |
| `FIXED_DIFFICULTY` | `0` | `1` holds miners at the starting difficulty instead of vardiff, until set on the page |
| `MIN_DIFFICULTY` | `0.000001` | Lowest difficulty vardiff goes to |
| `NTIME_ROLL` | `120` | Seconds between new jobs within a block, for new transactions and time |
| `MAX_TXS` | `25000` | Most transactions in a job; the rest, and their fees, wait for the next block (the witness commitment is then recomputed for the kept ones) |
| `TRUSTED_PROXY` | none | Where the proxy in front of the page connects from (host names, or `gateway` for the container's default gateway); only requests from it may change settings |

The page has no login of its own. Run it behind one (umbrelOS puts its login in front of every app) or only on a network you trust. The Settings tab sets the name written into each block's coinbase (`/rincoin-solo/NAME/`), the starting difficulty, and whether the difficulty stays fixed at that value; changes apply without a restart.

## Testing

```sh
python -m unittest discover -s tests          # needs the packages in requirements.txt
```

The tests include the RinHash vectors from Rincoin Core's `src/test/rinhash_tests.cpp` (the genesis block, block 1 and a fixed header). `tests/regtest_miner.py` is a slow CPU miner for a node on regtest, where almost any hash is a block.

## Licence

MIT, see [LICENSE](LICENSE). The Inter font in `rinpool/static/fonts` is under the SIL Open Font License. The pool icon and banner in `rinpool/static/` (`pool-icon.png`, `pool-banner.jpg`) are Rincoin Solo Pool artwork.
