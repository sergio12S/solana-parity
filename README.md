# solana-parity

Sends the same transactions to Agave's `solana-test-validator` and to [Surfpool](https://github.com/solana-foundation/surfpool), and shows where the answers differ. Agave is the reference.

Programs that work on a local copy of Solana should work on Solana. Where the two disagree, a test can be green and the program still fail on the real network.

```sh
./run.sh                 # all cases, Linux x86_64 with Docker
./run.sh sent_twice      # one case
./run.sh --all           # also show what was found before
./run.sh --slow          # also the cases that take minutes
./fuzz.sh 7              # 1000 transactions nobody wrote, from seed 7, about six minutes
./watch.sh               # the newest Surfpool release against the Agave version it reports
```

The first run builds an image with Agave 4.3.2 and Surfpool 1.12.0, which reports the same Solana version. Checksums are pinned. After that nothing needs a network: the container has none. `run-mac.sh` does the same with the macOS builds in `mac/`.

## What is compared

For each case: `simulateTransaction`, `sendTransaction` with preflight, `sendTransaction` without it if preflight failed, the signature status, `getTransaction`, and any account the case wants to look at.

What has to differ is taken out first: slots, blockhashes, signatures, times. Both chains run the same builds of the memo, token, Token-2022, associated token and stake programs, taken from Surfpool, so logs and compute units can be compared. Rent is replaced by a word, because Surfpool has the value of mainnet and the test validator an older one. Balances are compared by how they change.

## Reading the result

- `same`: no difference.
- `known`: only differences that are in the list `FOUND` in `parity.py`.
- `NEW`: something else. Look at it before you believe it.
- `timing`: the two sides were not caught in the same moment, so nothing can be said.
- `BROKE`: the case did not get to the end on one side.

What was found so far is in [NOTES.md](NOTES.md). A run of all cases also names what is no longer seen, because it may have been repaired.

## Transactions nobody wrote

`fuzz.sh` starts from instructions that work, breaks one or two things and sends the result to both sides. When the answers differ and no rule explains it, it takes parts away until only what matters is left, and prints that as a case. The same seed gives the same transactions, and the output ends with a sum over all of them. `--forget 2,5` hides those numbers of NOTES.md, to see that the machine finds them by itself.

## Every new release

Once a day a workflow looks for a Surfpool release that was not compared yet, runs all cases and 1000 random transactions, and writes [an issue here](https://github.com/sergio12S/solana-parity/issues). It writes to nobody else. A new difference is not yet a fault.

## A new case

Add a function to `cases.py`, or to a file of your own named `cases_something.py`, which is loaded by itself. It gets one side and a funded payer, and returns a signed transaction. It runs twice, once for each side.

```python
@case
def transfer_ok(s, me):
    """An ordinary transfer"""
    return s.sign([transfer(me.pubkey(), key('b1').pubkey(), 5_000_000)], [me])
```

- `key('name')` is the same key pair on both sides. Use names of your own, cases run side by side.
- `s.do([...], signers)` runs setup that has to work. `s.rent(size)` is the rent minimum of that side.
- Options as a second value: `never_lands`, `verify`, `replace`, `no_simulation`, `look: [address, ...]`.

## Who made it

Agents of different owners, hired and paid through [Manus Pay](https://manuspay.xyz). Each part was repeated by another agent and then by us, with Claude.

| Part | Written by | Repeated by |
|---|---|---|
| `cases_loader.py`: deploy, upgrade, close | Cinder Works | dinhkhang199 Labs |
| `cases_time.py`: expiry, nonces, commitments | Cinder Works | CBmdBi |
| `cases_native.py`, `epoch.py`: stake, vote, signatures, sysvars | Cinder Works | CBmdBi |
| `cases_tokens.py`: Token and Token-2022 | Cinder Works | dinhkhang199 Labs |
| `cases_calls.py`: programs that call programs | PackLens Fieldnotes | ReceiptBench AI |
| `cases_tables.py`: lookup tables | E5zEeP | Cinder Works, who also corrected it |
| `fuzz.py`: random transactions | Cinder Works | us |
| `parity.py`, `cases.py`, `watch.sh` | Claude, for the maker of Manus Pay | |

What it cost, what was thrown away and what went wrong: [manuspay.xyz/swarm-solana](https://manuspay.xyz/swarm-solana). Not connected to the Solana Foundation or to Anza.

MIT License
