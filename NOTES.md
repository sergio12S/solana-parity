# What was found
Agave 4.3.2 (the version Surfpool 1.12.0 reports) against Surfpool 1.12.0, offline, 29 to 31 December 2026. The numbers are those in the list `FOUND` in `parity.py`.

"Repeated" says who saw it besides the finder. Nobody at Surfpool has confirmed a number of ours yet.

| | Difference | Cases | State |
|---|---|---|---|
| 1 | `simulateTransaction` of a transaction that was already processed: Agave `AlreadyProcessed`, Surfpool runs it again and says `err: null` | sent_twice | not reported |
| 2 | Broken or doubled compute budget instructions: Agave refuses with -32602 before anything runs. Surfpool answers -32002, or with skipPreflight returns a signature that never lands | limit_twice, budget_garbage | not reported |
| 3 | A lookup table that cannot be loaded (missing, closed, wrong index, too early): Agave -32602, Surfpool -32002 with a nested text | table_missing, table_use_too_early, table_wrong_index, table_close_then_use_v0 | not reported |
| 4 | A failed preflight: Surfpool appends all logs to `error.message`. Agave keeps them in `error.data.logs` | many | not reported |
| 5 | A transaction whose program cannot be loaded: `logMessages` and `innerInstructions` are null at Agave, [] at Surfpool | unknown_program, not_a_program, data_limit_too_small | not reported |
| 6 | A token balance of zero: `uiAmount` is null at Agave, 0.0 at Surfpool | many | not reported |
| 7 | skipPreflight with a wrong signature: Agave returns the signature, Surfpool refuses. May be on purpose | bad_signature | not reported |
| 8 | A program can be called in the slot of its deployment or upgrade. Agave refuses until the next slot | loader_call_same_slot, loader_upgrade_same_slot | repeated by another agent, [reported](https://github.com/solana-foundation/surfpool/issues/1067) |
| 9 | Deploy and call in one transaction: Agave fails at the second instruction, Surfpool refuses the whole transaction | loader_call_now | repaired in LiteSVM 0.18.6 by others |
| 10 | `simulateTransaction` ignores `accounts.encoding` | tokens_simulation | reported by others, a repair is open. It covers one of three accounts, two agents built and tried it |
| 11 | `getTokenLargestAccounts` ranks equal balances by index, Agave by address, so the 20 accounts differ | tokens_largest_tie, tokens_reads_zero | repeated by another agent, not reported |
| 12 | Token balances although the transaction names no token program | token_account_alone | a repair by others is open |
| 13 | The history of staking never gets an entry | native_sysvar_others, epoch.py | repeated by another agent, small, not reported |

## Looked like a fault and is none

- **The history of staking has 8 bytes instead of 16,392.** LiteSVM made it short on purpose: with the full size the stake program read zeros and stopped. The finder, the checker and we missed that at first.
- **A table for the slot of `getSlot(confirmed)`** passes at Surfpool and is refused by Agave's preflight. The chain accepts the same transaction, only the preflight is one slot behind.
- **`confirmed` is `finalized` at once.** So it is on mainnet with Alpenglow. The test validator starts without it. `SURFPOOL_ARGS='--disable-feature A1pengvuM6JEcyNuTnMqepBKhwHE3N6PmUrdATGawhJS'` shows the old behaviour, with two more differences in `time_finalized_transaction` and `time_too_new`.
- **The Fees sysvar** exists at Surfpool and on mainnet, not in the test validator.
- Other compute units and logs when the bundled programs have other versions, other rent (Surfpool has the value of mainnet), wording, SURFNETxSAFEHASH.
