# PaySim Dataset — Feature Contracts & Timing Dictionary

- **Source File:** `data/raw/paysim/PS_20174392719_1491204439457_log.csv`
- **SHA-256:** `16910f90577b0d981bf8ff289714510bb89bc71bff7d3f220f024e287e4eea6b`
- **Population:** `6,362,620` rows | `8,213` fraud (`0.1291%`)
- **Excluded Columns:** `nameOrig`, `nameDest` (IDs), `step` (time splitter only), `isFlaggedFraud` (legacy rule), `isFraud` (target).

## Four Explicit Feature Contracts
| Contract | Features | Timing Stage | Uses `newbalance*`? | Production Role |
| :--- | :-: | :--- | :-: | :--- |
| `no_balance_6` | 6 | Ablation (No Balance Reference) | NO (Leakage-Free) | Scientific ablation proving amount + transaction type alone are insufficient. |
| `sender_10` | 10 | During Transaction — Inter-Bank (Before Money Leaves) | NO (Leakage-Free) | Leakage-free real-time blocking for transfers to external banks (sender balance only). |
| `pre_tx_13` | 13 | During Transaction — Intra-Bank (Before Money Leaves) | NO (Leakage-Free) | Leakage-free real-time blocking for internal same-bank transfers (+3 receiver old-balance signals). |
| `post_tx_11` | 11 | After Transaction — Post-Settlement Ledger Audit | YES (Audit Only) | Post-settlement ledger reconciliation audit to freeze suspicious receiver accounts. |
