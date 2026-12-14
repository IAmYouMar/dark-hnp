# dark-hnp — public solver slices

BIP340 biased-nonce key recovery (Ledger SDK low-6-bit bias, BIP341 sighash).
Public addresses only; no secrets. `targets.txt` = funded, reused Taproot
addresses (55+ pre-fix spends). Workflow runs 50 slices of 8 in parallel and
uploads any recovered keys as artifacts.
