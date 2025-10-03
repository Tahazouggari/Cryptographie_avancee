# Lab 4 – The Bitcoin Crypto-Currency

Auteur : **Taha ZOUGGARI** 
Majeur : **EPCS** 
Email : taha.zouggari@ecole.ensicaen.fr  

## Objective
This lab explores the internal structure of the Bitcoin blockchain by:
1. Parsing and verifying a block header.
2. Computing block identifiers and Merkle roots.
3. Verifying transaction identifiers (TxIDs).
4. Recovering raw transactions from a block.
5. Parsing a Bitcoin signature (`sigscript`) and verifying it using **ECDSA** over secp256k1.
6. Checking that the output script (`pkscript`) matches the public key and address.

---

## 📂 Files
- `lab4.py` – Main Python implementation.
- `block_57043.json` – Raw data for Bitcoin block 57043 (used for header and Merkle root validation).
- `Lab4.pdf` – Lab instructions.

---

##  Features Implemented

### 1. Block Header Verification
- Extracts the **80-byte block header**.
- Parses fields: version, previous block, Merkle root, timestamp, bits, nonce.
- Verifies that `SHA256d(header) == block_id`.

### 2. Merkle Root Check
- Recovers the two transaction IDs from block 57043.
- Recomputes the **Merkle root** from `tx1` and `tx2`.
- Confirms equality with the Merkle root in the header.

### 3. Transaction Verification
- Extracts raw transactions (`tx1` = mining, `tx2` = pizza).
- Implements `checkIdTransaction(txid, raw_tx)` → verifies that the double SHA-256 of the raw transaction matches the given TxID.

### 4. ECDSA Signature Verification
- Fetches **block 57044** and retrieves the non-coinbase transaction.
- Extracts the `sigscript` (139 bytes).
- Parses signature values `(r, s)` and public key `(Qx, Qy)`.
- Verifies that Q lies on the elliptic curve **secp256k1**:
  \[
  y^2 = x^3 + 7 \mod p
  \]
- Reconstructs the transaction with `pkscript`, appends `01000000`, and computes the hash `z`:
