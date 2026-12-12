# Ergo Mainnet Block #1,935,300: Context Var 7 Hex & Zero-Node Verification

Raw, reproducible on-chain evidence for the live zero-fork stateless NIST FIPS 205 `SLH-DSA-SHA2-128s` 2-UTXO spend mined on unmodified Ergo Mainnet (`blockVersion = 4`, `treeVersion = 3`).

Micro-value unaudited PoC (`0.0031 ERG`, MIT open source). Not a substitute for an external audit before serious custody.

## On-Chain Identifiers

- **Mainnet Block:** `#1,935,300` (`blockId = 3d82617aa46f221d10ab48666e9dc8daa55dba5977cdb8d0ca5e76bb54a95ada`)
- **Funding Tx (`SLH-1`, `621 B`):** `e4088034d6df96bdec8fabb530f64d772917c9a241e489f542ff3133420747e1`
- **Spend Tx (`SLH-2`, `11,423 B`):** `7ab8e307af9ba6603a9a0bfa72155e0b92d6fa328a084c3baad5427a597ddaab`
  - Both inputs (`inputs[0]` and `inputs[1]`) carry empty Schnorr proofs (`spendingProof.proofBytes == ""`, `0 B` Schnorr).
- **Resting Box `64 B` ErgoTree Stub (identical on both funded outputs of `SLH-1`):**
  ```text
  1b3e020e20d61a35c92bda11d49622815dff6080b3fcf8dd3e6de7250dedbef597789388e20100d801d601e3070e95ede6720193cbe472017300d40807d17301
  ```
- **Embedded `32 B` Verifier Hash Constant (`ergoTree[5:37]`):**
  ```text
  d61a35c92bda11d49622815dff6080b3fcf8dd3e6de7250dedbef597789388e2
  ```

## Files in This Folder

| File | Size | Description |
| :--- | ---: | :--- |
| [`slh2_var7_payload_1660B.hex`](slh2_var7_payload_1660B.hex) | `1,660 B` (`3,320` hex chars) | Raw `Coll[Byte]` verifier AST payload returned by `getVar[Coll[Byte]](7)`. `blake2b256` equals `d61a35c92bda11d49622815dff6080b3fcf8dd3e6de7250dedbef597789388e2`. |
| [`slh2_var7_sigma_wire_1663B.hex`](slh2_var7_sigma_wire_1663B.hex) | `1,663 B` (`3,326` hex chars) | Exact Sigma-serialized `spendingProof.extension["7"]` on wire (identical on `inputs[0]` and `inputs[1]`): 3-byte prefix `0efc0c` (`0e` = `Coll[Byte]`, `fc0c` = VLQ length `1660`) followed by the `1,660 B` payload (`ext7[3:]`). |

> **Important offset note for manual hashing:** On the Ergo wire, `extension["7"]` carries a 3-byte Sigma `Coll[Byte]` header (`0efc0c`) ahead of the `1,660 B` verifier AST. The stub hashes the decoded `Coll[Byte]` value (`ext7[3:]`, `1,660 B`), not the first `1,660` wire bytes.

## Verify Offline Against These Files

```bash
python3 -c "import hashlib; wire=bytes.fromhex(open('docs/mainnet-proofs/block-1935300/slh2_var7_sigma_wire_1663B.hex').read().strip()); payload=bytes.fromhex(open('docs/mainnet-proofs/block-1935300/slh2_var7_payload_1660B.hex').read().strip()); assert wire[:3]==bytes.fromhex('0efc0c') and wire[3:]==payload and len(payload)==1660; h=hashlib.blake2b(payload, digest_size=32).hexdigest(); print('blake2b256:', h); assert h=='d61a35c92bda11d49622815dff6080b3fcf8dd3e6de7250dedbef597789388e2'; print('EXACT_MATCH')"
```

## Verify Live Without Running a Local Node (Public Ergo Mainnet Node API)

```bash
curl -s https://node.sigmaspace.io/blockchain/transaction/byId/7ab8e307af9ba6603a9a0bfa72155e0b92d6fa328a084c3baad5427a597ddaab | python3 -c "import sys,json,hashlib; tx=json.load(sys.stdin); e7=bytes.fromhex(tx['inputs'][0]['spendingProof']['extension']['7']); print('proofBytes:', [i['spendingProof']['proofBytes'] for i in tx['inputs']]); print('wire:', len(e7), 'prefix:', e7[:3].hex(), 'payload:', len(e7[3:])); h=hashlib.blake2b(e7[3:], digest_size=32).hexdigest(); print('blake2b256(ext7[3:]):', h); print('match:', h=='d61a35c92bda11d49622815dff6080b3fcf8dd3e6de7250dedbef597789388e2')"
```
