# Hybrid SLH-DSA: two ways to spend

On each network, one transaction created two boxes with identical 64-byte scripts. The ordinary spend consumed output 0 with a 7,856-byte SLH-DSA-SHA2-128s signature and a 56-byte Schnorr proof. Recovery consumed output 1 with a separate SLH-DSA key, a 7,856-byte signature and no Schnorr proof. Neither spend depended on the other.

## Transactions

Each link opens the explorer API record. Sizes refer to the whole transaction. Each transaction paid 0.0011 ERG on mainnet or 0.0011 test ERG on testnet.

| Network | Block height | Transaction ID | Bytes |
| --- | ---: | --- | ---: |
| Mainnet | 1,937,559 | [Fund: `3b4464e4`](https://api.ergoplatform.com/api/v1/transactions/3b4464e4d491a5e1dbef1ef6582158315877c0c5c38b369081e0706fee2c690d) | 398 |
| Mainnet | 1,937,559 | [Ordinary: `96e04caa`](https://api.ergoplatform.com/api/v1/transactions/96e04caa8ba3e1bc0dfbf61e1eb79290e7f36bac12e5fbbe28d8c0937597b88e) | 9,917 |
| Mainnet | 1,937,559 | [Recovery: `cefac61b`](https://api.ergoplatform.com/api/v1/transactions/cefac61b7bf8cd735f747fb77564918f02bf76d7bfbd528f3c430c114f6e6d02) | 9,896 |
| Testnet | 695,866 | [Fund: `63bd2b8f`](https://api-testnet.ergoplatform.com/api/v1/transactions/63bd2b8f2b3e2e2913bad2fd1084121816c0bd6717504df3ecf9dc6d9b2e9bb3) | 398 |
| Testnet | 695,866 | [Ordinary: `82b1ebce`](https://api-testnet.ergoplatform.com/api/v1/transactions/82b1ebce8e2d2b28be3453d7550edc35506d240e738ea902f6282e5484b106dc) | 9,917 |
| Testnet | 695,868 | [Recovery: `75a8b737`](https://api-testnet.ergoplatform.com/api/v1/transactions/75a8b7379bce2016529e708ac437603f2420356a0a2921254d7b644c3b54b598) | 9,896 |

## Check against a node

1. Read `id` and `blockId` from each record. On a synchronized node for that network with the block available, check the header at the stated height and fetch `GET /blocks/{blockId}/transactions`. Find the transaction by its full ID. The mainnet block ID is `663760eb437e1b31f737500b8fac74a3a6fd68737d7aa7459a912f4db8d39055`.
2. Compare the first two funding outputs' `ergoTree` fields and match each `boxId` to the corresponding spend's `inputs[0].boxId`.
3. Use the node response for `inputs[0].spendingProof`. Extension `0` encodes mode `0200` or `0201`. Decode the byte collections in `extension`: `1` is the signature, `7` the 1,799-byte program, and `2` the 32-byte recovery public key in mode 1 only. Count `proofBytes` separately. An empty field in mode 1 does not mean an unsigned spend.
4. Compute SHA-256 over the decoded program bytes, excluding the collection type and length. Both spends on a given network have the same digest. These are comparison fingerprints, not the wrapper's on-chain hash function.

| Network | Program SHA-256 |
| --- | --- |
| Mainnet | `247f53f154d27708b0c3d22492ede5f56bbd297fd617df54127a71660004c4d3` |
| Testnet | `265bb32475783336769b6ed1b3d554f05c2076ee1825afe0f90d345a3a9e82c4` |

These are positive examples. The keys were generated on one machine, so the tests do not demonstrate hardware isolation or independent custody. The earlier Pure batch in mainnet block 1,935,300 and the [seven offline scenarios](REVIEW.md) are separate experiments. Independent review of the [contract](../src/main/scala/ergo/quantum/StatelessSlhDsaVaults.scala), proofs and replay is welcome.
