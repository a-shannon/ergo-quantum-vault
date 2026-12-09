# 2026 Ergo Mainnet Post-Quantum Exposure Census (Block `#1,931,740`)

- **Snapshot Block Height:** `#1,931,740` (`blockId = d370ac0fec4c1e7d7a473496a2d06055cc34f69a00076c8f0e9edab0e528663a`, UTC `2026-12-05T16:54:13Z`)
- **Cross-Verified Data Sources:**
  1. ErgoWatch Public Analytics API (`https://api.ergo.watch`, synced at `#1,931,740`; SQL semantics verified directly against `abchrisxyz/ergowatch`)
  2. Live Public Indexed Ergo Mainnet Node (`http://213.239.193.208:9053`, `ergo-mainnet-6.0.7`, synced at `#1,931,740`)
  3. Ergo Platform Explorer API (`https://api.ergoplatform.com/api/v0/info`)
- **Reproducibility:** Run `node scripts/ergo-mainnet-pq-census.mjs` (zero external dependencies); raw snapshot archived in [`docs/MAINNET-PQ-CENSUS-2026-SNAPSHOT.json`](MAINNET-PQ-CENSUS-2026-SNAPSHOT.json).

---

## 1. Executive Summary (2022 Baseline vs. 2026 Live Mainnet)

Prior post-quantum discussions on ErgoForum (`#5369`, `#5447`) relied on 2022 snapshots (`height 753,934` and `783,047`). **1.18 million blocks later (`height 1,931,740`)**, the fundamental quantum exposure profile at rest has barely budged, while two critical new operational facts emerge for Layer 0 and Layer 1 design:

| Metric | 2022 Baseline (`#5369`, `h=753,934 / 783,047`) | 2026 Live Mainnet (`h=1,931,740`) | Delta |
| :--- | :---: | :---: | :---: |
| **Non-Protocol Circulating ERG** | `~55.7M ERG` | **`83,650,693.79 ERG`** | `+27.95M ERG` |
| **Plain P2PK (`0008cd<33B>`) Share** | `95.9%` | **`93.02%`** (`77,810,269.12 ERG`) | **`-2.88 pts`** |
| **Non-Protocol Contracts (`P2S`) Share** | `4.1%` | **`6.98%`** (`5,840,424.67 ERG`) | **`+2.88 pts`** |
| **Top 20 P2PK Addresses Total** | `13,997,363 ERG` (`26.2%` of exposed) | **`19,942,970.92 ERG`** (`25.63%` of P2PK) | `+5.95M ERG` (`-0.57 pts`) |
| **Non-Empty P2PK Addresses** | N/A | **`145,091`** (`9,922` hold `96.69%` of P2PK!) | Highly concentrated |
| **Tracked CEX Omnibus P2PK** | N/A | **`9,500,665.06 ERG`** (`12.21%` of P2PK) | `Gate.io` + `KuCoin` = `97.7%` |

### Four Decisive Engineering Findings
1. **At-Rest Exposure Remains `93.02%` Plain P2PK (`77.81M ERG`):** Every Ergo P2PK UTXO encodes its raw 33-byte `secp256k1` public key directly in `propositionBytes` (`0008cd<33B>`), whether or not the address has ever spent. Four years of DeFi growth shifted only `2.88` percentage points into non-protocol smart contracts.
2. **Extreme Whale Concentration (`9,922` Keys Hold `96.69%` of P2PK):** Out of `145,091` non-empty P2PK addresses, the top **`100`** hold **`46.36%`** (`36.08M ERG`), the top **`1,000`** hold **`76.85%`** (`59.80M ERG`), and the top **`9,922`** (`>= 363.7 ERG`) hold **`96.69%`** (`75.24M ERG`). The remaining `135,169` small addresses (`93.2%` of all P2PK addresses) hold only `2.57M ERG` (`3.31%`) combined.
3. **Critical Layer 1 Discovery (UTXO Fragmentation on `KuCoin` vs. `Gate.io`):**
   - `Gate.io` (Rank `#1`, `5,315,682 ERG`) holds **`5,266,624 ERG` in a single UTXO box** (`22` boxes total). A fixed stateless per-box drip of `1,000 ERG/box/day` slows draining that box to **`5,267 days` (`14.4 years`)**.
   - Rank #2 (KuCoin, 2,473,150 ERG) reportedly held 1,835 boxes. Even if all qualified, a fixed 1,000 ERG cap gives an upper bound of 1,835,000 ERG (74.2%) for the first period. Smaller boxes, cooldowns and token reserves can reduce it. The archived query sampled only 100 boxes.
   - For an eligible ERG-only box of value v, the fixed allowance is min(v,1,000) ERG. With a 50 ERG floor, the alternative is min(v,1,000,max(50,0.01*v)) ERG. The ratio is at most 20 per box and in aggregate over the same eligible inventory. A slowdown above 20 requires different parameters, such as a 10 ERG floor. Neither figure estimates KuCoin's actual allowance.
4. **Half of All Non-Protocol Contract ERG Sits in Rosen Bridge (`49.7%`):** Across all `5,096` non-protocol smart contracts (`5.84M ERG`), Rosen Bridge contracts (`#1` Lock `2.40M`, `#4` Lock/Hot `315K`, `#6` v3 Watchers `129K`, `#9` v2 Watchers `53K`) account for **`2.90M ERG` (`49.7%`)**, followed by SigmaUSD Bank V2 (`1.58M`, `27.1%`) and Spectrum/ErgoDEX AMM pools (`660K`, `11.3%`). Even within P2S contracts, Contract `#7` (`63,335 ERG`) is a 720-block mining-reward lock containing a raw `proveDlog` pubkey, and Contract `#10` (`31,880 ERG`) is `ErgoMixer` (Sigma CDS/DHTuple, broken by Shor).

---

## 2. Supply accounting reconciliation (97,739,924.000 ERG)

Verified directly against `abchrisxyz/ergowatch` SQL routes (`contracts.py` excludes `address_id in (13, 33)`, i.e. Original Emission and Foundation, while including EIP-27 Re-emission `5965233` and `payToReemission` `5993503`) and live node UTXO boxes at Block `#1,931,740`:

| Supply Component | Exact ERG (`h=1,931,740`) | % of Max Supply | % of Non-Protocol | Verification |
| :--- | ---: | ---: | ---: | :--- |
| Original Emission Contract (`2Z4YBkD...`) | `759,279.000` | `0.78%` | Excluded | Node Block `#1,931,740` tx0 == ErgoWatch exact match |
| EIP-27 Re-emission Contract (`22WkKcV...`) | `12,986,574.336` | `13.29%` | Excluded | Node NFT `d3feeffa...` == ErgoWatch exact match |
| EIP-27 `payToReemission` (`6Kxused...`) | `343,376.872` | `0.35%` | Excluded | Live ErgoWatch address balance |
| **Subtotal: Protocol Emission + Re-emission** | **`14,089,230.208`** | **`14.42%`** | Excluded | Reconciled on-chain boxes |
| **Plain P2PK Addresses (`145,091` addrs)** | **`77,810,269.120`** | **`79.61%`** | **`93.02%`** | `97,739,924 - OrigEmission - ewContractsSupply` |
| **Non-Protocol Smart Contracts (`5,096` addrs)** | **`5,840,424.672`** | **`5.98%`** | **`6.98%`** | `ewContractsSupply - Reemission - payToReemission` (`Top 78` cover `99.62%`) |
| **Subtotal: Non-Protocol Circulating ERG** | **`83,650,693.792`** | **`85.58%`** | **`100.00%`** | Explorer `/api/v0/info` curve reports `83,593,755 ERG` |
| **Consensus Max Supply Cap** | **`97,739,924.000`** | **`100.00%`** | N/A | Zero residual by accounting reconciliation |

P2PK supply is the residual after subtracting original emission and ErgoWatch contract supply from the maximum. Re-adding the components reconciles to zero by construction. An independent check of P2PK supply would require summing the boxes in a block-bound UTXO inventory.

---

## 3. P2PK Concentration & Balance-Tier Distribution (`145,091` Addresses)

### 3.1 Top-N P2PK Concentration
| Cohort | Address Count | Total ERG | % of P2PK Supply | % of Non-Protocol ERG |
| :--- | ---: | ---: | ---: | ---: |
| **Top 1** (`Gate.io`) | `1` | `5,315,682` | `6.83%` | `6.35%` |
| **Top 10** | `10` | `15,182,345` | `19.51%` | `18.15%` |
| **Top 20** | `20` | `19,942,971` | `25.63%` | `23.84%` |
| **Top 50** | `50` | `27,507,878` | `35.35%` | `32.88%` |
| **Top 100** | `100` | `36,076,123` | `46.36%` | `43.13%` |
| **Top 500** | `500` | `53,706,461` | `69.02%` | `64.20%` |
| **Top 1,000** | `1,000` | `59,796,859` | `76.85%` | `71.48%` |
| **Top 9,922** (`>= 363.7 ERG`) | `9,922` | `75,237,535` | **`96.69%`** | `89.94%` |
| **Remaining Small P2PK** (`< 363.7 ERG`) | `135,169` | `2,572,734` | `3.31%` | `3.08%` |

### 3.2 Cumulative Address Counts by Balance Floor
| Minimum Balance | P2PK Addresses | Contract Addresses (incl. 3 Emission) |
| :--- | ---: | ---: |
| `>= 1,000,000 ERG` | `4` | `3` |
| `>= 100,000 ERG` | `134` | `9` |
| `>= 10,000 ERG` | `941` | `20` |
| `>= 1,000 ERG` | `5,815` | `54` |
| `>= 100 ERG` | `18,764` | `138` |
| `>= 10 ERG` | `39,810` | `367` |
| `>= 1 ERG` | `65,964` | `904` |
| `> 0 ERG` (All) | `145,091` | `5,099` (`5,096` non-protocol) |

---

## 4. Top 20 P2PK Whales: Live UTXO Structure & Layer 1 Drip Stress Test

Address summaries and UTXO sample statistics use the indexed node's `/blockchain/box/unspent/byAddress` and `/blockchain/transaction/byAddress` endpoints. The archived Rank #2 summary records `>=100` and a sampled maximum of `12,000.7249 ERG`. The reported 1,835-box count and 30,000 ERG largest box come from the wider observation and cannot be reproduced from that page alone. Drain times below are illustrative periods for a fixed cap, before eligibility, fees and rent reserves.

| Rank | Address | Total ERG | Tag | Unspent Boxes | Max Single Box (ERG) | Total Txs | Fixed `1,000 ERG/box/day` Drain Time (Largest Box / Wallet) |
| :---: | :--- | ---: | :--- | :---: | ---: | ---: | :--- |
| **1** | `9iKFBBrryP...D4VykC` | `5,315,682` | **`gate`** | `22` | `5,266,624` | `84,150` | **`5,267 days` (`14.4 yrs`)** |
| **2** | `9how9k2dp6...1eHxWs` | `2,473,150` | **`kucoin`** | `1,835` reported | `30,000` reported | `461,229` | First-period ceiling `1.835M ERG` (74.2%) |
| **3** | `9fpUtN7d22...aBar1Z` | `1,490,550` | **`kucoin`** | `227` reported | `12,038` sampled | `22,081` | First-period ceiling `227,000 ERG` |
| **4** | `9fNFeYEeP9...Nd2oY4` | `1,000,006` | Cold whale | `11` | `920,000` | `15` | `921 days` (`2.5 yrs`) |
| **5** | `9hUhEkUXJW...9PKQ27` | `910,001` | Cold whale | `10` | `810,001` | `11` | `811 days` (`2.2 yrs`) |
| **6** | `9etDbVVWiZ...xfSejf` | `894,942` | Active whale | `5` | `653,730` | `9,479` | `654 days` |
| **7** | `9hXUYMuuSn...rpopiZ` | `859,994` | Whale | `28` | `602,365` | `371` | `603 days` |
| **8** | `9heprrYLa5...DW61rC` | `800,002` | Cold whale | `7` | `400,001` | `14` | `401 days` |
| **9** | `9iNkvM5rCJ...ywZRzS` | `752,488` | Single-tx cold | `1` | `752,488` | `1` | `753 days` |
| **10** | `9heCed7HKo...VQEod2` | `685,530` | Active single-box | `1` | `685,530` | `10,155` | `686 days` |
| **11-20** | `9etajWETQa...` .. `9hhQwN2Ku8...` | `4,760,626` | 10 whales (`2..26` boxes each) | `2..26` | `313,227..583,254` | `42..2,146` | `314..584 days` each |

**Tracked CEX Omnibus Breakdown (`29` tracked addresses in ErgoWatch = `9,500,665 ERG` / `12.21%` of P2PK):**
- `Gate.io`: `5,315,691 ERG` (`6.83%` of P2PK)
- `KuCoin`: `3,964,102 ERG` (`5.09%` of P2PK)
- `Huobi`: `109,252 ERG` (`0.14%`), `NonKYC`: `89,303 ERG` (`0.11%`), `ProBit`: `19,922 ERG` (`0.03%`), others (`SevenSeas`, `CoinEx`, `TradeOgre`, `Xeggex`): `2,395 ERG`

---

## 5. Top 10 Non-Protocol Smart Contracts (`5.84M ERG` Total)

| Rank | Contract Address | ERG | % of Non-Protocol Contracts | Boxes | Txs | Protocol / Quantum Note |
| :---: | :--- | ---: | ---: | :---: | ---: | :--- |
| **1** | `HNJiaJVyw1qtki...4vY2zQYc` (`525` ch) | `2,404,303` | **`41.17%`** | `20` | `43` | **Rosen Bridge Cold/Lock Vault** (`HNS, eRSN, rsFIRO, rsETH`) |
| **2** | `MUbV38YgqHy7Xb...ey1WPaXX` (`992` ch) | `1,581,040` | **`27.07%`** | `2` | `24,267` | **SigmaUSD Bank V2 Reserve** (`SigUSD, SigRSV, SUSD Bank V2 NFT`) |
| **3** | `5vSUZRZbdVbnk4...aasySCqM` (`569` ch) | `659,710` | **`11.30%`** | `>=100` | `307,932` | **Spectrum / ErgoDEX N2T AMM Pools** (`ERG_SigUSD_LP`, etc.) |
| **4** | `nB3L2PD3J4rMmy...8Z6bmoWN` (`141` ch) | `315,102` | `5.40%` | `28` | `9,322` | **Rosen Bridge Secondary/Hot Lock** (`HNS, rsBTC, GIF, eRSN`) |
| **5** | `L7ttnK2Comjkxx...TV4r5deV` (`428` ch) | `292,615` | `5.01%` | `1` | `658` | **Dexy / USE Stablecoin Bank** (`useBankNFT, USE`) |
| **6** | `SiDFfCzE1MKdUe...Hd4F9oCU` (`600` ch) | `129,430` | `2.22%` | `>=100` | `2,377` | **Rosen Bridge v3 Watcher Collateral** (`rspv3*AWC, RSN`) |
| **7** | `88dhgzEuTXaVqK...jko7g14V` (`80` ch) | `63,335` | `1.08%` | `>=100` | `2,394` | **720-Block Miner Reward Lock** (`HEIGHT >= ch + 720 && proveDlog(pk)` - raw ECC key at rest!) |
| **8** | `TZPn3oLcgqXcSL...cc2yqXrF` (`544` ch) | `56,067` | `0.96%` | `5` | `2,348` | **Phoenix Finance `hodlERG3` Bank** (`Phoenix hodlERG3 Bank Singleton`) |
| **9** | `ChTbcUHgBNqNMV...e4vPuTq8` (`592` ch) | `52,800` | `0.90%` | `66` | `3,221` | **Rosen Bridge v2 Watcher Collateral** (`rspv2*AWC, RSN`) |
| **10** | `2kpyq1fiKFRACq...YxpMd5Vc` (`277` ch) | `31,880` | `0.55%` | `>=100` | `687,109` | **ErgoMixer** (Sigma CDS / DHTuple - broken by Shor!) |

---

## 6. Methodological Notes & Honest Caveats

- **Tracked vs. Untracked Exchanges:** ErgoWatch's `/exchanges/tracklist` tracks `29` known CEX addresses (`9.50M ERG`); additional untracked CEX cold/hot wallets (e.g., MEXC, Bitrue, or unlabeled custody wallets) likely reside inside the Top 100 P2PK cohort, so `12.21%` is a **verified lower bound** on CEX P2PK holdings.
- **Re-used vs. Never-Spent P2PK:** On Ergo, unlike Bitcoin P2PKH, **every** plain P2PK box (`0008cd<33B>`) exposes its raw secp256k1 public key at rest even if `totalTxCount == 1` (e.g., Rank `#9`, `752,488 ERG` in 1 single never-spent box). All `77.81M ERG` in plain P2PK is therefore immediately exposed at rest to a CRQC.
- **Point-in-time coverage.** The archived address summaries are associated with block #1,931,740. The published script samples a page of up to 100 boxes per address. An exact first-period allowance requires a complete UTXO inventory authenticated at that block, filtering each box by age, token policy and rent floor, then summing its eligible allowance under the selected parameters. A later live query describes a different state.
