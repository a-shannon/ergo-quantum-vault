use bitcoinconsensus::{verify, Error};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

fn decode_hex(text: &str) -> Vec<u8> {
    assert!(
        text.is_ascii() && text.len() % 2 == 0,
        "Invalid hex string length"
    );
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn wtxid_hex(tx_bytes: &[u8]) -> String {
    let mut hash = Sha256::digest(Sha256::digest(tx_bytes));
    hash.reverse();
    format!("{hash:x}")
}

fn main() {
    let vectors_dir = Path::new("vectors");
    assert!(
        vectors_dir.is_dir(),
        "Run from utxo-recovery-compat/ root (vectors/ directory not found)"
    );

    let tracked_files = [
        "derivation-dialects.json",
        "hardened-boundary.json",
        "capacity-defaults.json",
        "bitcoin-inventory.tsv",
        "bitcoin-controls.tsv",
    ];

    let mut file_hashes = BTreeMap::new();
    for name in tracked_files {
        let bytes = fs::read(vectors_dir.join(name)).unwrap();
        file_hashes.insert(name.to_string(), sha256_hex(&bytes));
    }

    let boundary: Value = serde_json::from_str(
        &fs::read_to_string(vectors_dir.join("hardened-boundary.json")).unwrap(),
    )
    .unwrap();
    let fixture = &boundary["fixture"];
    let prevout_sats = fixture["prevoutSats"].as_u64().unwrap();
    let script_pubkey = decode_hex(fixture["scriptPubKey"].as_str().unwrap());
    let witness_script = decode_hex(fixture["witnessScript"].as_str().unwrap());

    assert_eq!(script_pubkey.len(), 34);
    assert_eq!(&script_pubkey[..2], &[0, 32]);
    assert_eq!(witness_script.len(), 105);
    assert_eq!(&script_pubkey[2..], &Sha256::digest(&witness_script)[..]);

    // 1. Verify all 64 BIP48 backup-inventory transactions (single-input SegWit v0 script evaluation, pre-Taproot flags)
    let inv_raw = fs::read_to_string(vectors_dir.join("bitcoin-inventory.tsv")).unwrap();
    let inv_lines: Vec<&str> = inv_raw.lines().collect();
    assert_eq!(inv_lines.len(), 64);

    let inventory_json = boundary["inventory"].as_array().unwrap();
    assert_eq!(inventory_json.len(), 64);

    let mut accepted_count = 0usize;
    let mut rejected_count = 0usize;
    let mut wtxids: Vec<String> = Vec::with_capacity(64);

    for (code, line) in inv_lines.iter().enumerate() {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 5);
        assert_eq!(fields[0].parse::<usize>().unwrap(), code);
        let expected_accept = fields[3].parse::<bool>().unwrap();
        let tx_bytes = decode_hex(fields[4]);
        let actual_wtxid = wtxid_hex(&tx_bytes);

        let start = tx_bytes.len() - 4 - witness_script.len();
        assert_eq!(tx_bytes[start - 1], 105);
        assert_eq!(&tx_bytes[start..start + 105], witness_script.as_slice());

        let result = verify(&script_pubkey, prevout_sats, &tx_bytes, None, 0);
        let actual_accept = match result {
            Ok(()) => true,
            Err(Error::ERR_SCRIPT) => false,
            Err(other) => panic!("Unexpected non-script error on case {code}: {other:?}"),
        };
        assert_eq!(
            actual_accept, expected_accept,
            "Consensus mismatch on case {code}"
        );
        assert_eq!(
            inventory_json[code]["spendAccepted"].as_bool().unwrap(),
            actual_accept
        );
        assert_eq!(
            inventory_json[code]["txBytes"].as_u64().unwrap() as usize,
            tx_bytes.len()
        );
        assert_eq!(
            inventory_json[code]["wtxid"].as_str().unwrap(),
            actual_wtxid
        );

        if actual_accept {
            accepted_count += 1;
        } else {
            rejected_count += 1;
        }
        wtxids.push(actual_wtxid);
    }

    assert_eq!(accepted_count, 54);
    assert_eq!(rejected_count, 10);
    assert_eq!(wtxids[52], wtxids[60]);
    assert_eq!(wtxids[56], wtxids[60]);

    // 2. Verify mask controls + explicit adversary forged transaction (deduplicating distinct negative controls)
    let ctrl_raw = fs::read_to_string(vectors_dir.join("bitcoin-controls.tsv")).unwrap();
    let ctrl_lines: Vec<&str> = ctrl_raw.lines().collect();
    assert_eq!(ctrl_lines.len(), 9);

    let mut total_control_executions = 0usize;
    let mut distinct_controls: BTreeSet<(Vec<u8>, u64, Vec<u8>)> = BTreeSet::new();
    let mut adversary_accepted = false;
    let mut adversary_wtxid = String::new();

    for line in ctrl_lines {
        let fields: Vec<&str> = line.split('\t').collect();
        let label = fields[0];
        let expected_accept = fields[1].parse::<bool>().unwrap();
        let primary_bytes = decode_hex(fields[2]);
        let primary_res = verify(&script_pubkey, prevout_sats, &primary_bytes, None, 0);

        if expected_accept {
            primary_res.unwrap();
            let mut altered_spk = script_pubkey.clone();
            altered_spk[2] ^= 1;
            assert!(matches!(
                verify(&altered_spk, prevout_sats, &primary_bytes, None, 0),
                Err(Error::ERR_SCRIPT)
            ));
            distinct_controls.insert((altered_spk, prevout_sats, primary_bytes.clone()));
            total_control_executions += 1;

            assert!(matches!(
                verify(&script_pubkey, prevout_sats + 1, &primary_bytes, None, 0),
                Err(Error::ERR_SCRIPT)
            ));
            distinct_controls.insert((
                script_pubkey.clone(),
                prevout_sats + 1,
                primary_bytes.clone(),
            ));
            total_control_executions += 1;
        } else {
            assert!(matches!(primary_res, Err(Error::ERR_SCRIPT)));
        }

        for bad_hex in &fields[3..] {
            let bad_bytes = decode_hex(bad_hex);
            let bad_res = verify(&script_pubkey, prevout_sats, &bad_bytes, None, 0);
            assert!(
                matches!(bad_res, Err(Error::ERR_SCRIPT)),
                "Control failed to reject with ERR_SCRIPT on row {label}: {bad_res:?}"
            );
            distinct_controls.insert((script_pubkey.clone(), prevout_sats, bad_bytes));
            total_control_executions += 1;
        }

        if label == "adversary_exported_xpubs" {
            adversary_accepted = true;
            adversary_wtxid = wtxid_hex(&primary_bytes);
        }
    }

    assert!(adversary_accepted);
    assert_eq!(adversary_wtxid, wtxids[60]);
    assert_eq!(
        adversary_wtxid,
        boundary["adversaryBelowHardenedLine"]["forgedWtxid"]
            .as_str()
            .unwrap()
    );

    let distinct_count = distinct_controls.len();
    assert_eq!(distinct_count, 19);
    assert_eq!(total_control_executions, 31);

    let receipt = json!({
        "schema": "utxo-seed-proof-compat.receipt.v1",
        "bitcoinCoreVersion": "26.0",
        "verificationScope": "Single-input SegWit v0 script evaluation via libbitcoinconsensus (pre-Taproot flags); not full transaction or block validation.",
        "fileSha256": file_hashes,
        "inventoryVerified": {
            "total": 64,
            "accepted": accepted_count,
            "rejected": rejected_count
        },
        "distinctControlsRejected": distinct_count,
        "totalControlExecutions": total_control_executions,
        "adversaryForgedAccepted": adversary_accepted,
        "adversaryForgedWtxid": adversary_wtxid
    });

    let receipt_str = format!("{}\n", serde_json::to_string_pretty(&receipt).unwrap());
    fs::write(vectors_dir.join("receipt.json"), receipt_str).unwrap();

    println!(
        "Bitcoin Core 26.0 (libbitcoinconsensus, single-input pre-Taproot flags): 64/64 inventory cases verified (54 accepted, 10 rejected), adversary xpub-forgery accepted (wtxid {adversary_wtxid}), {distinct_count} distinct negative script controls rejected ({total_control_executions} total executions)."
    );
}
