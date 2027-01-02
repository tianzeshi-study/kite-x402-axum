//! Read-only Kite JSON-RPC reconciliation of EIP-3009 authorization events.

use std::time::Duration;

use kite_x402_axum::{
    kite::{KITE_MAINNET, KITE_TESTNET},
    settlement_ledger::SettlementReconciliation,
    settlement_store::SettlementStorageError,
};
use reqwest::{Client, Url};
use serde_json::{json, Value};

// Keep the event signatures in sync with the manual reconciliation CLI.
const USED: &str = "0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5";
const CANCELED: &str = "0x1cdd46ff242716cdaa72d159d339a485b3438398348d68f09d7c8c0a59353d81";
const TRANSFER: &str = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const CONFIRMATIONS: i64 = 12;
const BLOCKS_PER_SCAN: i64 = 1000;
const MAX_RPC_BODY: usize = 1024 * 1024;

#[derive(Clone)]
pub(crate) struct ChainRpc {
    http: Client,
    mainnet: Url,
    testnet: Url,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ScanResult {
    Wait,
    Advance(i64),
    Resolved {
        state: &'static str,
        transaction: String,
    },
}

pub(crate) fn normalized_hex(value: &str, bytes: usize) -> Option<String> {
    let digits = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))?;
    (digits.len() == bytes * 2 && digits.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| format!("0x{}", digits.to_ascii_lowercase()))
}

fn error(message: &'static str) -> SettlementStorageError {
    SettlementStorageError(message.into())
}

fn quantity(value: &Value) -> Option<i64> {
    let digits = value.as_str()?.strip_prefix("0x")?;
    if digits.is_empty()
        || (digits.starts_with('0') && digits.len() > 1)
        || !digits.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    i64::from_str_radix(digits, 16).ok()
}

fn hex_field(value: &Value, bytes: usize) -> Option<String> {
    normalized_hex(value.as_str()?, bytes)
}

fn check_transaction_indices(
    receipt: &Value,
    event: Option<&Value>,
) -> Result<(), SettlementStorageError> {
    let logs = receipt["logs"]
        .as_array()
        .ok_or_else(|| error("Invalid receipt logs"))?;
    // Older RPCs may omit the index on the receipt itself. Compare all supplied
    // positions, even when the only ones available are on individual logs.
    let mut expected = None;
    for record in event.into_iter().chain([receipt]).chain(logs) {
        let Some(value) = record.get("transactionIndex") else {
            continue;
        };
        let index = quantity(value).ok_or_else(|| error("Invalid transaction index"))?;
        if expected.is_some_and(|previous| previous != index) {
            return Err(error("Inconsistent transaction index in receipt evidence"));
        }
        expected = Some(index);
    }
    Ok(())
}

fn padded_address(value: &str) -> String {
    let digits = value.trim_start_matches("0x");
    format!("0x{digits:0>64}")
}

fn matches_event(log: &Value, asset: &str, topics: &[&str]) -> bool {
    log.get("removed")
        .is_none_or(|removed| removed.as_bool() == Some(false))
        && log["address"]
            .as_str()
            .is_some_and(|address| address.eq_ignore_ascii_case(asset))
        && log["topics"].as_array().is_some_and(|actual| {
            actual.len() == topics.len()
                && actual.iter().zip(topics).all(|(a, b)| {
                    a.as_str()
                        .is_some_and(|topic| topic.eq_ignore_ascii_case(b))
                })
        })
}

impl ChainRpc {
    pub(crate) fn new(mainnet: &str, testnet: &str) -> Result<Self, SettlementStorageError> {
        fn url(value: &str) -> Result<Url, SettlementStorageError> {
            let parsed = Url::parse(value).map_err(|_| error("Invalid reconciliation RPC URL"))?;
            if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                return Err(error("Reconciliation RPC URL must use HTTP or HTTPS"));
            }
            Ok(parsed)
        }
        Ok(Self {
            http: Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(5))
                .build()
                .map_err(|_| error("Could not create reconciliation HTTP client"))?,
            mainnet: url(mainnet)?,
            testnet: url(testnet)?,
        })
    }

    async fn call(
        &self,
        network: &str,
        method: &'static str,
        params: Value,
    ) -> Result<Value, SettlementStorageError> {
        let url = match network {
            n if n == KITE_MAINNET.network => &self.mainnet,
            n if n == KITE_TESTNET.network => &self.testnet,
            _ => return Err(error("Unsupported reconciliation network")),
        };
        let mut response = self
            .http
            .post(url.clone())
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
            .send()
            .await
            .map_err(|_| error("Could not reach reconciliation RPC"))?;
        if !response.status().is_success() {
            return Err(error("Reconciliation RPC returned an HTTP error"));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| error("Incomplete RPC response"))?
        {
            if chunk.len() > MAX_RPC_BODY - bytes.len() {
                return Err(error("Reconciliation RPC response exceeded its size limit"));
            }
            bytes.extend_from_slice(&chunk);
        }
        let mut body: Value =
            serde_json::from_slice(&bytes).map_err(|_| error("Invalid RPC JSON response"))?;
        if body["jsonrpc"] != "2.0" || body["id"] != 1 || body.get("error").is_some() {
            return Err(error("Invalid reconciliation RPC result"));
        }
        body.as_object_mut()
            .and_then(|object| object.remove("result"))
            .ok_or_else(|| error("Missing reconciliation RPC result"))
    }

    pub(crate) async fn head(&self, network: &str) -> Result<i64, SettlementStorageError> {
        let number = self.call(network, "eth_chainId", json!([])).await?;
        let expected = network
            .strip_prefix("eip155:")
            .and_then(|s| s.parse::<i64>().ok());
        if quantity(&number)
            .zip(expected)
            .is_none_or(|(actual, expected)| actual != expected)
        {
            return Err(error("Reconciliation RPC is on the wrong chain"));
        }
        let head = self.call(network, "eth_blockNumber", json!([])).await?;
        quantity(&head).ok_or_else(|| error("Reconciliation RPC returned an invalid block height"))
    }

    async fn check_canonical_block(
        &self,
        network: &str,
        block: i64,
        hash: &str,
    ) -> Result<(), SettlementStorageError> {
        // A stale receipt from a fork is not evidence for or against the payment.
        let canonical = self
            .call(
                network,
                "eth_getBlockByNumber",
                json!([format!("0x{block:x}"), false]),
            )
            .await?;
        if quantity(&canonical["number"]) != Some(block)
            || hex_field(&canonical["hash"], 32).as_deref() != Some(hash)
        {
            return Err(error("Receipt block is not canonical according to the RPC"));
        }
        Ok(())
    }

    pub(crate) async fn check_reported(
        &self,
        payment: &SettlementReconciliation,
        transaction: &str,
    ) -> Result<Option<&'static str>, SettlementStorageError> {
        let through = self.head(&payment.network).await? - CONFIRMATIONS;
        let receipt = self
            .call(
                &payment.network,
                "eth_getTransactionReceipt",
                json!([transaction]),
            )
            .await?;
        if receipt.is_null() {
            return Ok(None);
        }
        let block = quantity(&receipt["blockNumber"])
            .ok_or_else(|| error("Reported receipt has an invalid block height"))?;
        let hash = hex_field(&receipt["blockHash"], 32)
            .ok_or_else(|| error("Reported receipt has an invalid block hash"))?;
        if hex_field(&receipt["transactionHash"], 32).as_deref() != Some(transaction) {
            return Err(error("Receipt did not match the reported transaction hash"));
        }
        if block > through {
            return Ok(None);
        }
        check_transaction_indices(&receipt, None)?;
        self.check_canonical_block(&payment.network, block, &hash)
            .await?;
        let state = match quantity(&receipt["status"]) {
            Some(1) => receipt_state(&receipt, payment, None)?,
            Some(0) if receipt["logs"].as_array().is_some_and(Vec::is_empty) => "transfer_mismatch",
            _ => return Err(error("Invalid status or logs in reported receipt")),
        };
        Ok(Some(state))
    }

    pub(crate) async fn scan(
        &self,
        payment: &SettlementReconciliation,
        from: i64,
    ) -> Result<ScanResult, SettlementStorageError> {
        let through = self.head(&payment.network).await? - CONFIRMATIONS;
        let to = through.min(from.saturating_add(BLOCKS_PER_SCAN - 1));
        if to < from {
            return Ok(ScanResult::Wait);
        }
        let payer = padded_address(&payment.payer);
        let logs = self
            .call(
                &payment.network,
                "eth_getLogs",
                json!([{
                    "address": payment.asset,
                    "fromBlock": format!("0x{from:x}"),
                    "toBlock": format!("0x{to:x}"),
                    "topics": [[USED, CANCELED], payer, payment.nonce],
                }]),
            )
            .await?;
        let logs = logs
            .as_array()
            .ok_or_else(|| error("Invalid authorization log list"))?;
        let event = match logs.as_slice() {
            [] => return Ok(ScanResult::Advance(to + 1)),
            [event] => event,
            _ => return Err(error("Inconsistent authorization log list")),
        };
        let used = [USED, payer.as_str(), payment.nonce.as_str()];
        let canceled = [CANCELED, payer.as_str(), payment.nonce.as_str()];
        let is_canceled = matches_event(event, &payment.asset, &canceled);
        if !is_canceled && !matches_event(event, &payment.asset, &used) {
            return Err(error("Authorization event did not match the payment"));
        }
        let block = quantity(&event["blockNumber"]).filter(|block| (from..=to).contains(block));
        let hash = hex_field(&event["blockHash"], 32);
        let index = quantity(&event["logIndex"]);
        let tx = hex_field(&event["transactionHash"], 32);
        let (Some(block), Some(hash), Some(index), Some(transaction)) = (block, hash, index, tx)
        else {
            return Err(error("Invalid authorization event metadata"));
        };
        let receipt = self
            .call(
                &payment.network,
                "eth_getTransactionReceipt",
                json!([transaction]),
            )
            .await?;
        if receipt.is_null() {
            return Ok(ScanResult::Wait);
        }
        if hex_field(&receipt["transactionHash"], 32).as_ref() != Some(&transaction)
            || hex_field(&receipt["blockHash"], 32).as_ref() != Some(&hash)
            || quantity(&receipt["blockNumber"]) != Some(block)
            || quantity(&receipt["status"]) != Some(1)
        {
            return Err(error("Authorization receipt did not match the event"));
        }
        check_transaction_indices(&receipt, Some(event))?;
        self.check_canonical_block(&payment.network, block, &hash)
            .await?;
        let state = receipt_state(&receipt, payment, Some((index, is_canceled)))?;
        Ok(ScanResult::Resolved { state, transaction })
    }
}

fn receipt_state(
    receipt: &Value,
    payment: &SettlementReconciliation,
    scanned_event: Option<(i64, bool)>,
) -> Result<&'static str, SettlementStorageError> {
    let logs = receipt["logs"]
        .as_array()
        .ok_or_else(|| error("Invalid receipt logs"))?;
    // A log may omit membership fields (older RPC shapes did not include them),
    // but any field that is present must agree with the receipt that holds it.
    // Otherwise a foreign transaction's Transfer log could be replayed into a
    // receipt to confirm a payment that never reached the payee.
    let receipt_tx = hex_field(&receipt["transactionHash"], 32);
    let receipt_block_hash = hex_field(&receipt["blockHash"], 32);
    let receipt_block = quantity(&receipt["blockNumber"]);
    for log in logs {
        if hex_field(&log["address"], 20).is_none()
            || log["topics"]
                .as_array()
                .is_none_or(|topics| topics.iter().any(|topic| hex_field(topic, 32).is_none()))
            || log
                .get("removed")
                .is_some_and(|removed| removed.as_bool() != Some(false))
        {
            return Err(error("Invalid log in settlement receipt"));
        }
        // 旧 RPC 可省略索引；已提供的索引必须是有效数量，不能用数组位置替代链上证据。
        if log
            .get("logIndex")
            .is_some_and(|value| quantity(value).is_none())
        {
            return Err(error("Receipt log has an invalid log index"));
        }
        if let Some(tx) = log.get("transactionHash") {
            if hex_field(tx, 32).as_ref() != receipt_tx.as_ref() {
                return Err(error(
                    "Receipt log transaction hash disagrees with its receipt",
                ));
            }
        }
        if let Some(block_hash) = log.get("blockHash") {
            if hex_field(block_hash, 32).as_ref() != receipt_block_hash.as_ref() {
                return Err(error("Receipt log block hash disagrees with its receipt"));
            }
        }
        if let Some(block_number) = log.get("blockNumber") {
            if quantity(block_number) != receipt_block {
                return Err(error("Receipt log block number disagrees with its receipt"));
            }
        }
    }
    let payer = padded_address(&payment.payer);
    let used = [USED, payer.as_str(), payment.nonce.as_str()];
    let canceled = [CANCELED, payer.as_str(), payment.nonce.as_str()];
    let mut matching = logs.iter().enumerate().filter(|(_, log)| {
        matches_event(log, &payment.asset, &used) || matches_event(log, &payment.asset, &canceled)
    });
    let Some((position, log)) = matching.next() else {
        return if scanned_event.is_some() {
            Err(error("Receipt is missing the authorization event"))
        } else {
            Ok("transfer_mismatch")
        };
    };
    let index = quantity(&log["logIndex"]);
    let is_canceled = matches_event(log, &payment.asset, &canceled);
    if matching.next().is_some()
        || index.is_none()
        || scanned_event.is_some_and(|(expected_index, expected_canceled)| {
            index != Some(expected_index) || is_canceled != expected_canceled
        })
    {
        return Err(error("Inconsistent authorization event in receipt"));
    }
    if is_canceled {
        return Ok("canceled");
    }
    let amount = payment
        .amount_atomic
        .parse::<num_bigint::BigUint>()
        .map_err(|_| error("Invalid journal amount"))?;
    let data = format!("0x{amount:064x}");
    let pay_to = padded_address(&payment.pay_to);
    let transfer = [TRANSFER, used[1], pay_to.as_str()];
    // In Kite's EIP-3009 tokens the transfer follows its authorization event.
    if let Some(next) = logs
        .get(position + 1)
        .filter(|next| matches_event(next, &payment.asset, &transfer))
    {
        // Array adjacency cannot override contradictory on-chain log indices.
        if next.get("logIndex").is_some_and(|value| {
            index
                .and_then(|index| index.checked_add(1))
                .is_none_or(|expected| quantity(value) != Some(expected))
        }) {
            return Err(error(
                "Receipt transfer log index is not adjacent to its authorization",
            ));
        }
        let actual = hex_field(&next["data"], 32)
            .ok_or_else(|| error("Receipt transfer has an invalid amount"))?;
        Ok(if actual == data {
            "confirmed"
        } else {
            "transfer_mismatch"
        })
    } else {
        Ok("transfer_mismatch")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::post, Json, Router};
    use kite_x402_axum::kite::KITE_TESTNET;

    fn payment() -> SettlementReconciliation {
        SettlementReconciliation {
            network: KITE_TESTNET.network.to_owned(),
            asset: KITE_TESTNET.asset_address.to_owned(),
            payer: "0x1111111111111111111111111111111111111111".to_owned(),
            pay_to: "0xE2E0000000000000000000000000000000000E2E".to_owned(),
            amount_atomic: "20000000000000000000".to_owned(),
            nonce: format!("0x{:064x}", 17),
        }
    }

    /// Build a self-consistent receipt whose Transfer log optionally carries a
    /// transaction hash from a *different* transaction (a foreign log).
    fn payloads(foreign_transfer: bool) -> (Value, Value) {
        let payment = payment();
        let tx = format!("0x{:064x}", 0xab);
        let foreign_tx = format!("0x{:064x}", 0x77);
        let block_hash = format!("0x{:064x}", 0xcd);
        let payer = padded_address(&payment.payer);
        let pay_to = padded_address(&payment.pay_to);
        let nonce = payment.nonce.as_str();
        let transfer_tx = if foreign_transfer {
            foreign_tx.as_str()
        } else {
            tx.as_str()
        };

        let authorization = json!({
            "address": payment.asset,
            "topics": [USED, payer, nonce],
            "removed": false,
            "transactionHash": tx,
            "blockHash": block_hash,
            "blockNumber": "0x111",
            "logIndex": "0x1",
        });
        let amount = payment
            .amount_atomic
            .parse::<num_bigint::BigUint>()
            .unwrap();
        let transfer = json!({
            "address": payment.asset,
            "topics": [TRANSFER, payer, pay_to],
            "removed": false,
            // This is the only inconsistent field: it claims the Transfer
            // belongs to another transaction than the receipt that holds it.
            "transactionHash": transfer_tx,
            "blockHash": block_hash,
            "blockNumber": "0x111",
            "data": format!("0x{amount:064x}"),
        });
        let receipt = json!({
            "transactionHash": tx,
            "blockHash": block_hash,
            "blockNumber": "0x111",
            "status": "0x1",
            "logs": [authorization, transfer],
        });
        (json!([authorization]), receipt)
    }

    async fn mock_rpc(foreign_transfer: bool) -> String {
        let (events, receipt) = payloads(foreign_transfer);
        mock_rpc_payloads(events, receipt).await
    }

    async fn mock_rpc_payloads(events: Value, receipt: Value) -> String {
        let block = json!({ "number": receipt["blockNumber"], "hash": receipt["blockHash"] });
        mock_rpc_with_block(Some(events), receipt, "0x130", block).await
    }

    async fn mock_rpc_with_block(
        events: Option<Value>,
        receipt: Value,
        head: &'static str,
        canonical: Value,
    ) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let router = Router::new().route(
            "/",
            post(move |Json(req): Json<Value>| {
                let events = events.clone();
                let receipt = receipt.clone();
                let canonical = canonical.clone();
                async move {
                    let result = match req["method"].as_str().unwrap() {
                        "eth_chainId" => json!("0x940"),
                        "eth_blockNumber" => json!(head),
                        "eth_getLogs" => events.expect("reported receipts must be checked by hash"),
                        "eth_getTransactionReceipt" => receipt,
                        "eth_getBlockByNumber" => canonical,
                        other => panic!("unexpected RPC method: {other}"),
                    };
                    Json(json!({"jsonrpc": "2.0", "id": req["id"], "result": result}))
                }
            }),
        );
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        url
    }

    #[tokio::test]
    async fn reported_receipts_wait_for_twelve_blocks_and_resolve_only_with_consistent_proof() {
        let (_, matching) = payloads(false);
        let tx = matching["transactionHash"].as_str().unwrap().to_owned();
        let canonical = json!({ "number": "0x111", "hash": matching["blockHash"] });
        let mut wrong_hash = matching.clone();
        wrong_hash["transactionHash"] = json!(format!("0x{:064x}", 0x77));
        let mut wrong_amount = matching.clone();
        wrong_amount["logs"][1]["data"] = json!(format!("0x{:064x}", 1));
        let mut unrelated = matching.clone();
        unrelated["logs"].as_array_mut().unwrap().remove(0);
        let mut reverted = matching.clone();
        reverted["status"] = json!("0x0");
        reverted["logs"] = json!([]);
        let mut invalid_revert = reverted.clone();
        invalid_revert["transactionIndex"] = Value::Null;
        let mut canceled = matching.clone();
        canceled["logs"][0]["topics"][0] = json!(CANCELED);
        canceled["logs"].as_array_mut().unwrap().pop();
        let mut removed = matching.clone();
        removed["logs"][0]["removed"] = json!(true);

        for (receipt, head, block, expected) in [
            (Value::Null, "0x11d", canonical.clone(), Ok(None)),
            (matching.clone(), "0x11c", canonical.clone(), Ok(None)),
            (
                matching.clone(),
                "0x11d",
                canonical.clone(),
                Ok(Some("confirmed")),
            ),
            (
                matching,
                "0x11d",
                json!({"number": "0x111", "hash": format!("0x{:064x}", 0x77)}),
                Err(()),
            ),
            (wrong_hash, "0x11d", canonical.clone(), Err(())),
            (payloads(true).1, "0x11d", canonical.clone(), Err(())),
            (
                wrong_amount,
                "0x11d",
                canonical.clone(),
                Ok(Some("transfer_mismatch")),
            ),
            (
                unrelated,
                "0x11d",
                canonical.clone(),
                Ok(Some("transfer_mismatch")),
            ),
            (
                reverted,
                "0x11d",
                canonical.clone(),
                Ok(Some("transfer_mismatch")),
            ),
            (canceled, "0x11d", canonical.clone(), Ok(Some("canceled"))),
            (invalid_revert, "0x11d", canonical.clone(), Err(())),
            (removed, "0x11d", canonical, Err(())),
        ] {
            let url = mock_rpc_with_block(None, receipt, head, block).await;
            let rpc = ChainRpc::new(&url, &url).unwrap();
            assert_eq!(
                rpc.check_reported(&payment(), &tx).await.map_err(|_| ()),
                expected
            );
        }
    }

    #[tokio::test]
    async fn nonce_scan_requires_a_canonical_block_before_resolving() {
        let (events, receipt) = payloads(false);
        let block = json!({ "number": receipt["blockNumber"], "hash": receipt["blockHash"] });
        let stale = json!({ "number": receipt["blockNumber"], "hash": format!("0x{:064x}", 0xef) });
        let wrong_height = json!({ "number": "0x112", "hash": receipt["blockHash"] });

        for inconsistent_block in [stale, wrong_height, Value::Null] {
            let url = mock_rpc_with_block(
                Some(events.clone()),
                receipt.clone(),
                "0x130",
                inconsistent_block,
            )
            .await;
            let rpc = ChainRpc::new(&url, &url).unwrap();
            let result = rpc.scan(&payment(), 0).await;
            assert!(result.is_err(), "unexpected scan result: {result:?}");
        }

        let tx = receipt["transactionHash"].as_str().unwrap().to_owned();
        let url = mock_rpc_with_block(Some(events), receipt, "0x130", block).await;
        let rpc = ChainRpc::new(&url, &url).unwrap();
        assert_eq!(
            rpc.scan(&payment(), 0).await.unwrap(),
            ScanResult::Resolved {
                state: "confirmed",
                transaction: tx
            },
        );
    }

    #[tokio::test]
    async fn receipt_log_from_foreign_transaction_never_confirms() {
        let url = mock_rpc(true).await;
        let rpc = ChainRpc::new(&url, &url).unwrap();
        let result = rpc.scan(&payment(), 0).await;
        assert!(
            !matches!(
                result,
                Ok(ScanResult::Resolved {
                    state: "confirmed",
                    ..
                })
            ),
            "a Transfer log from a foreign transaction must never confirm a payment: {result:?}"
        );
    }

    #[tokio::test]
    async fn receipt_logs_with_consistent_metadata_still_confirm() {
        let url = mock_rpc(false).await;
        let rpc = ChainRpc::new(&url, &url).unwrap();
        assert!(matches!(
            rpc.scan(&payment(), 0).await,
            Ok(ScanResult::Resolved {
                state: "confirmed",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn transaction_index_must_agree_across_the_receipt_and_all_logs() {
        for (receipt_index, auth_index, transfer_index, valid) in [
            (Some("0x0"), None, "0x0", true),
            (Some("0xA"), Some("0xa"), "0xa", true),
            (None, None, "0x3", true),
            (Some("0x0"), None, "0x1", false),
            (None, Some("0x2"), "0x3", false),
            (Some("0x01"), None, "0x1", false),
            (None, None, "0x8000000000000000", false),
        ] {
            let (events, mut receipt) = payloads(false);
            let tx = receipt["transactionHash"].as_str().unwrap().to_owned();
            if let Some(index) = receipt_index {
                receipt["transactionIndex"] = json!(index);
            }
            if let Some(index) = auth_index {
                receipt["logs"][0]["transactionIndex"] = json!(index);
            }
            receipt["logs"][1]["transactionIndex"] = json!(transfer_index);
            let url = mock_rpc_payloads(events, receipt).await;
            let rpc = ChainRpc::new(&url, &url).unwrap();
            let reported = rpc.check_reported(&payment(), &tx).await;
            let scanned = rpc.scan(&payment(), 0).await;
            if valid {
                assert_eq!(reported.unwrap(), Some("confirmed"));
                assert_eq!(
                    scanned.unwrap(),
                    ScanResult::Resolved {
                        state: "confirmed",
                        transaction: tx
                    }
                );
            } else {
                assert!(reported.is_err(), "reported: {reported:?}");
                assert!(scanned.is_err(), "scanned: {scanned:?}");
            }
        }
    }

    #[tokio::test]
    async fn transaction_index_on_scanned_cancellation_must_match_the_receipt() {
        let (mut events, mut receipt) = payloads(false);
        events[0]["topics"][0] = json!(CANCELED);
        receipt["logs"] = events.clone();
        receipt["transactionIndex"] = json!("0x1");
        for index in [json!("0x0"), Value::Null, json!(1)] {
            events[0]["transactionIndex"] = index;
            let url = mock_rpc_payloads(events.clone(), receipt.clone()).await;
            let rpc = ChainRpc::new(&url, &url).unwrap();
            let result = rpc.scan(&payment(), 0).await;
            assert!(result.is_err(), "scanned: {result:?}");
        }
    }

    fn indexed_receipt(index: i64, transfer_index: Option<Value>) -> Value {
        let (_, mut receipt) = payloads(false);
        receipt["logs"][0]["logIndex"] = json!(format!("0x{index:x}"));
        if let Some(value) = transfer_index {
            receipt["logs"][1]["logIndex"] = value;
        }
        receipt
    }

    fn state_for_indexed_receipt(
        receipt: &Value,
        index: i64,
    ) -> Result<&'static str, SettlementStorageError> {
        let payment = payment();
        receipt_state(receipt, &payment, Some((index, false)))
    }

    #[test]
    fn reconciliation_log_index_rejects_nonadjacent_transfer_indices() {
        for value in ["0x0", "0x1", "0x3", "0x80"] {
            let receipt = indexed_receipt(1, Some(json!(value)));
            let result = state_for_indexed_receipt(&receipt, 1);
            assert!(
                result.is_err(),
                "contradictory transfer log index confirmed: {value}: {result:?}"
            );
        }
    }

    #[test]
    fn reconciliation_log_index_rejects_malformed_supplied_indices() {
        for value in [
            json!(2),
            json!(-1),
            Value::Null,
            json!(true),
            json!("0x"),
            json!("0x02"),
            json!("bad"),
        ] {
            for position in [1, 2] {
                let mut receipt = indexed_receipt(1, None);
                if position == 2 {
                    receipt["logs"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!({"logIndex": value}));
                } else {
                    receipt["logs"][1]["logIndex"] = value.clone();
                }
                let result = state_for_indexed_receipt(&receipt, 1);
                assert!(
                    result.is_err(),
                    "malformed receipt log index confirmed at {position}: {value}: {result:?}"
                );
            }
        }
    }

    #[test]
    fn reconciliation_log_index_preserves_missing_consecutive_and_global_indices() {
        for (index, next) in [
            (1, None),
            (1, Some(json!("0x2"))),
            (128, Some(json!("0x81"))),
        ] {
            let receipt = indexed_receipt(index, next);
            assert_eq!(
                state_for_indexed_receipt(&receipt, index).unwrap(),
                "confirmed"
            );
        }
    }

    #[tokio::test]
    async fn reconciliation_log_index_scan_rejects_contradictory_transfer_index() {
        let (events, _) = payloads(false);
        let receipt = indexed_receipt(1, Some(json!("0x3")));
        let url = mock_rpc_payloads(events, receipt).await;
        let rpc = ChainRpc::new(&url, &url).unwrap();
        let result = rpc.scan(&payment(), 0).await;
        assert!(
            result.is_err(),
            "HTTP RPC scan confirmed contradictory log indices: {result:?}"
        );
    }

    #[tokio::test]
    async fn reconciliation_log_index_scan_preserves_missing_and_consecutive_indices() {
        for next in [None, Some(json!("0x2"))] {
            let (events, _) = payloads(false);
            let url = mock_rpc_payloads(events, indexed_receipt(1, next)).await;
            let rpc = ChainRpc::new(&url, &url).unwrap();
            assert!(matches!(
                rpc.scan(&payment(), 0).await,
                Ok(ScanResult::Resolved {
                    state: "confirmed",
                    ..
                })
            ));
        }
    }

    #[test]
    fn reconciliation_log_index_rejects_overflow_instead_of_confirming() {
        let receipt = indexed_receipt(i64::MAX, Some(json!(format!("0x{:x}", i64::MAX))));
        let result = state_for_indexed_receipt(&receipt, i64::MAX);
        assert!(
            result.is_err(),
            "overflowing adjacent log index confirmed: {result:?}"
        );
    }

    fn random_json(rng: &mut crate::test_util::Rng) -> Value {
        match rng.below(7) {
            0 => Value::Null,
            1 => json!(rng.chance(2)),
            2 => json!(rng.next_u64()),
            3 => json!(format!("0x{:x}", rng.next_u64())),
            4 => json!(rng.hostile_string(80)),
            5 => json!([]),
            _ => json!({}),
        }
    }

    /// Well-formed but wrong values reach the comparisons themselves; the
    /// random ones only test the parsing in front of them.
    fn damaged_value(field: &str, rng: &mut crate::test_util::Rng) -> Value {
        match (field, rng.below(3)) {
            ("data", 0) => json!(format!("0x{:064x}", rng.below(5000))),
            ("topics", 0) => json!([
                TRANSFER,
                padded_address(&payment().payer),
                format!("0x{:064x}", rng.below(9))
            ]),
            ("address", 0) => json!(format!("0x{:040x}", rng.below(9))),
            _ => random_json(rng),
        }
    }

    /// Damage one field of a valid receipt at a time: parsing must never
    /// panic, and "confirmed" must keep requiring the exact transfer.
    #[test]
    fn damaged_receipts_never_confirm_a_different_transfer() {
        let payment = payment();
        let (_, valid) = payloads(false);
        let check = |receipt: &Value| receipt_state(receipt, &payment, Some((1, false)));
        assert_eq!(check(&valid).unwrap(), "confirmed");

        let mut rng = crate::test_util::Rng::new(0x4ece);
        const FIELDS: [&str; 7] = [
            "address",
            "topics",
            "data",
            "removed",
            "logIndex",
            "blockHash",
            "transactionHash",
        ];
        for _ in 0..20_000 {
            let mut receipt = valid.clone();
            let log = rng.index(2);
            let field = FIELDS[rng.index(FIELDS.len())];
            receipt["logs"][log][field] = damaged_value(field, &mut rng);
            let verdict = check(&receipt);
            // These fields identify the money movement: no other value passes.
            if log == 1 && ["address", "topics", "data"].contains(&field) {
                assert_ne!(verdict.ok(), Some("confirmed"), "{field}: {receipt}");
            }
        }
        for _ in 0..2000 {
            let mut receipt = valid.clone();
            receipt["logs"] = random_json(&mut rng);
            assert!(check(&receipt).is_err(), "{receipt}");
        }
    }

    #[test]
    fn rpc_scalars_agree_with_a_strict_reference() {
        let mut rng = crate::test_util::Rng::new(0x4e8);
        let alphabet: Vec<char> = "0019afAFgx+- ".chars().collect();
        for _ in 0..30_000 {
            let len = rng.index(20);
            let digits = rng.string_from(&alphabet, len);
            let text = format!("0x{digits}");
            let hex = !digits.is_empty() && digits.chars().all(|c| c.is_ascii_hexdigit());
            // JSON-RPC quantities carry no leading zeros and must fit in i64.
            let expected = (hex && (digits == "0" || !digits.starts_with('0')))
                .then(|| u128::from_str_radix(&digits, 16).ok())
                .flatten()
                .and_then(|n| i64::try_from(n).ok());
            assert_eq!(quantity(&json!(text)), expected, "{text:?}");

            let bytes = len / 2;
            let exact = digits.len() == bytes * 2 && digits.chars().all(|c| c.is_ascii_hexdigit());
            assert_eq!(
                normalized_hex(&text, bytes),
                exact.then(|| text.to_ascii_lowercase()),
                "{text:?}"
            );
        }
    }

    #[tokio::test]
    async fn hostile_rpc_answers_are_errors_not_resolutions() {
        use std::sync::{Arc, Mutex};

        let body = Arc::new(Mutex::new(String::new()));
        let served = Arc::clone(&body);
        let router = Router::new().route(
            "/",
            post(move || {
                let reply = served.lock().unwrap().clone();
                async move { reply }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let rpc = ChainRpc::new(&url, &url).unwrap();

        let mut replies = vec![
            String::new(),
            "null".into(),
            "[]".into(),
            "{}".into(),
            "[".repeat(100_000),
            "x".repeat(MAX_RPC_BODY + 1),
            r#"{"jsonrpc":"1.0","id":1,"result":"0x940"}"#.into(),
            r#"{"jsonrpc":"2.0","id":2,"result":"0x940"}"#.into(),
            r#"{"jsonrpc":"2.0","id":1,"error":{},"result":"0x940"}"#.into(),
            r#"{"jsonrpc":"2.0","id":1,"result":"0x1"}"#.into(),
        ];
        let mut rng = crate::test_util::Rng::new(0x49c);
        replies.extend((0..200).map(|_| rng.hostile_string(60)));
        for reply in replies {
            body.lock().unwrap().clone_from(&reply);
            let outcome = rpc.scan(&payment(), 1).await;
            assert!(outcome.is_err(), "{reply:.80}");
        }
    }

    /// The reported-receipt path needs the same care as the scanner: damage one
    /// field of an otherwise confirmed receipt and it must not stay confirmed
    /// unless the field is irrelevant to the transfer.
    #[tokio::test]
    async fn damaged_reported_receipts_never_confirm_a_different_transfer() {
        let (_, valid) = payloads(false);
        let transaction = valid["transactionHash"].as_str().unwrap().to_owned();
        let canonical = json!({ "number": "0x111", "hash": valid["blockHash"] });
        let mut rng = crate::test_util::Rng::new(0x4e90);
        let fields = [
            "address",
            "topics",
            "data",
            "removed",
            "logIndex",
            "blockHash",
        ];
        for round in 0..400 {
            let mut receipt = valid.clone();
            let field = fields[rng.index(fields.len())];
            let value = damaged_value(field, &mut rng);
            receipt["logs"][1][field] = value.clone();
            let url = mock_rpc_with_block(None, receipt.clone(), "0x11d", canonical.clone()).await;
            let rpc = ChainRpc::new(&url, &url).unwrap();
            let verdict = rpc.check_reported(&payment(), &transaction).await;
            if ["address", "topics", "data"].contains(&field) {
                assert!(
                    !matches!(verdict, Ok(Some("confirmed"))),
                    "round {round}: {field} = {value}"
                );
            }
        }
    }
}
