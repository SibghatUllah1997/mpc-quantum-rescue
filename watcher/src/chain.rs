//! Reads the vault through plain JSON-RPC, from several nodes. One node could be down, behind or lying.

use std::{collections::BTreeSet, time::Duration};

use alloy_primitives::{hex, Address, Bytes, B256, U256};
use alloy_sol_types::{sol, SolCall, SolEvent};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};

sol! {
    #[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    struct Call { address target; uint256 value; bytes data; }

    struct Policy { uint48 delay; uint48 configDelay; uint256 dailyLimit; }

    event Received(address indexed from, uint256 amount);
    event Spent(address indexed to, uint256 amount);
    event Queued(bytes32 indexed id, uint256 nonce, uint48 readyAt, Call[] calls);
    event Dropped(bytes32 indexed id);
    event QueueExecuted(bytes32 indexed id);
    event QuorumExecuted(uint256 indexed nonce);
    event GroupKeyLocked();
    event GroupKeyChanged(address groupKey);
    event QuorumChanged(uint256 threshold, bytes32[] keys);
    event PolicyChanged(Policy policy);

    function groupNonce() returns (uint256);
    function quorumNonce() returns (uint256);
    function groupKeyLocked() returns (bool);
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Event {
    Spent {
        to: Address,
        amount: U256,
    },
    Queued {
        id: B256,
        nonce: U256,
        ready_at: u64,
        calls: B256,
        summary: String,
    },
    Dropped {
        id: B256,
    },
    QueueExecuted {
        id: B256,
    },
    QuorumExecuted {
        nonce: U256,
    },
    Locked,
    QuorumChanged,
    /// Other settings changes and deposits. They only happen inside something else that is judged.
    Ignored,
    /// The vault emitted something this tool does not know, so it is the wrong tool or the wrong vault.
    Unknown {
        topic: B256,
    },
}

/// Where a log sits in the chain. Two nodes on the same chain give the same place.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Placed {
    pub block: u64,
    pub index: u64,
    pub tx: B256,
    pub event: Event,
}

/// What one or more nodes say about the vault.
#[derive(Clone, Debug, Default)]
pub struct View {
    pub time: u64,
    pub group_nonce: U256,
    pub quorum_nonce: U256,
    pub locked: bool,
    pub events: BTreeSet<Placed>,
}

impl View {
    /// Believes the worst of what the nodes say. A node that hides something is outvoted by any node
    /// that shows it, and a node that invents something causes a false alarm, which is the safe side.
    pub fn merge(views: &[View]) -> Option<View> {
        let mut all = views.iter().cloned();
        let first = all.next()?;
        Some(all.fold(first, |mut a, b| {
            a.time = a.time.max(b.time);
            a.group_nonce = a.group_nonce.max(b.group_nonce);
            a.quorum_nonce = a.quorum_nonce.max(b.quorum_nonce);
            a.locked &= b.locked;
            a.events.extend(b.events);
            a
        }))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawLog {
    address: Address,
    topics: Vec<B256>,
    data: Bytes,
    block_number: Option<U256>,
    log_index: Option<U256>,
    transaction_hash: Option<B256>,
    #[serde(default)]
    removed: bool,
}

pub fn decode(topics: &[B256], data: &[u8]) -> Result<Event> {
    let Some(&topic) = topics.first() else { return Ok(Event::Unknown { topic: B256::ZERO }) };
    let t = topics.iter().copied();
    Ok(match topic {
        Spent::SIGNATURE_HASH => {
            let e = Spent::decode_raw_log(t, data)?;
            Event::Spent { to: e.to, amount: e.amount }
        }
        Queued::SIGNATURE_HASH => {
            let e = Queued::decode_raw_log(t, data)?;
            let summary = e
                .calls
                .iter()
                .map(|c| {
                    let what =
                        if c.data.is_empty() { String::new() } else { format!(" with {} bytes of data", c.data.len()) };
                    format!("{} wei to {}{what}", c.value, c.target)
                })
                .collect::<Vec<_>>()
                .join(", then ");
            let calls = crate::book::fingerprint(&e.calls);
            Event::Queued { id: e.id, nonce: e.nonce, ready_at: e.readyAt.to::<u64>(), calls, summary }
        }
        Dropped::SIGNATURE_HASH => Event::Dropped { id: Dropped::decode_raw_log(t, data)?.id },
        QueueExecuted::SIGNATURE_HASH => Event::QueueExecuted { id: QueueExecuted::decode_raw_log(t, data)?.id },
        QuorumExecuted::SIGNATURE_HASH => {
            Event::QuorumExecuted { nonce: QuorumExecuted::decode_raw_log(t, data)?.nonce }
        }
        GroupKeyLocked::SIGNATURE_HASH => Event::Locked,
        QuorumChanged::SIGNATURE_HASH => Event::QuorumChanged,
        Received::SIGNATURE_HASH | GroupKeyChanged::SIGNATURE_HASH | PolicyChanged::SIGNATURE_HASH => Event::Ignored,
        _ => Event::Unknown { topic },
    })
}

pub struct Node {
    pub url: String,
    agent: ureq::Agent,
}

impl Node {
    pub fn new(url: &str) -> Self {
        let config = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(15))).build();
        Self { url: url.into(), agent: config.into() }
    }

    fn ask(&self, method: &str, params: Value) -> Result<Value> {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let mut reply: Value = self
            .agent
            .post(&self.url)
            .send_json(&body)
            .map_err(|e| anyhow!("{method}: {e}"))?
            .body_mut()
            .with_config()
            .limit(64 << 20)
            .read_json()
            .with_context(|| format!("{method}: reply is not JSON"))?;
        if let Some(e) = reply.get("error").filter(|e| !e.is_null()) {
            bail!("{method}: {e}");
        }
        reply.get_mut("result").map(Value::take).with_context(|| format!("{method}: no result"))
    }

    fn number(value: &Value) -> Result<u64> {
        let n: U256 = serde_json::from_value(value.clone())?;
        u64::try_from(n).map_err(|_| anyhow!("number too large"))
    }

    fn call<C: SolCall>(&self, vault: Address, call: C, block: &str) -> Result<C::Return> {
        let data = hex::encode_prefixed(call.abi_encode());
        let out: Bytes = serde_json::from_value(self.ask("eth_call", json!([{ "to": vault, "data": data }, block]))?)?;
        // An address with no code answers every call with nothing, which must not read as "all is well".
        ensure!(!out.is_empty(), "nothing answers at the vault's address");
        Ok(C::abi_decode_returns(&out)?)
    }

    /// Everything the vault ever did, as this node tells it, up to one fixed block.
    pub fn view(&self, chain_id: u64, vault: Address, from: u64, step: u64) -> Result<View> {
        let theirs = Self::number(&self.ask("eth_chainId", json!([]))?)?;
        ensure!(theirs == chain_id, "this node is on chain {theirs}, not {chain_id}");
        let head = self.ask("eth_getBlockByNumber", json!(["latest", false]))?;
        let (tip, time) = (Self::number(&head["number"])?, Self::number(&head["timestamp"])?);
        ensure!(tip >= from, "this node is at block {tip}, before the vault existed");
        let at = format!("{tip:#x}");

        let mut view = View {
            time,
            group_nonce: self.call(vault, groupNonceCall {}, &at)?,
            quorum_nonce: self.call(vault, quorumNonceCall {}, &at)?,
            locked: self.call(vault, groupKeyLockedCall {}, &at)?,
            events: BTreeSet::new(),
        };
        let mut start = from;
        while start <= tip {
            let end = tip.min(start.saturating_add(step - 1));
            let filter =
                json!([{ "address": vault, "fromBlock": format!("{start:#x}"), "toBlock": format!("{end:#x}") }]);
            let logs: Vec<RawLog> = serde_json::from_value(self.ask("eth_getLogs", filter)?)?;
            for log in logs {
                ensure!(log.address == vault, "this node returned another contract's logs");
                if log.removed {
                    continue;
                }
                let place = |v: Option<U256>| v.and_then(|n| u64::try_from(n).ok()).context("log without a place");
                view.events.insert(Placed {
                    block: place(log.block_number)?,
                    index: place(log.log_index)?,
                    tx: log.transaction_hash.context("log without a transaction")?,
                    event: decode(&log.topics, &log.data)?,
                });
            }
            start = end + 1;
        }
        // The constructor announces the first list of backup keys. Without that event the scan started
        // too late, or this node keeps no old logs, and older events would be missed in silence.
        ensure!(
            view.events.iter().any(|p| p.event == Event::QuorumChanged),
            "this node does not show the vault being opened, check fromBlock"
        );
        Ok(view)
    }
}
