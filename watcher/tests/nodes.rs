//! Nodes that answer wrongly must count as not answering. "I saw nothing" is only good news from a node
//! that could have seen something.

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
};

use alloy_primitives::{address, hex, keccak256, Address, B256};
use alloy_sol_types::SolEvent;
use serde_json::{json, Value};
use watcher::chain::{decode, Event, Node, QuorumChanged};

const VAULT: Address = address!("0000000000000000000000000000000000000175");
const ZERO: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";

/// A tiny JSON-RPC node on a free local port.
fn node(answer: impl Fn(&str, &Value) -> Value + Send + 'static) -> Node {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream);
            let mut length = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            if reader.read_exact(&mut body).is_err() || length == 0 {
                continue;
            }
            let ask: Value = serde_json::from_slice(&body).unwrap();
            let reply = answer(ask["method"].as_str().unwrap(), &ask["params"]).to_string();
            let head = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length:";
            let _ = write!(reader.get_mut(), "{head} {}\r\n\r\n{reply}", reply.len());
        }
    });
    Node::new(&url)
}

fn opened(vault: Address, block: u64) -> Value {
    let event = QuorumChanged { threshold: alloy_primitives::U256::from(2), keys: vec![B256::repeat_byte(1)] };
    json!({ "address": vault, "topics": [QuorumChanged::SIGNATURE_HASH], "data": hex::encode_prefixed(event.encode_data()),
            "blockNumber": format!("{block:#x}"), "logIndex": "0x0", "transactionHash": ZERO })
}

/// A healthy vault at block 100, opened in block 7.
fn healthy(method: &str, params: &Value) -> Value {
    let result = match method {
        "eth_chainId" => json!("0x1"),
        "eth_getBlockByNumber" => json!({ "number": "0x64", "timestamp": "0x3e8" }),
        "eth_call" => json!(ZERO),
        "eth_getLogs" => {
            let at = |k: &str| u64::from_str_radix(&params[0][k].as_str().unwrap()[2..], 16).unwrap();
            assert!(at("toBlock") - at("fromBlock") < 30, "asked for more blocks than the step");
            if (at("fromBlock")..=at("toBlock")).contains(&7) {
                json!([opened(VAULT, 7)])
            } else {
                json!([])
            }
        }
        other => panic!("unexpected {other}"),
    };
    json!({ "jsonrpc": "2.0", "id": 1, "result": result })
}

fn refusal(node: Node, from: u64) -> String {
    format!("{:#}", node.view(1, VAULT, from, 30).unwrap_err())
}

fn swap(when: &'static str, instead: Value) -> Node {
    node(move |m, p| if m == when { instead.clone() } else { healthy(m, p) })
}

#[test]
fn healthy_node_is_read_in_steps() {
    let view = node(healthy).view(1, VAULT, 0, 30).unwrap();
    assert_eq!((view.time, view.events.len(), view.locked), (1_000, 1, false));
}

#[test]
fn bad_answers_are_failures() {
    assert!(refusal(swap("eth_chainId", json!({ "result": "0xa" })), 0).contains("chain 10"));
    assert!(refusal(swap("eth_call", json!({ "result": "0x" })), 0).contains("nothing answers"));
    assert!(refusal(swap("eth_getLogs", json!({ "error": { "message": "range too large" } })), 0)
        .contains("range too large"));
    assert!(!refusal(swap("eth_getLogs", json!({ "result": null })), 0).is_empty());
    assert!(
        refusal(swap("eth_getLogs", json!({ "result": [opened(Address::ZERO, 7)] })), 0).contains("another contract")
    );
    // No old logs, or a start after the vault was opened.
    assert!(refusal(swap("eth_getLogs", json!({ "result": [] })), 0).contains("check fromBlock"));
    assert!(refusal(node(healthy), 8).contains("check fromBlock"));
    assert!(refusal(node(healthy), 101).contains("before the vault existed"));
    assert!(!refusal(Node::new("http://127.0.0.1:1"), 0).is_empty());
}

#[test]
fn unknown_or_broken_logs_are_not_skipped() {
    let topic = keccak256("Surprise()");
    assert_eq!(decode(&[topic], &[]).unwrap(), Event::Unknown { topic });
    assert!(decode(&[QuorumChanged::SIGNATURE_HASH], &[1, 2, 3]).is_ok());
    assert!(decode(&[watcher::chain::Queued::SIGNATURE_HASH, topic], &[1, 2, 3]).is_err());
}
