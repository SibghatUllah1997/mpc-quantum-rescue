//! What this signer approved. One file per approval, in the same format the ceremony tool signs, so a
//! signer copies the request here before giving their part of the signature.
//!
//! The chain cannot say whether a group signature is real or forged. This folder is the only thing
//! that can, so nobody else should be able to write to it.

use std::{collections::BTreeMap, fs, path::Path};

use alloy_primitives::{keccak256, Address, B256, U256};
use alloy_sol_types::SolValue;
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;

use crate::chain::Call;

/// Identifies a batch of calls. Only used to compare the book with the chain, never signed.
pub fn fingerprint(calls: &[Call]) -> B256 {
    keccak256(calls.abi_encode())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupUse {
    Spend { to: Address, amount: U256 },
    Queue { calls: B256 },
    Cancel { id: B256 },
}

#[derive(Default, Debug)]
pub struct Book {
    /// Every use of the group key, by its counter.
    pub group: BTreeMap<U256, GroupUse>,
    /// Every use of the backup quorum, by its own counter.
    pub quorum: BTreeMap<U256, B256>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    chain_id: u64,
    vault: Address,
    message: Message,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum Message {
    Spend { to: Address, amount: U256, nonce: U256 },
    Queue { calls: Vec<Call>, nonce: U256 },
    Cancel { id: B256, nonce: U256 },
    Quorum { calls: Vec<Call>, nonce: U256 },
    Drill {},
}

impl Book {
    pub fn load(folder: &Path, chain_id: u64, vault: Address) -> Result<Self> {
        let mut files: Vec<_> = fs::read_dir(folder)
            .with_context(|| format!("reading {}", folder.display()))?
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect();
        files.sort();
        let mut book = Self::default();
        for file in files {
            let text = fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
            book.add(&text, chain_id, vault).with_context(|| format!("in {}", file.display()))?;
        }
        Ok(book)
    }

    /// Anything doubtful is an error. A book that is silently incomplete would hide a mistake, and one
    /// with two approvals for the same counter means somebody was asked to sign two things at once.
    pub fn add(&mut self, text: &str, chain_id: u64, vault: Address) -> Result<()> {
        let request: Request = serde_json::from_str(text)?;
        ensure!(request.chain_id == chain_id && request.vault == vault, "this approval is for another vault or chain");
        let (nonce, action) = match request.message {
            Message::Spend { to, amount, nonce } => (nonce, GroupUse::Spend { to, amount }),
            Message::Queue { calls, nonce } => (nonce, GroupUse::Queue { calls: fingerprint(&calls) }),
            Message::Cancel { id, nonce } => (nonce, GroupUse::Cancel { id }),
            Message::Quorum { calls, nonce } => {
                let calls = fingerprint(&calls);
                if self.quorum.insert(nonce, calls).is_some_and(|old| old != calls) {
                    bail!("two different quorum approvals use counter {nonce}");
                }
                return Ok(());
            }
            Message::Drill {} => return Ok(()),
        };
        if self.group.insert(nonce, action.clone()).is_some_and(|old| old != action) {
            bail!("two different group approvals use counter {nonce}");
        }
        Ok(())
    }
}
