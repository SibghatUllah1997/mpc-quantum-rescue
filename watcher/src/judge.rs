//! Compares the chain with the book. No clock, no network, no memory of earlier runs: the same inputs
//! always give the same findings, so there is no saved state that could go stale or be tampered with.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, U256};
use serde::Serialize;

use crate::{
    book::{Book, GroupUse},
    chain::{Event, View},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Level {
    /// Somebody else controls a key. Act now.
    Alarm,
    /// It happened, but the group key is locked and nothing more can come of it.
    Past,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub level: Level,
    pub what: String,
    /// Chain time from which the forged batch can run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runs_at: Option<u64>,
}

pub fn judge(view: &View, book: &Book) -> Vec<Finding> {
    let mut found = BTreeSet::new();
    let group_level = if view.locked { Level::Past } else { Level::Alarm };
    let mut report = |level, what: String, runs_at| {
        found.insert(Finding { level, what, runs_at });
    };

    let mut dropped: BTreeSet<B256> = BTreeSet::new();
    let mut executed: BTreeSet<B256> = BTreeSet::new();
    let (mut quorum_actions, mut quorum_lists) = (0u64, 0u64);
    for placed in &view.events {
        match &placed.event {
            Event::Dropped { id } => _ = dropped.insert(*id),
            Event::QueueExecuted { id } => _ = executed.insert(*id),
            Event::QuorumExecuted { .. } => quorum_actions += 1,
            Event::QuorumChanged => quorum_lists += 1,
            _ => {}
        }
    }

    // Approved payments whose counter has passed. Each one may explain one payment on chain.
    let mut payments: BTreeMap<(Address, U256), Vec<U256>> = BTreeMap::new();
    for (nonce, action) in book.group.range(..view.group_nonce) {
        if let GroupUse::Spend { to, amount } = action {
            payments.entry((*to, *amount)).or_default().push(*nonce);
        }
    }
    let mut queued: BTreeSet<U256> = BTreeSet::new();
    let mut strange_payments = 0u64;

    for placed in &view.events {
        let block = placed.block;
        match &placed.event {
            Event::Queued { id, nonce, ready_at, calls, summary } => {
                queued.insert(*nonce);
                if book.group.get(nonce) == Some(&GroupUse::Queue { calls: *calls }) {
                    continue;
                }
                if executed.contains(id) {
                    report(Level::Alarm, format!("A batch you did not approve HAS RUN: {summary}"), None);
                } else if dropped.contains(id) {
                    report(group_level, format!("A batch you did not approve was queued and dropped: {summary}"), None);
                } else {
                    let at = (!view.locked).then_some(*ready_at);
                    report(group_level, format!("A batch you did not approve is waiting: {summary}"), at);
                }
            }
            Event::Spent { to, amount } => {
                if payments.get_mut(&(*to, *amount)).and_then(Vec::pop).is_none() {
                    strange_payments += 1;
                    let what = format!("A payment you did not approve went out in block {block}: {amount} wei to {to}");
                    report(group_level, what, None);
                }
            }
            Event::QuorumExecuted { nonce } if !book.quorum.contains_key(nonce) => {
                report(
                    Level::Alarm,
                    format!("The backup keys did something you did not approve (number {nonce})"),
                    None,
                );
            }
            Event::Unknown { topic } => {
                report(Level::Alarm, format!("The vault did something this tool does not know ({topic})"), None);
            }
            _ => {}
        }
    }

    // The counters are the second opinion. A node can leave an event out of its answer, but every use
    // of a key moves a counter, so the events must add up.
    let approved = book.group.range(..view.group_nonce);
    for (nonce, action) in approved {
        let happened = match action {
            GroupUse::Spend { to, amount } => !payments[&(*to, *amount)].contains(nonce),
            GroupUse::Queue { .. } => queued.contains(nonce),
            GroupUse::Cancel { id } => dropped.contains(id),
        };
        if !happened {
            report(group_level, format!("Your approval number {nonce} was used up by something else"), None);
        }
    }
    let seen: BTreeSet<U256> = book.group.keys().chain(&queued).copied().filter(|n| *n < view.group_nonce).collect();
    // A payment event does not carry its number, so each strange payment above explains one of these.
    let unseen = (view.group_nonce - U256::from(seen.len())).saturating_sub(U256::from(strange_payments));
    if !unseen.is_zero() {
        report(
            group_level,
            format!("The group key was used without you, and no node shows how (times: {unseen})"),
            None,
        );
    }
    // Replacing the list of backup keys moves the counter once more. The first list came with the vault.
    let explained = U256::from(quorum_actions + quorum_lists.saturating_sub(1));
    if view.quorum_nonce > explained {
        report(Level::Alarm, "The backup keys were used and no node shows how".into(), None);
    }
    found.into_iter().collect()
}
