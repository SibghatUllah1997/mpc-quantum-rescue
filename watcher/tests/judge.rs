//! What a thief, or a node that helps the thief, could try to stay unseen.

use std::collections::BTreeSet;

use alloy_primitives::{address, keccak256, Address, B256, U256};
use watcher::{
    book::{fingerprint, Book},
    chain::{Call, Event, Placed, View},
    judge::{judge, Finding, Level},
};

const VAULT: Address = address!("0000000000000000000000000000000000000175");
const SAFE: Address = address!("000000000000000000000000000000000000beef");
const THIEF: Address = address!("0000000000000000000000000000000000000bad");

fn n(x: u64) -> U256 {
    U256::from(x)
}

fn call(target: Address, value: u64) -> Vec<Call> {
    vec![Call { target, value: n(value), data: Default::default() }]
}

fn spent(to: Address, amount: u64) -> Event {
    Event::Spent { to, amount: n(amount) }
}

fn queued(nonce: u64, calls: &[Call]) -> Event {
    let id = keccak256(nonce.to_be_bytes());
    Event::Queued { id, nonce: n(nonce), ready_at: 5_000, calls: fingerprint(calls), summary: "summary".into() }
}

fn view(group_nonce: u64, quorum_nonce: u64, events: Vec<Event>) -> View {
    let events: BTreeSet<_> = std::iter::once(Event::QuorumChanged)
        .chain(events)
        .enumerate()
        .map(|(i, event)| Placed { block: i as u64, index: 0, tx: B256::ZERO, event })
        .collect();
    View { time: 1_000, group_nonce: n(group_nonce), quorum_nonce: n(quorum_nonce), locked: false, events }
}

fn book(messages: &[String]) -> Book {
    let mut book = Book::default();
    for m in messages {
        book.add(&request(m), 1, VAULT).unwrap();
    }
    book
}

fn request(message: &str) -> String {
    format!(r#"{{"chainId":1,"vault":"{VAULT}","message":{message}}}"#)
}

fn spend(nonce: u64, to: Address, amount: u64) -> String {
    format!(r#"{{"spend":{{"to":"{to}","amount":"{amount}","nonce":"{nonce}","deadline":"9"}}}}"#)
}

fn queue(nonce: u64, to: Address, amount: u64) -> String {
    format!(
        r#"{{"queue":{{"calls":[{{"target":"{to}","value":"{amount}","data":"0x"}}],"nonce":"{nonce}","deadline":"9"}}}}"#
    )
}

fn alarms(found: &[Finding]) -> Vec<&str> {
    found.iter().filter(|f| f.level == Level::Alarm).map(|f| f.what.as_str()).collect()
}

#[test]
fn approved_actions_are_quiet() {
    let id = keccak256(1u64.to_be_bytes());
    let cancel = format!(r#"{{"cancel":{{"id":"{id}","nonce":"2","deadline":"9"}}}}"#);
    let quorum = r#"{"quorum":{"calls":[],"nonce":"0","deadline":"9"}}"#.to_string();
    let b = book(&[spend(0, SAFE, 5), queue(1, SAFE, 70), cancel, quorum, spend(3, SAFE, 1)]);
    let events =
        vec![spent(SAFE, 5), queued(1, &call(SAFE, 70)), Event::Dropped { id }, Event::QuorumExecuted { nonce: n(0) }];
    // Number 3 is approved and not sent yet, which is normal.
    assert_eq!(judge(&view(3, 1, events), &b), vec![]);
}

#[test]
fn forged_batch_is_seen_with_its_time() {
    let found = judge(&view(1, 0, vec![queued(0, &call(THIEF, 100))]), &Book::default());
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].level, found[0].runs_at), (Level::Alarm, Some(5_000)));
}

/// The thief takes the counter of a batch the group did approve and changes only the target.
#[test]
fn forged_batch_under_an_approved_number_is_seen() {
    let found = judge(&view(1, 0, vec![queued(0, &call(THIEF, 70))]), &book(&[queue(0, SAFE, 70)]));
    assert_eq!(alarms(&found).len(), 1);
}

#[test]
fn small_forged_payments_are_seen() {
    let found = judge(&view(1, 0, vec![spent(THIEF, 1)]), &Book::default());
    assert_eq!(alarms(&found).len(), 1);
}

/// One approval explains one payment, not two.
#[test]
fn repeated_payment_is_seen() {
    let found = judge(&view(2, 0, vec![spent(SAFE, 5), spent(SAFE, 5)]), &book(&[spend(0, SAFE, 5)]));
    let found = alarms(&found);
    assert!(found.iter().any(|f| f.contains("did not approve went out")), "{found:?}");
}

#[test]
fn hidden_events_are_seen_through_the_counters() {
    // The node leaves the forged event out, but the counter moved.
    assert_eq!(alarms(&judge(&view(1, 0, vec![]), &Book::default())).len(), 1);
    // The same, hiding behind an approval that never went through.
    for approved in [spend(0, SAFE, 5), queue(0, SAFE, 5)] {
        assert_eq!(alarms(&judge(&view(1, 0, vec![]), &book(&[approved]))).len(), 1);
    }
    // The backup quorum's counter moved and no event says why.
    assert_eq!(alarms(&judge(&view(0, 1, vec![]), &Book::default())).len(), 1);
    // A new backup list moves that counter once by itself.
    assert_eq!(judge(&view(0, 1, vec![Event::QuorumChanged]), &Book::default()), vec![]);
}

#[test]
fn one_honest_node_is_enough() {
    let honest = view(1, 0, vec![queued(0, &call(THIEF, 100))]);
    let liar = View { time: 0, locked: true, ..view(0, 0, vec![]) };
    for nodes in [[honest.clone(), liar.clone()], [liar, honest]] {
        let found = judge(&View::merge(&nodes).unwrap(), &Book::default());
        assert_eq!((alarms(&found).len(), found[0].runs_at), (1, Some(5_000)));
    }
}

/// Both nodes hide the event, and only one of them also lies about the counters.
#[test]
fn highest_counter_wins() {
    let (hides, lies) = (view(1, 0, vec![]), view(0, 0, vec![]));
    for nodes in [[hides.clone(), lies.clone()], [lies, hides]] {
        assert_eq!(alarms(&judge(&View::merge(&nodes).unwrap(), &Book::default())).len(), 1);
    }
    let (hides, lies) = (view(0, 1, vec![]), view(0, 0, vec![]));
    for nodes in [[hides.clone(), lies.clone()], [lies, hides]] {
        assert_eq!(alarms(&judge(&View::merge(&nodes).unwrap(), &Book::default())).len(), 1);
    }
}

#[test]
fn lock_ends_the_alarm_unless_the_batch_ran() {
    let id = keccak256(0u64.to_be_bytes());
    let mut v = view(1, 0, vec![queued(0, &call(THIEF, 100)), Event::Locked]);
    v.locked = true;
    let found = judge(&v, &Book::default());
    assert_eq!((alarms(&found).len(), found.len(), found[0].runs_at), (0, 1, None));

    let mut v = view(1, 0, vec![queued(0, &call(THIEF, 100)), Event::QueueExecuted { id }]);
    v.locked = true;
    assert!(alarms(&judge(&v, &Book::default()))[0].contains("HAS RUN"));
}

#[test]
fn strange_things_are_never_quiet() {
    let odd = vec![Event::QuorumExecuted { nonce: n(0) }, Event::Unknown { topic: B256::ZERO }];
    assert_eq!(alarms(&judge(&view(0, 1, odd), &Book::default())).len(), 2);
    // An absurd counter from a lying node is one line and takes no time.
    let mut v = view(0, 0, vec![]);
    v.group_nonce = U256::MAX;
    assert_eq!(alarms(&judge(&v, &Book::default())).len(), 1);
}

#[test]
fn doubtful_approvals_are_refused() {
    let mut b = book(&[spend(0, SAFE, 5)]);
    assert!(b.add(&request(&spend(0, SAFE, 5)), 1, VAULT).is_ok(), "the same file twice is harmless");
    assert!(b.add(&request(&spend(0, THIEF, 5)), 1, VAULT).is_err());
    assert!(b.add(&request(&spend(1, SAFE, 5)), 2, VAULT).is_err(), "another chain");
    assert!(b.add(&request(&spend(1, SAFE, 5)), 1, SAFE).is_err(), "another vault");
    assert!(b.add("{", 1, VAULT).is_err());
}
