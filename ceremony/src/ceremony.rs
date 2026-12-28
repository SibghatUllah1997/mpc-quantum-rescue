//! What each signer checks before giving their part of the group signature.
//!
//! The chain sees one group signature and one list of keys. It cannot see how many people hold shares
//! of the group key, whether the keys on the list have living owners, or who put them there. These
//! checks are therefore the signers' job, and skipping them cannot be repaired by the contract.

use crate::{backup, messages::*};
use alloy_primitives::{keccak256, Address, B256, U256};
use alloy_sol_types::Eip712Domain;
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
pub struct Entry {
    pub signer: u16,
    pub key: B256,
    #[serde(with = "hex")]
    pub proof: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Proposal {
    pub chain_id: u64,
    pub factory: Address,
    pub session: B256,
    pub entries: Vec<Entry>,
    pub registration: Registration,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    MyKeyIsMissing,
    WrongPeople,
    BadProof(u16),
    ListDoesNotMatchProofs,
    RescueIsEasierThanTheWallet,
    WrongTranscript,
    WrongWallet,
}

pub fn enrolment_digest(p: &Proposal, signer: u16, key: B256) -> B256 {
    let message =
        Enrolment { groupKey: p.registration.groupKey, session: p.session, signer: U256::from(signer), key };
    digest(&message, &ceremony_domain(p.chain_id, p.factory))
}

/// Binds the registration to the exact set of proofs the signers saw.
pub fn transcript(p: &Proposal) -> B256 {
    let mut bytes = p.session.to_vec();
    for e in &p.entries {
        bytes.extend_from_slice(enrolment_digest(p, e.signer, e.key).as_slice());
        bytes.extend_from_slice(keccak256(&e.proof).as_slice());
    }
    keccak256(bytes)
}

pub fn domain(p: &Proposal) -> Eip712Domain {
    factory_domain(p.chain_id, p.factory)
}

/// Run by signer `me`, on their own machine, with their own idea of the wallet: `n` people, any `t` of
/// whom can already move its funds.
pub fn review(p: &Proposal, me: u16, my_key: B256, wallet: Address, t: u16, n: u16) -> Result<(), Refusal> {
    let r = &p.registration;
    if r.groupKey != wallet {
        return Err(Refusal::WrongWallet);
    }
    if !p.entries.iter().any(|e| e.signer == me && e.key == my_key) {
        return Err(Refusal::MyKeyIsMissing);
    }
    // One key per person. Otherwise one signer could enrol twice and count as two.
    let mut people: Vec<u16> = p.entries.iter().map(|e| e.signer).collect();
    people.sort_unstable();
    if people != (0..n).collect::<Vec<_>>() {
        return Err(Refusal::WrongPeople);
    }
    for e in &p.entries {
        if !backup::verify(e.key, enrolment_digest(p, e.signer, e.key), &e.proof) {
            return Err(Refusal::BadProof(e.signer));
        }
    }
    let mut keys: Vec<B256> = p.entries.iter().map(|e| e.key).collect();
    keys.sort_unstable();
    if keys != r.keys {
        return Err(Refusal::ListDoesNotMatchProofs);
    }
    // The contract cannot check this one: on chain, a 2-of-3 and a 5-of-9 wallet look the same.
    if r.threshold < U256::from(t) {
        return Err(Refusal::RescueIsEasierThanTheWallet);
    }
    if r.transcript != transcript(p) {
        return Err(Refusal::WrongTranscript);
    }
    Ok(())
}
