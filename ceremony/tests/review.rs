//! Every way a dishonest coordinator could bend the registration, and the refusal it must meet.

use alloy_primitives::{address, keccak256, Address, B256, U256};
use ceremony::{
    backup::{verify, BackupKey, SIGNATURE_LEN},
    ceremony::*,
    messages::*,
};

const WALLET: Address = address!("00000000000000000000000000000000000000aa");

fn enrol(p: &Proposal, signer: u16, key: &BackupKey) -> Entry {
    let proof = key.sign(enrolment_digest(p, signer, key.public())).unwrap();
    Entry { signer, key: key.public(), proof }
}

fn seal(p: &mut Proposal) {
    p.registration.keys = p.entries.iter().map(|e| e.key).collect();
    p.registration.keys.sort_unstable();
    p.registration.transcript = transcript(p);
}

fn honest(threshold: u64) -> (Proposal, Vec<BackupKey>) {
    let keys: Vec<_> = (0..3).map(|_| BackupKey::generate()).collect();
    let mut p = Proposal {
        chain_id: 1,
        factory: address!("00000000000000000000000000000000000000fa"),
        session: keccak256("session"),
        entries: vec![],
        registration: Registration {
            groupKey: WALLET,
            threshold: U256::from(threshold),
            keys: vec![],
            delay: Default::default(),
            configDelay: Default::default(),
            dailyLimit: U256::ZERO,
            verifier: Address::ZERO,
            transcript: B256::ZERO,
        },
    };
    p.entries = (0..3).map(|i| enrol(&p, i, &keys[usize::from(i)])).collect();
    seal(&mut p);
    (p, keys)
}

/// Signer 1's view of a 2-of-3 wallet.
fn signer_one(p: &Proposal, keys: &[BackupKey]) -> Result<(), Refusal> {
    review(p, 1, keys[1].public(), WALLET, 2, 3)
}

#[test]
fn honest_proposal_passes_for_everyone() {
    let (p, keys) = honest(2);
    for (i, key) in keys.iter().enumerate() {
        assert_eq!(review(&p, i as u16, key.public(), WALLET, 2, 3), Ok(()));
    }
}

#[test]
fn swapped_keys_are_refused() {
    let (good, keys) = honest(2);

    // The coordinator puts their own key in signer 1's place.
    let mut p = good.clone();
    p.entries[1] = enrol(&p, 1, &BackupKey::generate());
    seal(&mut p);
    assert_eq!(signer_one(&p, &keys), Err(Refusal::MyKeyIsMissing));

    // Or enrols somebody else's key without being able to sign with it.
    let mut p = good.clone();
    p.entries[2].key = BackupKey::generate().public();
    seal(&mut p);
    assert_eq!(signer_one(&p, &keys), Err(Refusal::BadProof(2)));

    // Or shows good proofs and registers a different list.
    let mut p = good.clone();
    p.registration.keys[0] = B256::ZERO;
    assert_eq!(signer_one(&p, &keys), Err(Refusal::ListDoesNotMatchProofs));
}

#[test]
fn one_person_cannot_hold_two_places() {
    let (mut p, keys) = honest(2);
    p.entries[2] = enrol(&p, 0, &BackupKey::generate());
    seal(&mut p);
    assert_eq!(signer_one(&p, &keys), Err(Refusal::WrongPeople));
}

#[test]
fn a_proof_from_another_ceremony_is_refused() {
    let (mut p, keys) = honest(2);
    let old = p.entries[2].clone();
    p.session = keccak256("another session");
    p.entries = (0..3).map(|i| enrol(&p, i, &keys[usize::from(i)])).collect();
    p.entries[2] = old;
    seal(&mut p);
    assert_eq!(signer_one(&p, &keys), Err(Refusal::BadProof(2)));
}

/// The check only signers can make: three people share this wallet and any two can spend, so a rescue
/// that needs fewer than two would be the easier way in.
#[test]
fn a_rescue_weaker_than_the_wallet_is_refused() {
    let (p, keys) = honest(1);
    assert_eq!(signer_one(&p, &keys), Err(Refusal::RescueIsEasierThanTheWallet));
    let (p, keys) = honest(2);
    assert_eq!(review(&p, 1, keys[1].public(), WALLET, 3, 3), Err(Refusal::RescueIsEasierThanTheWallet));
}

#[test]
fn wrong_wallet_or_transcript_is_refused() {
    let (mut p, keys) = honest(2);
    p.registration.transcript = keccak256("other");
    assert_eq!(signer_one(&p, &keys), Err(Refusal::WrongTranscript));
    p.registration.groupKey = Address::ZERO;
    assert_eq!(signer_one(&p, &keys), Err(Refusal::WrongWallet));
}

#[test]
fn backup_signatures_are_bound_to_key_and_digest() {
    let (a, b) = (BackupKey::generate(), BackupKey::generate());
    let digest = keccak256("message");
    let signature = a.sign(digest).unwrap();
    assert_eq!(signature.len(), SIGNATURE_LEN);
    assert!(verify(a.public(), digest, &signature));
    assert!(!verify(b.public(), digest, &signature));
    assert!(!verify(a.public(), keccak256("other"), &signature));
    assert!(!verify(a.public(), digest, &signature[1..]));
    let restored = BackupKey::from_bytes(&a.to_bytes()).unwrap();
    assert_eq!(restored.public(), a.public());
}
