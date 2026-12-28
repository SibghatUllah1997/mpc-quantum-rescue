//! The wallet the signers already have: one secp256k1 key, shared t-of-n with CGGMP24.
//!
//! All parties run in this one process, which is only acceptable for a demo with test keys.

use alloy_primitives::{keccak256, Address, Signature, B256, U256};
use anyhow::{anyhow, ensure, Context, Result};
use cggmp24::{
    key_share::AnyKeyShare,
    suite::{Secp256k1, SecurityLevel128},
    ExecutionId, KeyShare, PregeneratedPrimes,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

type Share = KeyShare<Secp256k1>;

#[derive(Serialize, Deserialize)]
pub struct GroupWallet {
    pub threshold: u16,
    shares: Vec<Share>,
}

fn session() -> [u8; 32] {
    let mut id = [0u8; 32];
    OsRng.fill_bytes(&mut id);
    id
}

impl GroupWallet {
    /// Distributed key generation. No party ever sees the whole key.
    pub fn generate(threshold: u16, n: u16) -> Result<Self> {
        ensure!(threshold >= 2 && threshold <= n, "need 2 <= t <= n");
        let eid = session();
        let partial = round_based::sim::run(n, |i, party| async move {
            cggmp24::keygen::<Secp256k1>(ExecutionId::new(&eid), i, n)
                .set_threshold(threshold)
                .start(&mut OsRng, party)
                .await
        })
        .map_err(|e| anyhow!("key generation did not finish: {e:?}"))?
        .expect_ok()
        .into_vec();

        // Finding safe primes is the slow part, so each party gets its own thread.
        let primes: Vec<_> = std::thread::scope(|s| {
            let jobs: Vec<_> = (0..n)
                .map(|_| s.spawn(|| PregeneratedPrimes::<SecurityLevel128>::generate(&mut OsRng)))
                .collect();
            jobs.into_iter().map(|j| j.join().expect("prime search")).collect()
        });
        let eid = session();
        let aux = round_based::sim::run_with_setup(primes, |i, party, primes| async move {
            cggmp24::aux_info_gen(ExecutionId::new(&eid), i, n, primes)
                .start(&mut OsRng, party)
                .await
        })
        .map_err(|e| anyhow!("auxiliary data did not finish: {e:?}"))?
        .expect_ok()
        .into_vec();

        let shares = partial
            .into_iter()
            .zip(aux)
            .map(|parts| Share::from_parts(parts).map_err(|e| anyhow!("bad key share: {e}")))
            .collect::<Result<_>>()?;
        Ok(Self { threshold, shares })
    }

    pub fn size(&self) -> u16 {
        self.shares.len() as u16
    }

    pub fn address(&self) -> Address {
        let point = self.shares[0].shared_public_key().to_bytes(false);
        Address::from_slice(&keccak256(&point.as_bytes()[1..])[12..])
    }

    /// Threshold signature over keccak256 of `preimage`, as the 65 bytes ecrecover expects.
    pub fn sign(&self, signers: &[u16], preimage: &[u8]) -> Result<[u8; 65]> {
        ensure!(signers.len() == usize::from(self.threshold), "exactly t signers take part");
        ensure!(signers.windows(2).all(|w| w[0] < w[1]), "signers must be distinct and ascending");
        ensure!(signers.iter().all(|i| *i < self.size()), "unknown signer");

        let eid = session();
        let hash = Keccak256::new_with_prefix(preimage);
        let digest = B256::from_slice(&hash.clone().finalize());
        let data = cggmp24::DataToSign::from_different_digest(hash);
        let signature = round_based::sim::run(self.threshold, |i, party| {
            let share = &self.shares[usize::from(signers[usize::from(i)])];
            let (eid, data) = (&eid, &data);
            async move {
                cggmp24::signing(ExecutionId::new(eid), i, signers, share)
                    .sign(&mut OsRng, party, data)
                    .await
            }
        })
        .map_err(|e| anyhow!("signing did not finish: {e:?}"))?
        .expect_ok()
        .into_vec()
        .remove(0)
        .normalize_s();

        let mut rs = [0u8; 64];
        signature.write_to_slice(&mut rs);
        let (r, s) = (U256::from_be_slice(&rs[..32]), U256::from_be_slice(&rs[32..]));
        [false, true]
            .into_iter()
            .map(|odd| Signature::new(r, s, odd))
            .find(|sig| sig.recover_address_from_prehash(&digest).is_ok_and(|a| a == self.address()))
            .map(|sig| sig.as_bytes())
            .context("the signature does not recover to the group address")
    }
}
