//! Everything that gets signed, encoded here a second time and never fetched from the contract.
//! A signer who signs a digest that a node handed over is signing blind.

use alloy_primitives::{Address, B256};
use alloy_sol_types::{eip712_domain, sol, Eip712Domain, SolStruct};

sol! {
    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    struct Call { address target; uint256 value; bytes data; }

    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    struct Spend { address to; uint256 amount; uint256 nonce; uint256 deadline; }

    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    struct Queue { Call[] calls; uint256 nonce; uint256 deadline; }

    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    struct Cancel { bytes32 id; uint256 nonce; uint256 deadline; }

    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    struct QuorumExecute { Call[] calls; uint256 nonce; uint256 deadline; }

    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    struct Drill { bytes32 note; }

    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    struct Registration {
        address groupKey;
        uint256 threshold;
        bytes32[] keys;
        uint48 delay;
        uint48 configDelay;
        uint256 dailyLimit;
        address verifier;
        bytes32 transcript;
    }

    /// A signer's proof that they hold the backup key they put on the list.
    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    struct Enrolment { address groupKey; bytes32 session; uint256 signer; bytes32 key; }
}

pub fn vault_domain(chain_id: u64, vault: Address) -> Eip712Domain {
    eip712_domain! { name: "RescueVault", version: "1", chain_id: chain_id, verifying_contract: vault, }
}

pub fn factory_domain(chain_id: u64, factory: Address) -> Eip712Domain {
    eip712_domain! { name: "RescueVaultFactory", version: "1", chain_id: chain_id, verifying_contract: factory, }
}

pub fn ceremony_domain(chain_id: u64, factory: Address) -> Eip712Domain {
    eip712_domain! { name: "RescueCeremony", version: "1", chain_id: chain_id, verifying_contract: factory, }
}

/// The bytes whose keccak256 is the EIP-712 digest.
pub fn preimage(message: &impl SolStruct, domain: &Eip712Domain) -> Vec<u8> {
    let mut out = vec![0x19, 0x01];
    out.extend_from_slice(domain.separator().as_slice());
    out.extend_from_slice(message.eip712_hash_struct().as_slice());
    out
}

pub fn digest(message: &impl SolStruct, domain: &Eip712Domain) -> B256 {
    message.eip712_signing_hash(domain)
}
