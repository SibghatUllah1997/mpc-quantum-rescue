//! Command line for the demo. Test keys only: every share and backup key sits in one file here,
//! which is exactly what a real group must never do.

use std::{fs, path::Path};

use alloy_primitives::{address, keccak256, Address, Bytes, B256, U256};
use alloy_sol_types::{sol, SolCall, SolStruct};
use anyhow::{anyhow, bail, ensure, Context, Result};
use ceremony::{
    backup::BackupKey,
    ceremony::{domain, enrolment_digest, review, transcript, Entry, Proposal},
    group::GroupWallet,
    messages::*,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};

const USAGE: &str = "usage:
  ceremony keys <keys.json> <t> <n>                      make a t-of-n group key and n backup keys
  ceremony register <keys.json> <setup.json>             enrol, review and sign a registration
  ceremony group <keys.json> <request.json> <signers>    sign a spend, queue or cancel, e.g. signers 0,2
  ceremony quorum <keys.json> <request.json> <signers>   sign a quorum call or a drill
  ceremony fixtures <keys.json> <out.json> <m>           signed messages for the contract tests";

sol! {
    function lockGroupKey();
}

#[derive(Serialize, Deserialize)]
struct Keys {
    warning: String,
    group: GroupWallet,
    backup: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Setup {
    chain_id: u64,
    factory: Address,
    verifier: Address,
    threshold: u64,
    delay: u64,
    config_delay: u64,
    daily_limit: U256,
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
    Spend(Spend),
    Queue(Queue),
    Cancel(Cancel),
    Quorum(QuorumExecute),
    Drill(Drill),
}

fn read<T: DeserializeOwned>(path: &str) -> Result<T> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {path}"))?;
    serde_json::from_str(&text).with_context(|| format!("parsing {path}"))
}

fn signers(list: &str) -> Result<Vec<u16>> {
    list.split(',').map(|s| s.trim().parse().context("bad signer list")).collect()
}

fn backups(keys: &Keys) -> Result<Vec<BackupKey>> {
    keys.backup.iter().map(|k| BackupKey::from_bytes(&hex::decode(k)?)).collect()
}

fn hexed(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn group_sign(keys: &Keys, who: &[u16], m: &impl SolStruct, chain_id: u64, vault: Address) -> Result<Value> {
    let d = vault_domain(chain_id, vault);
    Ok(json!({ "digest": digest(m, &d), "signature": hexed(&keys.group.sign(who, &preimage(m, &d))?) }))
}

/// Signatures in the order the contract wants: by each key's position in the sorted list.
fn quorum_sign(keys: &Keys, who: &[u16], digest: B256) -> Result<Value> {
    let all = backups(keys)?;
    let mut list: Vec<B256> = all.iter().map(BackupKey::public).collect();
    list.sort_unstable();
    let mut signed = std::thread::scope(|s| {
        let jobs: Vec<_> = who
            .iter()
            .map(|i| {
                let key = all.get(usize::from(*i)).context("unknown signer")?;
                let position = list.binary_search(&key.public()).map_err(|_| anyhow!("key not on the list"))?;
                Ok(s.spawn(move || key.sign(digest).map(|sig| (position, hexed(&sig)))))
            })
            .collect::<Result<_>>()?;
        jobs.into_iter().map(|j| j.join().expect("signer")).collect::<Result<Vec<_>>>()
    })?;
    signed.sort_by_key(|(position, _)| *position);
    let (positions, signatures): (Vec<_>, Vec<_>) = signed.into_iter().unzip();
    Ok(json!({ "digest": digest, "keys": list, "positions": positions, "signatures": signatures }))
}

fn register(keys: &Keys, setup: &Setup) -> Result<Value> {
    let (wallet, t, n) = (keys.group.address(), keys.group.threshold, keys.group.size());
    let backup = backups(keys)?;
    let mut list: Vec<B256> = backup.iter().map(BackupKey::public).collect();
    list.sort_unstable();

    let mut proposal = Proposal {
        chain_id: setup.chain_id,
        factory: setup.factory,
        session: keccak256(rand::random::<[u8; 32]>()),
        entries: vec![],
        registration: Registration {
            groupKey: wallet,
            threshold: U256::from(setup.threshold),
            keys: list,
            delay: alloy_primitives::aliases::U48::from(setup.delay),
            configDelay: alloy_primitives::aliases::U48::from(setup.config_delay),
            dailyLimit: setup.daily_limit,
            verifier: setup.verifier,
            transcript: B256::ZERO,
        },
    };
    for (i, key) in backup.iter().enumerate() {
        let proof = key.sign(enrolment_digest(&proposal, i as u16, key.public()))?;
        proposal.entries.push(Entry { signer: i as u16, key: key.public(), proof });
    }
    proposal.registration.transcript = transcript(&proposal);

    for (i, key) in backup.iter().enumerate() {
        review(&proposal, i as u16, key.public(), wallet, t, n)
            .map_err(|refusal| anyhow!("signer {i} refuses to sign: {refusal:?}"))?;
    }
    let who: Vec<u16> = (0..t).collect();
    let signature = keys.group.sign(&who, &preimage(&proposal.registration, &domain(&proposal)))?;
    Ok(json!({
        "digest": digest(&proposal.registration, &domain(&proposal)),
        "registration": proposal.registration,
        "signature": hexed(&signature),
        "record": proposal,
    }))
}

/// The contract tests place the contracts at these addresses, so the digests never move.
fn fixtures(keys: &Keys, m: u64) -> Result<Value> {
    let vault = address!("00000000000000000000000000000000000a0175");
    let safe = address!("000000000000000000000000000000000000beef");
    let (chain_id, ether) = (31337, U256::from(10).pow(U256::from(18)));
    let group: Vec<u16> = (0..keys.group.threshold).collect();
    // The last m signers, so the rescue set is not simply the first people on the list.
    let n = keys.backup.len() as u16;
    let rescuers: Vec<u16> = (n - m as u16..n).collect();

    let registration = register(
        keys,
        &Setup {
            chain_id,
            factory: address!("00000000000000000000000000000000000fac70"),
            verifier: address!("000000000000000000000000000000000000d0a1"),
            threshold: m,
            delay: 2 * 86_400,
            config_delay: 30 * 86_400,
            daily_limit: ether,
        },
    )?;
    let sweep = Call { target: safe, value: U256::from(100) * ether, data: Bytes::new() };
    let lock = Call { target: vault, value: U256::ZERO, data: lockGroupKeyCall {}.abi_encode().into() };
    // The lock goes out alone. In one batch with a fixed amount, a forger could spend one wei first and
    // make the whole batch fail, lock included.
    let lock = QuorumExecute { calls: vec![lock], nonce: U256::ZERO, deadline: U256::MAX };
    let rescue = QuorumExecute { calls: vec![sweep.clone()], nonce: U256::from(1), deadline: U256::MAX };
    let drill = Drill { note: keccak256("drill 1") };
    let spend = Spend { to: safe, amount: ether, nonce: U256::ZERO, deadline: U256::MAX };
    let queue = Queue { calls: vec![sweep], nonce: U256::from(1), deadline: U256::MAX };
    let d = vault_domain(chain_id, vault);
    Ok(json!({
        "groupKey": keys.group.address(),
        "threshold": m,
        "registration": { "digest": registration["digest"], "signature": registration["signature"],
                          "transcript": registration["registration"]["transcript"] },
        "spend": group_sign(keys, &group, &spend, chain_id, vault)?,
        "queue": group_sign(keys, &group, &queue, chain_id, vault)?,
        "lock": quorum_sign(keys, &rescuers, digest(&lock, &d))?,
        "rescue": quorum_sign(keys, &rescuers, digest(&rescue, &d))?,
        "drill": quorum_sign(keys, &rescuers, digest(&drill, &d))?,
    }))
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = match args[..] {
        ["keys", path, t, n] => {
            ensure!(!Path::new(path).exists(), "{path} already exists");
            let (t, n) = (t.parse()?, n.parse()?);
            let group = GroupWallet::generate(t, n)?;
            let backup: Vec<_> = (0..n).map(|_| BackupKey::generate()).collect();
            let shown = json!({
                "groupKey": group.address(),
                "backupKeys": backup.iter().map(BackupKey::public).collect::<Vec<_>>(),
            });
            let keys = Keys {
                warning: "test keys only, never fund".into(),
                group,
                backup: backup.iter().map(|k| hex::encode(k.to_bytes())).collect(),
            };
            fs::write(path, serde_json::to_string(&keys)?)?;
            shown
        }
        ["register", keys, setup] => register(&read(keys)?, &read(setup)?)?,
        ["group", keys, request, who] => {
            let (keys, r): (Keys, Request) = (read(keys)?, read(request)?);
            let who = signers(who)?;
            match r.message {
                Message::Spend(m) => group_sign(&keys, &who, &m, r.chain_id, r.vault)?,
                Message::Queue(m) => group_sign(&keys, &who, &m, r.chain_id, r.vault)?,
                Message::Cancel(m) => group_sign(&keys, &who, &m, r.chain_id, r.vault)?,
                _ => bail!("the group key signs spend, queue and cancel only"),
            }
        }
        ["quorum", keys, request, who] => {
            let (keys, r): (Keys, Request) = (read(keys)?, read(request)?);
            let d = vault_domain(r.chain_id, r.vault);
            let digest = match r.message {
                Message::Quorum(m) => digest(&m, &d),
                Message::Drill(m) => digest(&m, &d),
                _ => bail!("the backup quorum signs quorum and drill only"),
            };
            quorum_sign(&keys, &signers(who)?, digest)?
        }
        ["fixtures", keys, out, m] => {
            fs::write(out, serde_json::to_string_pretty(&fixtures(&read(keys)?, m.parse()?)?)?)?;
            json!({ "wrote": out })
        }
        _ => bail!("{USAGE}"),
    };
    println!("{}", serde_json::to_string(&out)?);
    Ok(())
}
