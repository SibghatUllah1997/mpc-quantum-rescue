//! Runs next to a signer. Nothing here holds a key.
//!
//! Exit codes of `once`: 0 all is as approved, 2 alarm, 3 blind. Blind is a failure, not silence.

use std::{
    collections::BTreeSet,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    thread::sleep,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use alloy_primitives::Address;
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use watcher::{
    book::Book,
    chain::{Node, View},
    judge::{judge, Finding, Level},
};

const USAGE: &str = "usage:
  watcher once <config.json>   look once, exit 0 (fine), 2 (alarm) or 3 (blind)
  watcher run <config.json>    keep looking, and run onAlarm when something is wrong";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Config {
    chain_id: u64,
    vault: Address,
    /// The block the vault was opened in, or any block before it.
    from_block: u64,
    /// Use nodes from different operators.
    nodes: Vec<String>,
    /// How many of them must answer. Fewer means blind.
    #[serde(default = "two")]
    need: usize,
    /// Folder with this signer's approved requests, relative to the config file.
    book: PathBuf,
    /// A chain whose newest block is older than this counts as not answering.
    #[serde(default = "ten_minutes")]
    stale_after: u64,
    #[serde(default = "one_minute")]
    every: u64,
    /// Repeat an open alarm this often.
    #[serde(default = "one_hour")]
    remind: u64,
    /// Say "still here" this often, so that a dead watcher gets noticed.
    #[serde(default = "one_day")]
    alive: u64,
    #[serde(default = "log_step")]
    log_step: u64,
    /// Program and arguments. It gets one JSON message on standard input.
    #[serde(default)]
    on_alarm: Vec<String>,
}

fn two() -> usize {
    2
}
fn one_minute() -> u64 {
    60
}
fn ten_minutes() -> u64 {
    600
}
fn one_hour() -> u64 {
    3_600
}
fn one_day() -> u64 {
    86_400
}
fn log_step() -> u64 {
    5_000
}

fn load(path: &str) -> Result<Config> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?;
    let mut config: Config = serde_json::from_str(&text).with_context(|| format!("parsing {path}"))?;
    ensure!(config.need >= 1 && config.need <= config.nodes.len(), "need must be between 1 and the number of nodes");
    let distinct: BTreeSet<_> = config.nodes.iter().collect();
    ensure!(distinct.len() == config.nodes.len(), "the same node is listed twice, which is not a second opinion");
    ensure!(config.log_step >= 1 && config.every >= 1, "logStep and every must be at least 1");
    config.book = Path::new(path).parent().unwrap_or(Path::new(".")).join(&config.book);
    Ok(config)
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// One full look. An error means blind.
fn look(config: &Config, nodes: &[Node]) -> Result<Vec<Finding>> {
    // Read again each time, so a new approval counts without a restart.
    let book = Book::load(&config.book, config.chain_id, config.vault)?;
    let answers: Vec<Result<View>> = std::thread::scope(|s| {
        let jobs: Vec<_> = nodes
            .iter()
            .map(|n| s.spawn(|| n.view(config.chain_id, config.vault, config.from_block, config.log_step)))
            .collect();
        jobs.into_iter().map(|j| j.join().unwrap_or_else(|_| bail!("reading this node failed"))).collect()
    });
    let mut views = vec![];
    for (i, answer) in answers.into_iter().enumerate() {
        // The address can hold an access key, so the log only gets its position in the config.
        match answer {
            Ok(v) if v.time.saturating_add(config.stale_after) < now() => {
                eprintln!("node {}: newest block is {} seconds old", i + 1, now() - v.time);
            }
            Ok(v) => views.push(v),
            Err(e) => eprintln!("node {}: {}", i + 1, format!("{e:#}").replace(&nodes[i].url, "<node>")),
        }
    }
    ensure!(views.len() >= config.need, "only {} of the {} needed nodes gave a good answer", views.len(), config.need);
    Ok(judge(&View::merge(&views).context("no nodes")?, &book))
}

fn wait_left(at: u64) -> String {
    match at.saturating_sub(now()) {
        0 => "it can run NOW".into(),
        s => format!("it can run in {} h {} min", s / 3_600, s % 3_600 / 60),
    }
}

fn show(f: &Finding) -> String {
    let head = if f.level == Level::Alarm { "ALARM" } else { "past " };
    format!("{head} {}{}", f.what, f.runs_at.map(|at| format!(" ({})", wait_left(at))).unwrap_or_default())
}

fn tell(config: &Config, message: &Value) -> Result<()> {
    let Some((program, args)) = config.on_alarm.split_first() else { return Ok(()) };
    // Started directly, never through a shell: parts of the message were written by an attacker.
    let mut child = Command::new(program).args(args).stdin(Stdio::piped()).spawn().context("starting onAlarm")?;
    child.stdin.take().context("no input")?.write_all(message.to_string().as_bytes())?;
    ensure!(child.wait()?.success(), "onAlarm reported a failure");
    Ok(())
}

fn once(config: &Config) -> ExitCode {
    let nodes: Vec<_> = config.nodes.iter().map(|n| Node::new(n)).collect();
    match look(config, &nodes) {
        Ok(findings) => {
            findings.iter().for_each(|f| println!("{}", show(f)));
            if findings.iter().any(|f| f.level == Level::Alarm) {
                println!("If this was not your group, lock the group key with the backup keys now.");
                return ExitCode::from(2);
            }
            println!("fine: everything the vault did is in your book");
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("BLIND {e:#}");
            ExitCode::from(3)
        }
    }
}

fn run(config: &Config) -> ! {
    let nodes: Vec<_> = config.nodes.iter().map(|n| Node::new(n)).collect();
    let mut told: Option<(Vec<Finding>, Instant)> = None;
    let mut blind: Option<(Instant, Option<Instant>)> = None;
    let mut alive: Option<Instant> = None;
    let due = |last: Option<Instant>, after: u64| last.is_none_or(|t| t.elapsed() >= Duration::from_secs(after));
    loop {
        match look(config, &nodes) {
            Ok(findings) => {
                blind = None;
                let open: Vec<_> = findings.into_iter().filter(|f| f.level == Level::Alarm).collect();
                let news = told.as_ref().is_none_or(|(old, _)| open.iter().any(|f| !old.contains(f)));
                if open.is_empty() {
                    told = None;
                } else if news || due(told.as_ref().map(|t| t.1), config.remind) {
                    open.iter().for_each(|f| println!("{}", show(f)));
                    match tell(config, &json!({ "kind": "alarm", "vault": config.vault, "findings": open })) {
                        Ok(()) => told = Some((open, Instant::now())),
                        Err(e) => eprintln!("could not raise the alarm, trying again: {e:#}"),
                    }
                }
                if due(alive, config.alive) {
                    match tell(config, &json!({ "kind": "alive", "vault": config.vault })) {
                        Ok(()) => alive = Some(Instant::now()),
                        Err(e) => eprintln!("could not say that the watcher is alive: {e:#}"),
                    }
                }
            }
            Err(e) => {
                println!("BLIND {e:#}");
                let (since, last) = blind.get_or_insert((Instant::now(), None));
                // One failed look is normal on the internet. Blind for longer is an alarm of its own.
                if since.elapsed() >= Duration::from_secs(config.stale_after) && due(*last, config.remind) {
                    match tell(config, &json!({ "kind": "blind", "vault": config.vault, "why": format!("{e:#}") })) {
                        Ok(()) => *last = Some(Instant::now()),
                        Err(e) => eprintln!("could not report being blind: {e:#}"),
                    }
                }
            }
        }
        sleep(Duration::from_secs(config.every));
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let go = || -> Result<ExitCode> {
        match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
            ["once", path] => Ok(once(&load(path)?)),
            ["run", path] => run(&load(path)?),
            _ => bail!("{USAGE}"),
        }
    };
    go().unwrap_or_else(|e| {
        eprintln!("{e:#}");
        ExitCode::from(3)
    })
}
