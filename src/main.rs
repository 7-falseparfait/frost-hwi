//! Speaks the command-line protocol Bitcoin Core uses for `-signer` (the same one HWI speaks).
//! Results are JSON on stdout. Messages for the user go to stderr, because Core reads stdout.

use anyhow::{anyhow, bail, Context, Result};
use bitcoin::base64::{engine::general_purpose::STANDARD, Engine};
use clap::{Parser, Subcommand};
use frost_hwi::{
    devices::INTERRUPTED,
    flows::{self, Signed, Ui},
    link::Link,
    psbt::RawPsbt,
    wallet::{Key, Wallet},
};
use frostsnap_core::tweak::Keychain;
use miniscript::bitcoin::{bip32::Fingerprint, Network};
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::Ordering;

#[derive(Parser)]
#[command(version, about = "Bitcoin Core external signer for Frostsnap devices")]
struct Cli {
    /// Which key to use, by the fingerprint `enumerate` reports.
    #[arg(long, global = true)]
    fingerprint: Option<Fingerprint>,
    /// main, test, testnet4, signet or regtest.
    #[arg(long, global = true)]
    chain: Option<String>,
    /// Read the command from stdin, as Core does for signtx.
    #[arg(long, global = true)]
    stdin: bool,
    /// Defaults to $FROST_HWI_DIR, then the platform data directory.
    #[arg(long, global = true)]
    wallet_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List the keys in the wallet as signers.
    Enumerate,
    /// The key's receive and change descriptors.
    Getdescriptors {
        #[arg(long, default_value_t = 0)]
        account: u32,
    },
    /// Show a receive address on a device.
    Displayaddress {
        #[arg(long)]
        desc: String,
    },
    /// Sign a base64 PSBT with the connected devices (for Core). Returns the PSBT unchanged if
    /// more devices still have to sign; run it again when they are connected.
    Signtx { psbt: String },
    /// Sign a base64 PSBT, one device at a time if you like, asking which devices will sign.
    Sign { psbt: String },
    /// Create a new key on the connected devices.
    Keygen {
        #[arg(long)]
        threshold: u16,
        #[arg(long)]
        name: String,
    },
    /// Show and check the backup on each connected device.
    Backup,
    /// Rebuild a key from the devices that hold it, including one made in the Frostsnap app.
    Restore,
}

fn main() {
    let result = run();
    let output = result.unwrap_or_else(|e| json!({ "error": format!("{e:#}") }));
    println!("{output}");
}

fn run() -> Result<Value> {
    // The first Ctrl-C lets the running command tell the devices to cancel; a second quits.
    ctrlc::set_handler(|| {
        if INTERRUPTED.swap(true, Ordering::SeqCst) {
            std::process::exit(130);
        }
        eprintln!("\nStopping. Press Ctrl-C again to quit at once.");
    })?;
    let mut args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--stdin") {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        args.extend(line.split_whitespace().map(str::to_owned));
    }
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) if !e.use_stderr() => e.exit(), // --help and --version
        Err(e) => bail!("{e}"),
    };
    let network = cli
        .chain
        .as_deref()
        .map(|c| Network::from_core_arg(c).map_err(|_| anyhow!("unknown chain '{c}'")))
        .transpose()?;
    let dir = match cli.wallet_dir {
        Some(dir) => dir,
        None => Wallet::default_dir()?,
    };
    let mut ui = Terminal;
    let mut rng = rand_core::OsRng;

    match cli.command {
        Command::Enumerate => {
            let wallet = Wallet::open_read_only(&dir)?;
            let keys: Vec<Key> = wallet
                .keys()
                .into_iter()
                .filter(|k| network.is_none_or(|n| k.network == n))
                .collect();
            let keys = flows::signer_keys(keys, || {
                Link::new().discover(std::time::Duration::from_secs(4))
            })?;
            let keys: Vec<Value> = keys
                .iter()
                .map(|k| {
                    json!({
                        "type": "frostsnap",
                        "model": format!("frostsnap {} {}-of-{}", k.name, k.threshold, k.devices.len()),
                        "label": k.name,
                        "fingerprint": k.fingerprint().to_string(),
                        "needs_pin_sent": false,
                        "needs_passphrase_sent": false,
                    })
                })
                .collect();
            Ok(Value::Array(keys))
        }
        Command::Getdescriptors { account } => {
            if account != 0 {
                bail!("only account 0 is supported");
            }
            let wallet = Wallet::open_read_only(&dir)?;
            let key = wallet.key(cli.fingerprint, network)?;
            Ok(descriptors_json(&key))
        }
        Command::Displayaddress { desc } => {
            let wallet = Wallet::open_read_only(&dir)?;
            let key = wallet.key(cli.fingerprint, network)?;
            let index = key.receive_index(&desc)?;
            let mut link = Link::new();
            let address = flows::display_address(&mut link, &mut ui, &key, index)?;
            Ok(json!({ "address": address.to_string() }))
        }
        Command::Signtx { ref psbt } | Command::Sign { ref psbt } => {
            let interactive = matches!(cli.command, Command::Sign { .. });
            let bytes = STANDARD.decode(psbt.trim()).context("PSBT isn't base64")?;
            let raw = RawPsbt::parse(&bytes)?;
            let psbt = raw.to_v0()?;
            let mut wallet = Wallet::open(&dir)?;
            let key = wallet.key(cli.fingerprint, network)?;
            let mut link = Link::new();
            let signed = flows::sign_psbt(
                &mut wallet,
                &mut link,
                &mut ui,
                &key,
                &psbt,
                interactive,
                &mut rng,
            )
            .inspect_err(|_| {
                let _ = flows::cancel_all(&mut link);
            })?;
            // Signatures go on only once all are in, so a partly signed transaction comes back
            // unchanged; the progress is in the wallet.
            Ok(match signed {
                Signed::Complete(signed) => json!({
                    "psbt": STANDARD.encode(raw.with_key_sigs(&signed)?.serialize()),
                    "complete": true,
                }),
                Signed::Partial { .. } => {
                    json!({ "psbt": STANDARD.encode(bytes), "complete": false })
                }
            })
        }
        Command::Keygen { threshold, name } => {
            let network = network.ok_or_else(|| anyhow!("pass --chain"))?;
            let mut wallet = Wallet::open(&dir)?;
            let mut link = Link::new();
            let key = flows::keygen(
                &mut wallet,
                &mut link,
                &mut ui,
                threshold,
                &name,
                network,
                &mut rng,
            )
            .inspect_err(|_| {
                let _ = flows::cancel_all(&mut link);
            })?;
            ui.info(&format!("\nCreated '{}'.", key.name));
            Ok(new_key_json(&mut ui, &key))
        }
        Command::Backup => {
            let mut wallet = Wallet::open(&dir)?;
            let key = wallet.key(cli.fingerprint, network)?;
            let mut link = Link::new();
            flows::backup(&mut wallet, &mut link, &mut ui, &key).inspect_err(|_| {
                let _ = flows::cancel_all(&mut link);
            })?;
            Ok(json!({ "success": true }))
        }
        Command::Restore => {
            let mut wallet = Wallet::open(&dir)?;
            let mut link = Link::new();
            let key = flows::restore(&mut wallet, &mut link, &mut ui, network, &mut rng)
                .inspect_err(|_| {
                    let _ = flows::cancel_all(&mut link);
                })?;
            ui.info(&format!("\nRestored '{}'.", key.name));
            Ok(new_key_json(&mut ui, &key))
        }
    }
}

/// Tells the user how to add a new key to Core, and returns its details.
fn new_key_json(ui: &mut Terminal, key: &Key) -> Value {
    ui.info(&format!(
        "To use it in Bitcoin Core (started with -signer=frost-hwi):\n  \
         bitcoin-cli -chain={} createwallet \"{}\" true false \"\" false true true true\n\
         Ask for Taproot addresses with `getnewaddress \"\" bech32m`, or start Core with -addresstype=bech32m.",
        key.network.to_core_arg(),
        key.name,
    ));
    let mut out = descriptors_json(key);
    out["fingerprint"] = json!(key.fingerprint().to_string());
    out
}

fn descriptors_json(key: &Key) -> Value {
    json!({
        "receive": [key.descriptor(Keychain::External).to_string()],
        "internal": [key.descriptor(Keychain::Internal).to_string()],
    })
}

struct Terminal;

impl Ui for Terminal {
    fn info(&mut self, message: &str) {
        eprintln!("{message}");
    }

    fn ask(&mut self, question: &str) -> Result<String> {
        eprint!("{question}");
        std::io::stderr().flush()?;
        let mut answer = String::new();
        std::io::stdin().lock().read_line(&mut answer)?;
        Ok(answer)
    }
}
