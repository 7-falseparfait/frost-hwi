//! The host's state: frostsnap_core's coordinator, persisted as an append-only log of its
//! mutations, the same way the app persists it.

use anyhow::{anyhow, bail, ensure, Context, Result};
use frostsnap_core::{
    coordinator::{CoordFrostKey, FrostCoordinator, Mutation},
    tweak::{AppTweakKind, BitcoinAccount, Keychain},
    AccessStructureRef, DeviceId, MasterAppkey, SymmetricKey,
};
use miniscript::bitcoin::{self, bip32::Fingerprint, Network};
use miniscript::descriptor::{DescriptorPublicKey, DescriptorType, DescriptorXKey, Wildcard};
use miniscript::{Descriptor, ForEachKey};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

const LOG_FILE: &str = "coordinator.log";
const KEY_FILE: &str = "encryption.key";
const NAMES_FILE: &str = "device-names.json";
const LOG_MAGIC: &[u8; 8] = b"FHWILOG0";
const BINCODE: bincode::config::Configuration = bincode::config::standard();

pub struct Wallet {
    pub coordinator: FrostCoordinator,
    pub encryption_key: SymmetricKey,
    /// Present when opened for writing. Holds an exclusive lock on the log.
    log: Option<File>,
    dir: PathBuf,
    /// Names devices last reported, so we can ask for one that isn't connected. The coordinator
    /// doesn't store names; the app keeps them separately too.
    names: BTreeMap<DeviceId, String>,
}

impl Wallet {
    /// `$FROST_HWI_DIR`, otherwise a `frost-hwi` folder in the platform's data directory.
    pub fn default_dir() -> Result<PathBuf> {
        if let Some(dir) = std::env::var_os("FROST_HWI_DIR") {
            return Ok(dir.into());
        }
        let base = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("APPDATA").map(PathBuf::from))
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
            .ok_or_else(|| anyhow!("can't find a data directory; set FROST_HWI_DIR"))?;
        Ok(base.join("frost-hwi"))
    }

    /// Opens the wallet for changes, creating it if needed. Waits for any other frost-hwi
    /// process that has it open for changes.
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let mut log = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(dir.join(LOG_FILE))?;
        log.lock()?;
        let (coordinator, good_len) = replay(&mut log)?;
        let file_len = log.metadata()?.len();
        if good_len == 0 {
            log.set_len(0)?;
            log.write_all(LOG_MAGIC)?;
            log.sync_all()?;
        } else if good_len < file_len {
            // A write was cut short, so the last record never took effect.
            log.set_len(good_len)?;
        }
        let encryption_key = load_or_create_key(dir)?;
        Ok(Self {
            coordinator,
            encryption_key,
            log: Some(log),
            dir: dir.to_path_buf(),
            names: load_names(dir)?,
        })
    }

    /// Opens the wallet to read. A missing wallet reads as empty.
    pub fn open_read_only(dir: &Path) -> Result<Self> {
        let coordinator = match File::open(dir.join(LOG_FILE)) {
            Ok(mut log) => replay(&mut log)?.0,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => FrostCoordinator::new(),
            Err(e) => return Err(e.into()),
        };
        let encryption_key = match std::fs::read(dir.join(KEY_FILE)) {
            Ok(bytes) => parse_key(&bytes)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => SymmetricKey([0; 32]),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            coordinator,
            encryption_key,
            log: None,
            dir: dir.to_path_buf(),
            names: load_names(dir)?,
        })
    }

    /// Writes the coordinator's pending mutations to disk.
    pub fn save(&mut self) -> Result<()> {
        let log = self.log.as_mut().expect("opened for writing");
        let mut bytes = vec![];
        for mutation in self.coordinator.take_staged_mutations() {
            let record = bincode::encode_to_vec(&mutation, BINCODE)?;
            bytes.extend((record.len() as u32).to_le_bytes());
            bytes.extend(record);
        }
        if !bytes.is_empty() {
            log.write_all(&bytes)?;
            log.sync_data()?;
        }
        Ok(())
    }

    /// Remembers the names of these devices. Only writes when one changed.
    pub fn note_names(&mut self, connected: &BTreeMap<DeviceId, Option<String>>) -> Result<()> {
        let mut changed = false;
        for (id, name) in connected {
            if let Some(name) = name {
                changed |= self.names.insert(*id, name.clone()).as_ref() != Some(name);
            }
        }
        if changed && self.log.is_some() {
            let json: BTreeMap<String, &String> = self
                .names
                .iter()
                .map(|(id, n)| (id.to_string(), n))
                .collect();
            let tmp = self.dir.join(format!("{NAMES_FILE}.tmp"));
            std::fs::write(&tmp, serde_json::to_vec_pretty(&json)?)?;
            std::fs::rename(tmp, self.dir.join(NAMES_FILE))?;
        }
        Ok(())
    }

    /// The device's name, or the start of its ID if it has never told us one.
    pub fn device_label(&self, id: DeviceId) -> String {
        match self.names.get(&id) {
            Some(name) => name.clone(),
            None => format!("device {}", &id.to_string()[..8]),
        }
    }

    /// Bitcoin keys, oldest first.
    pub fn keys(&self) -> Vec<Key> {
        self.coordinator
            .iter_keys()
            .filter_map(Key::from_coord_key)
            .collect()
    }

    /// The key Core means by `fingerprint`, or the only key when none is given.
    pub fn key(&self, fingerprint: Option<Fingerprint>, network: Option<Network>) -> Result<Key> {
        let keys = self.keys();
        let key = match fingerprint {
            Some(fp) => keys
                .into_iter()
                .find(|k| k.fingerprint() == fp)
                .ok_or_else(|| anyhow!("no key with fingerprint {fp} in this wallet"))?,
            None => match <[Key; 1]>::try_from(keys) {
                Ok([key]) => key,
                Err(keys) if keys.is_empty() => bail!("no keys yet; run `frost-hwi keygen`"),
                Err(_) => bail!("there are several keys; pass --fingerprint"),
            },
        };
        if let Some(network) = network {
            ensure!(
                key.network == network,
                "key '{}' is for {}, not {}",
                key.name,
                key.network,
                network
            );
        }
        Ok(key)
    }
}

impl Drop for Wallet {
    fn drop(&mut self) {
        if self.log.is_some() && !self.coordinator.staged_mutations().is_empty() {
            if let Err(e) = self.save() {
                eprintln!("frost-hwi: failed to save wallet: {e}");
            }
        }
    }
}

/// Returns the coordinator and the length of the log up to the last complete record.
fn replay(log: &mut File) -> Result<(FrostCoordinator, u64)> {
    let mut bytes = vec![];
    log.read_to_end(&mut bytes)?;
    let mut coordinator = FrostCoordinator::new();
    if bytes.is_empty() {
        return Ok((coordinator, 0));
    }
    ensure!(
        bytes.starts_with(LOG_MAGIC),
        "{LOG_FILE} isn't a frost-hwi log"
    );
    let mut pos = LOG_MAGIC.len();
    while let Some(len_bytes) = bytes.get(pos..pos + 4) {
        let len = u32::from_le_bytes(len_bytes.try_into().expect("4 bytes")) as usize;
        let Some(record) = bytes.get(pos + 4..pos + 4 + len) else {
            break;
        };
        let (mutation, _): (Mutation, _) = bincode::decode_from_slice(record, BINCODE)
            .with_context(|| format!("{LOG_FILE} is corrupt at byte {pos}"))?;
        let _ = coordinator.apply_mutation(mutation);
        pos += 4 + len;
    }
    Ok((coordinator, pos as u64))
}

/// The key that encrypts the root key in the log. The app keeps this in the phone's keystore;
/// here it is a file next to the log, so the log is only as private as this directory.
fn load_or_create_key(dir: &Path) -> Result<SymmetricKey> {
    let path = dir.join(KEY_FILE);
    match std::fs::read(&path) {
        Ok(bytes) => parse_key(&bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut key = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut key);
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut file = options.open(&path)?;
            file.write_all(&key)?;
            file.sync_all()?;
            Ok(SymmetricKey(key))
        }
        Err(e) => Err(e.into()),
    }
}

fn load_names(dir: &Path) -> Result<BTreeMap<DeviceId, String>> {
    let bytes = match std::fs::read(dir.join(NAMES_FILE)) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(e.into()),
    };
    let json: BTreeMap<String, String> =
        serde_json::from_slice(&bytes).with_context(|| format!("reading {NAMES_FILE}"))?;
    json.into_iter()
        .map(|(id, name)| Ok((DeviceId::from_str(&id).map_err(|e| anyhow!("{e}"))?, name)))
        .collect()
}

fn parse_key(bytes: &[u8]) -> Result<SymmetricKey> {
    Ok(SymmetricKey(
        bytes
            .try_into()
            .map_err(|_| anyhow!("{KEY_FILE} must be 32 bytes"))?,
    ))
}

/// A Bitcoin key in the wallet, with its first access structure (the one made at keygen).
#[derive(Clone, Debug)]
pub struct Key {
    pub name: String,
    pub network: Network,
    pub master_appkey: MasterAppkey,
    pub access_structure_ref: AccessStructureRef,
    pub threshold: u16,
    pub devices: BTreeMap<DeviceId, frostsnap_core::schnorr_fun::frost::ShareIndex>,
}

impl Key {
    fn from_coord_key(key: &CoordFrostKey) -> Option<Self> {
        let network = key.purpose.bitcoin_network()?;
        let access_structure = key.master_access_structure();
        Some(Self {
            name: key.key_name.clone(),
            network,
            master_appkey: key.complete_key.master_appkey,
            access_structure_ref: access_structure.access_structure_ref(),
            threshold: access_structure.threshold(),
            devices: access_structure.device_to_share_indicies(),
        })
    }

    /// The fingerprint Core uses to name this signer: the Bitcoin appkey's.
    pub fn fingerprint(&self) -> Fingerprint {
        self.master_appkey
            .derive_appkey(AppTweakKind::Bitcoin)
            .fingerprint()
    }

    /// `tr([fingerprint/0/0]xpub/<keychain>/*)`, the descriptor the app uses for account 0.
    pub fn descriptor(&self, keychain: Keychain) -> Descriptor<DescriptorPublicKey> {
        let account = BitcoinAccount::default();
        let bitcoin_appkey = self.master_appkey.derive_appkey(AppTweakKind::Bitcoin);
        let account_xpub = bitcoin_appkey.derive_bip32(account.path_segments_from_bitcoin_appkey());
        let origin_path: Vec<bitcoin::bip32::ChildNumber> = account
            .path_segments_from_bitcoin_appkey()
            .map(bitcoin::bip32::ChildNumber::from)
            .collect();
        let key = DescriptorPublicKey::XPub(DescriptorXKey {
            origin: Some((bitcoin_appkey.fingerprint(), origin_path.into())),
            xkey: account_xpub.to_bitcoin_xpub_with_lies(self.network.into()),
            derivation_path: vec![bitcoin::bip32::ChildNumber::from(keychain as u32)].into(),
            wildcard: Wildcard::Unhardened,
        });
        Descriptor::new_tr(key, None).expect("a single key is a valid tr descriptor")
    }

    pub fn address(&self, keychain: Keychain, index: u32) -> Result<bitcoin::Address> {
        Ok(self
            .descriptor(keychain)
            .at_derivation_index(index)?
            .address(self.network)?)
    }

    /// The receive index of the address Core describes in `displayaddress --desc`. Core passes
    /// the single-key descriptor it inferred for the address, such as `tr([fp/0/0/0/5]key)`.
    /// Devices can only show receive addresses on account 0.
    pub fn receive_index(&self, desc: &str) -> Result<u32> {
        let desc = Descriptor::<DescriptorPublicKey>::from_str(desc).context("parsing --desc")?;
        ensure!(
            desc.desc_type() == DescriptorType::Tr,
            "Frostsnap keys only have Taproot addresses"
        );
        let mut origins = vec![];
        desc.for_each_key(|k| {
            if let DescriptorPublicKey::Single(single) = k {
                origins.extend(single.origin.clone());
            }
            true
        });
        let [(fingerprint, path)] = &origins[..] else {
            bail!("expected one key with its origin in --desc");
        };
        ensure!(
            *fingerprint == self.fingerprint(),
            "--desc is for a different key"
        );
        let path: Vec<u32> = path.into_iter().map(|c| u32::from(*c)).collect();
        match path[..] {
            [0, 0, 0, index] => Ok(index),
            [0, 0, 1, _] => bail!("devices can only show receive addresses, not change"),
            _ => bail!("unsupported derivation path in --desc"),
        }
    }
}
