//! Bitcoin Core 32.1 gives signers version 2 PSBTs (BIP 370), and rust-bitcoin 0.32 reads only
//! version 0. So we read the PSBT's key-value maps ourselves, hand frostsnap_core a version 0 view
//! of the same transaction, and give Core back its own PSBT with nothing changed except the
//! Taproot key-path signatures we add.

use anyhow::{anyhow, bail, ensure, Context, Result};
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::Hash;
use bitcoin::{
    absolute::LockTime, transaction::Version, Amount, OutPoint, Psbt, ScriptBuf, Sequence,
    Transaction, TxIn, TxOut, Txid, Witness,
};

const MAGIC: &[u8] = b"psbt\xff";

// BIP 174 and BIP 370 key types.
const GLOBAL_UNSIGNED_TX: u8 = 0x00;
const GLOBAL_TX_VERSION: u8 = 0x02;
const GLOBAL_FALLBACK_LOCKTIME: u8 = 0x03;
const GLOBAL_INPUT_COUNT: u8 = 0x04;
const GLOBAL_OUTPUT_COUNT: u8 = 0x05;
const GLOBAL_TX_MODIFIABLE: u8 = 0x06;
const GLOBAL_VERSION: u8 = 0xfb;
const IN_PREVIOUS_TXID: u8 = 0x0e;
const IN_OUTPUT_INDEX: u8 = 0x0f;
const IN_SEQUENCE: u8 = 0x10;
const IN_REQUIRED_TIME_LOCKTIME: u8 = 0x11;
const IN_REQUIRED_HEIGHT_LOCKTIME: u8 = 0x12;
const IN_TAP_KEY_SIG: u8 = 0x13;
const OUT_AMOUNT: u8 = 0x03;
const OUT_SCRIPT: u8 = 0x04;

type Map = Vec<(Vec<u8>, Vec<u8>)>;

/// A PSBT of either version, as the key-value maps it is made of.
#[derive(Clone, Debug, PartialEq)]
pub struct RawPsbt {
    global: Map,
    inputs: Vec<Map>,
    outputs: Vec<Map>,
}

impl RawPsbt {
    pub fn parse(mut bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.starts_with(MAGIC), "not a PSBT");
        bytes = &bytes[MAGIC.len()..];
        let global = read_map(&mut bytes)?;
        let (n_inputs, n_outputs) = match get(&global, GLOBAL_UNSIGNED_TX) {
            Some(tx) => {
                let tx: Transaction = deserialize(tx).context("unsigned transaction")?;
                (tx.input.len() as u64, tx.output.len() as u64)
            }
            None => (
                read_compact_size(&mut required(&global, GLOBAL_INPUT_COUNT)?)?,
                read_compact_size(&mut required(&global, GLOBAL_OUTPUT_COUNT)?)?,
            ),
        };
        let inputs = (0..n_inputs)
            .map(|_| read_map(&mut bytes))
            .collect::<Result<_>>()?;
        let outputs = (0..n_outputs)
            .map(|_| read_map(&mut bytes))
            .collect::<Result<_>>()?;
        ensure!(bytes.is_empty(), "trailing bytes after PSBT");
        Ok(Self {
            global,
            inputs,
            outputs,
        })
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        for map in [&self.global]
            .into_iter()
            .chain(&self.inputs)
            .chain(&self.outputs)
        {
            for (key, value) in map {
                write_compact_size(&mut out, key.len() as u64);
                out.extend(key);
                write_compact_size(&mut out, value.len() as u64);
                out.extend(value);
            }
            out.push(0);
        }
        out
    }

    fn version(&self) -> Result<u32> {
        match get(&self.global, GLOBAL_VERSION) {
            None => Ok(0),
            Some(v) => Ok(u32::from_le_bytes(
                v.try_into().map_err(|_| anyhow!("bad PSBT version"))?,
            )),
        }
    }

    /// The same PSBT as version 0, which is all rust-bitcoin reads. Input and output order are
    /// unchanged.
    pub fn to_v0(&self) -> Result<Psbt> {
        match self.version()? {
            0 => return Ok(Psbt::deserialize(&self.serialize())?),
            2 => {}
            v => bail!("PSBT version {v} isn't supported"),
        }
        let tx = Transaction {
            version: Version(i32::from_le_bytes(fixed(&self.global, GLOBAL_TX_VERSION)?)),
            lock_time: self.lock_time()?,
            input: self
                .inputs
                .iter()
                .map(|input| {
                    Ok(TxIn {
                        previous_output: OutPoint {
                            txid: Txid::from_byte_array(fixed(input, IN_PREVIOUS_TXID)?),
                            vout: u32::from_le_bytes(fixed(input, IN_OUTPUT_INDEX)?),
                        },
                        sequence: match get(input, IN_SEQUENCE) {
                            Some(_) => Sequence(u32::from_le_bytes(fixed(input, IN_SEQUENCE)?)),
                            None => Sequence::MAX,
                        },
                        script_sig: ScriptBuf::new(),
                        witness: Witness::new(),
                    })
                })
                .collect::<Result<_>>()?,
            output: self
                .outputs
                .iter()
                .map(|output| {
                    Ok(TxOut {
                        value: Amount::from_sat(u64::from_le_bytes(fixed(output, OUT_AMOUNT)?)),
                        script_pubkey: ScriptBuf::from(required(output, OUT_SCRIPT)?.to_vec()),
                    })
                })
                .collect::<Result<_>>()?,
        };

        let v0 = RawPsbt {
            global: [(vec![GLOBAL_UNSIGNED_TX], serialize(&tx))]
                .into_iter()
                .chain(without(
                    &self.global,
                    &[
                        GLOBAL_TX_VERSION,
                        GLOBAL_FALLBACK_LOCKTIME,
                        GLOBAL_INPUT_COUNT,
                        GLOBAL_OUTPUT_COUNT,
                        GLOBAL_TX_MODIFIABLE,
                        GLOBAL_VERSION,
                    ],
                ))
                .collect(),
            inputs: self
                .inputs
                .iter()
                .map(|input| {
                    without(
                        input,
                        &[
                            IN_PREVIOUS_TXID,
                            IN_OUTPUT_INDEX,
                            IN_SEQUENCE,
                            IN_REQUIRED_TIME_LOCKTIME,
                            IN_REQUIRED_HEIGHT_LOCKTIME,
                        ],
                    )
                    .collect()
                })
                .collect(),
            outputs: self
                .outputs
                .iter()
                .map(|output| without(output, &[OUT_AMOUNT, OUT_SCRIPT]).collect())
                .collect(),
        };
        Ok(Psbt::deserialize(&v0.serialize())?)
    }

    /// BIP 370's rule: the largest locktime the inputs require, preferring height when every
    /// input that has a requirement allows it, otherwise the fallback.
    fn lock_time(&self) -> Result<LockTime> {
        let mut requirements = vec![];
        for input in &self.inputs {
            let time = get(input, IN_REQUIRED_TIME_LOCKTIME)
                .map(|_| fixed(input, IN_REQUIRED_TIME_LOCKTIME).map(u32::from_le_bytes))
                .transpose()?;
            let height = get(input, IN_REQUIRED_HEIGHT_LOCKTIME)
                .map(|_| fixed(input, IN_REQUIRED_HEIGHT_LOCKTIME).map(u32::from_le_bytes))
                .transpose()?;
            if time.is_some() || height.is_some() {
                requirements.push((time, height));
            }
        }
        let value = if requirements.is_empty() {
            match get(&self.global, GLOBAL_FALLBACK_LOCKTIME) {
                Some(_) => u32::from_le_bytes(fixed(&self.global, GLOBAL_FALLBACK_LOCKTIME)?),
                None => 0,
            }
        } else if let Some(heights) = requirements.iter().map(|r| r.1).collect::<Option<Vec<_>>>() {
            heights.into_iter().max().expect("not empty")
        } else if let Some(times) = requirements.iter().map(|r| r.0).collect::<Option<Vec<_>>>() {
            times.into_iter().max().expect("not empty")
        } else {
            bail!("inputs require incompatible locktimes");
        };
        Ok(LockTime::from_consensus(value))
    }

    /// This PSBT with the key-path signatures from `signed`, a version 0 view of it, added.
    /// Nothing else changes, so Core gets back exactly what it sent plus our signatures.
    pub fn with_key_sigs(&self, signed: &Psbt) -> Result<Self> {
        ensure!(
            signed.inputs.len() == self.inputs.len(),
            "signed PSBT has a different number of inputs"
        );
        let mut out = self.clone();
        for (map, input) in out.inputs.iter_mut().zip(&signed.inputs) {
            if let Some(sig) = input.tap_key_sig {
                map.retain(|(key, _)| key[..] != [IN_TAP_KEY_SIG]);
                map.push((vec![IN_TAP_KEY_SIG], sig.to_vec()));
            }
        }
        Ok(out)
    }
}

fn get(map: &Map, key_type: u8) -> Option<&[u8]> {
    map.iter()
        .find(|(key, _)| key[..] == [key_type])
        .map(|(_, value)| &value[..])
}

fn required(map: &Map, key_type: u8) -> Result<&[u8]> {
    get(map, key_type).ok_or_else(|| anyhow!("PSBT is missing field {key_type:#04x}"))
}

fn fixed<const N: usize>(map: &Map, key_type: u8) -> Result<[u8; N]> {
    required(map, key_type)?
        .try_into()
        .map_err(|_| anyhow!("PSBT field {key_type:#04x} should be {N} bytes"))
}

fn without<'a>(map: &'a Map, key_types: &'a [u8]) -> impl Iterator<Item = (Vec<u8>, Vec<u8>)> + 'a {
    map.iter()
        .filter(|(key, _)| !(key.len() == 1 && key_types.contains(&key[0])))
        .cloned()
}

fn read_map(bytes: &mut &[u8]) -> Result<Map> {
    let mut map: Map = vec![];
    loop {
        let key_len = read_compact_size(bytes)? as usize;
        if key_len == 0 {
            return Ok(map);
        }
        let key = take(bytes, key_len)?.to_vec();
        let value_len = read_compact_size(bytes)? as usize;
        let value = take(bytes, value_len)?.to_vec();
        ensure!(map.iter().all(|(k, _)| *k != key), "duplicate key in PSBT");
        map.push((key, value));
    }
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    ensure!(bytes.len() >= n, "PSBT ends early");
    let (head, rest) = bytes.split_at(n);
    *bytes = rest;
    Ok(head)
}

fn read_compact_size(bytes: &mut &[u8]) -> Result<u64> {
    let first = take(bytes, 1)?[0];
    Ok(match first {
        0xfd => u16::from_le_bytes(take(bytes, 2)?.try_into()?) as u64,
        0xfe => u32::from_le_bytes(take(bytes, 4)?.try_into()?) as u64,
        0xff => u64::from_le_bytes(take(bytes, 8)?.try_into()?),
        n => n as u64,
    })
}

fn write_compact_size(out: &mut Vec<u8>, n: u64) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend((n as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend((n as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend(n.to_le_bytes());
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use bitcoin::base64::{engine::general_purpose::STANDARD, Engine};

    // The same transaction from Core 32.1's walletcreatefundedpsbt with psbt_version 0 and 2.
    const V0: &str = include_str!("../testdata/core-32.1-psbt-v0.b64");
    const V2: &str = include_str!("../testdata/core-32.1-psbt-v2.b64");

    fn raw(b64: &str) -> RawPsbt {
        RawPsbt::parse(&STANDARD.decode(b64.trim()).unwrap()).unwrap()
    }

    #[test]
    fn v2_reads_as_the_v0_core_made() {
        let v0 = Psbt::deserialize(&STANDARD.decode(V0.trim()).unwrap()).unwrap();
        assert_eq!(raw(V2).to_v0().unwrap(), v0);
        assert_eq!(raw(V0).to_v0().unwrap(), v0);
    }

    #[test]
    fn round_trips_byte_for_byte() {
        for b64 in [V0, V2] {
            let bytes = STANDARD.decode(b64.trim()).unwrap();
            assert_eq!(RawPsbt::parse(&bytes).unwrap().serialize(), bytes);
        }
    }

    #[test]
    fn signatures_land_on_the_original() {
        let original = raw(V2);
        let mut signed = original.to_v0().unwrap();
        let sig = bitcoin::taproot::Signature::from_slice(&[7; 64]).unwrap();
        signed.inputs[0].tap_key_sig = Some(sig);

        let out = original.with_key_sigs(&signed).unwrap();
        assert_eq!(out.version().unwrap(), 2);
        assert_eq!(out.to_v0().unwrap(), signed);
        // Only the signature was added.
        let mut stripped = out.clone();
        stripped.inputs[0].retain(|(k, _)| k[..] != [IN_TAP_KEY_SIG]);
        assert_eq!(stripped, original);
    }
}
