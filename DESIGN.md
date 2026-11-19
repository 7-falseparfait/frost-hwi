# frost-hwi design

Status, 2026-11-15: built, as a single Rust binary rather than the Python and Rust split first sketched here (see Architecture). It's tested in-process and against Bitcoin Core 32.1 on regtest, but not yet on hardware; the README says exactly what was run. Facts about Frostsnap come from reading `~/repos/frostsnap` at `529364d7`; the code links upstream `03eceb11`, which differs from it only in the app. Facts about HWI come from `ref/HWI` (`e63a0af`). Facts about Core come from `ref/bitcoin` (`a527a00`) and from running Core 32.1, and each one says which.

## Goal

Let Bitcoin Core, and other wallets that speak HWI's command-line protocol, use Frostsnap devices for four things:

1. wallet creation (keygen)
2. backup
3. verify address
4. send transaction

Keep it minimal. The code is one Rust binary that links `frostsnap_core` and `frostsnap_comms`, plus `miniscript`, `serialport`, `clap` and `serde_json`. It does not link `frostsnap_coordinator`, which pulls in bdk, tokio, rustls and nusb, and it does not link the app.

`frostsnap_core`'s `coordinator` feature still pulls in `rusqlite` with a bundled SQLite, which a signer doesn't need. Putting that behind its own feature upstream would shrink the dependency tree for reviewers.

## Conclusions

1. **Target Bitcoin Core's external-signer protocol, not an upstream HWI device module.** Core's `-signer=<cmd>` runs any program that answers `enumerate`, `getdescriptors`, `displayaddress` and `signtx` in HWI's JSON format. A standalone `frost-hwi` command can return Frostsnap's real descriptor. An HWI device module cannot. HWI's `getdescriptors` is a module-level function (`ref/HWI/hwilib/commands.py:283`) that builds BIP44/49/84/86 hardened paths and calls `get_pubkey_at_path` on them. Hardened derivation is impossible on a FROST key, because no single party holds the secret. An HWI module would get `signtx` and `displayaddress` working, but not descriptors, and HWI has no keygen command that takes a threshold.
2. **Wrap `FrostCoordinator` whole, and persist its mutation log.** Keygen, signing sessions, the nonce cache and share verification all live in `frostsnap_core::coordinator`. `Mutation` is bincode-encodable (`coordinator.rs:1916`), so the host state can be an append-only file of mutations, the way the app persists it. We don't reimplement any protocol logic.
3. **The devices enforce nonce safety, so the host nonce cache only affects liveness.** A device refuses to sign at a nonce index below its current one (`device_nonces.rs:254`, `IndexUsed`). It returns the cached shares when the same session is replayed (`device_nonces.rs:246`). A stale or lost host cache therefore means "device refuses, fetch fresh nonces". It never means nonce reuse. This is what makes a small CLI, and nonces carried inside a PSBT, safe.
4. **The host must keep a small wallet file.** The essential data is the point polynomial plus a map from device to share index. Everything else derives from those (see the table below).
5. **Custom PSBT fields are only needed for distributed signing.** When all t devices are plugged into one host (daisy-chained or through a hub), one `signtx` call produces a standard PSBT with `tap_key_sig` set. Proprietary fields matter only when signers are in different places.

## What the host must know

| Item | Where it comes from | Code |
|---|---|---|
| Root shared key (point polynomial, `poly[0]` = rootkey) | Output of keygen. **Essential state.** The rootkey is "semi-secret": anyone who has it can find every address. | `coordinator.rs:112`, `message.rs:239` |
| Device → share index | Output of keygen. **Essential state.** | `CoordAccessStructure::device_to_share_indicies` |
| `master_appkey` | Hash-derived from the rootkey | `MasterAppkey::derive_from_rootkey` |
| Fingerprint Core uses (`--fingerprint`) | Fingerprint of the Bitcoin appkey xpub | `tweak.rs:462`; the PSBT matcher keys on it, `psbt.rs:41` |
| Descriptor | `tr([fp/0/0]xpub/<0;1>/*)`, all unhardened | `frostsnap_coordinator/src/bitcoin.rs:31` (about 25 lines to copy) |
| `CoordShareDecryptionContrib` | `H(device_id, share_index, point_polynomial)`. Devices won't sign or show a backup without it. | `lib.rs:265` |
| Per-device nonce stream state | Cache, refilled from the devices | `coord_nonces.rs` |
| Network | `KeyPurpose::Bitcoin(network)`, fixed at keygen | `device.rs:60` |

## Architecture

```
Bitcoin Core ──(-signer=frost-hwi)──▶ frost-hwi (Rust binary)
                                        main.rs     Core's command line, JSON on stdout, prompts on stderr
                                        flows.rs    keygen, sign, display address, backup: drive FrostCoordinator
                                        wallet.rs   coordinator state as an append-only Mutation log; descriptors
                                        psbt.rs     PSBT v0/v2 key-value maps
                                        link.rs     USB ports, handshake, routing     (implements devices::Devices)
                                        wire.rs     framing, no I/O
                                        ▼
                                      USB CDC serial ──▶ Frostsnap devices (daisy chain)

State: $FROST_HWI_DIR or $XDG_DATA_HOME/frost-hwi/
       coordinator.log   (magic, then length-prefixed bincode Mutations)
       encryption.key    (32 bytes, mode 0600)
```

**Why Rust only.** Almost all of the work (handshake, bincode, the coordinator state machine, PSBTs) is in Rust either way, so Python would only have parsed arguments and moved bytes. Upstream HWI vendors each device's client library as pure Python, so it wouldn't take a compiled extension anyway, and its `getdescriptors` can't produce our descriptor. Reviewers read one language and one dependency tree. Rust wallets such as Liana or anything built on BDK can link the library directly. Independent coordinators in other languages are served by [PROTOCOL.md](PROTOCOL.md), not by this code.

**Testing without hardware.** `flows` talks to devices only through the `Devices` trait. The tests implement it with frostsnap_core's `FrostSigner`, so key generation, nonces and signing run end to end in-process.

### Transport

The wire is an unframed bincode stream of `ReceiveSerial<D>` (`frostsnap_comms/src/lib.rs:77`):

- Find ports by USB VID and PID.
- Exchange magic bytes (`make_progress_on_magic_bytes`), which also negotiate `DeviceSupportedFeatures`, including conch mode.
- Pass the conch, then wait for `Announce { firmware_digest }` and reply with `AnnounceAck`.
- From then on, every message travels as `EncapsV0`.

`FramedSerialPort` in `frostsnap_coordinator/src/serial_port.rs` and the announce handling in `usb_serial_manager.rs` implement this in the app. frost-hwi has a smaller version: `wire.rs` does framing with no I/O, and `link.rs` does ports, the handshake and routing. Full detail is in [PROTOCOL.md](PROTOCOL.md).

Out of scope for v0: firmware upgrades and the genuine check. A device whose firmware is too old is refused with "update it in the Frostsnap app". See the open questions.

## Commands

| Command | Called by Core? | Devices needed |
|---|---|---|
| `enumerate` | yes | any |
| `getdescriptors --account 0` | yes (`createwallet`) | none (reads the wallet file) |
| `displayaddress --desc D` | yes (`walletdisplayaddress`) | 1 holding the key |
| `signtx` (PSBT on stdin) | yes (`send`, `sendall`, `bumpfee`) | t, or 1 in distributed mode |
| `keygen --threshold t --name N --chain C` | no | all n |
| `backup` | no | each device being backed up |

### enumerate

Returns one entry per Bitcoin key in the wallet file: `{"fingerprint": <bitcoin appkey fp>, "model": "frostsnap <name> t-of-n", ...}`. Core takes a single `-signer` command per node, calls `enumerate` without `--chain` before every operation, and refuses to continue unless it gets exactly one signer (`ref/bitcoin/src/wallet/external_signer_scriptpubkeyman.cpp:55-61`; Core's own TODO there is to add a fingerprint argument). So `enumerate` follows the hardware-wallet model:

- With one key in the wallet, it lists that key without touching USB.
- With several, it scans USB (`Link::discover`). It waits until every port has finished its handshake and nothing has arrived for a second, at most 4 seconds, then lists only keys with a device connected. With no ports it returns immediately. The scan time with devices attached hasn't been measured.
- A device holding shares of two listed keys makes both qualify, and Core refuses. Because `enumerate` gets no `--chain`, a signet key and a mainnet key can collide the same way.

### keygen (wallet creation)

`frost-hwi keygen --threshold 2 --name "Family" --chain signet`, with all n devices connected.

1. Name any device that answers `NeedName`. The flow is `NameCommand::Preview`, the user confirms on the device, and the device replies `SetName`.
2. `begin_keygen`, send `Keygen::Begin` to all devices, collect `DeviceKeygen::Response`.
3. `CertifyPlease`, collect `Certify`, then send `Check` with the certificate.
4. The devices show the keygen check value. **The user must confirm that N matches on every device screen.** This is the security control for enrolment, so the host only prompts for it. The host can print its own copy, but that copy is a convenience, not the check.
5. Collect the `Ack`s, call `finalize_keygen`, send `Finalize`.
6. Open nonce streams on every device while they are all present. This fills the cache, so distributed signing can start without another round.
7. Print the fingerprint, the descriptor, and the Core command to run next: `createwallet "<name>" disable_private_keys=true blank=false external_signer=true`. Core then calls our `getdescriptors`.

The coordinator's keygen secret stays inside the keygen state. As today, the coordinator joins keygen as an auxiliary contributor.

### getdescriptors

Returns `{"receive": [tr(...)/0/*], "internal": [tr(...)/1/*]}` for account 0, with checksums. It returns only `tr`: FROST signs Schnorr only, so `pkh`, `sh(wpkh)` and `wpkh` are impossible. It reads only the wallet file and needs no device.

### displayaddress

1. Parse `--desc`.
2. Check that the origin fingerprint is ours and that the path is `0/0/0/i`.
3. Send `ScreenVerify::VerifyAddress { master_appkey, derivation_index: i }` to one connected device that holds the key, and return the address.

Limitation: devices can only show receive addresses on account 0. `device.rs:402` hard-codes `BitcoinBip32Path::external`. We refuse change addresses with a clear error.

### backup

`frost-hwi backup [--device NAME]`, for each connected device that holds the key:

1. Send `CoordinatorRestoration::DisplayBackup { access_structure_ref, coord_share_decryption_contrib, share_index, root_shared_key }`. The device shows its share backup and the user writes it down. The device replies `DisplayBackupConfrimed`.
2. Send `CheckBackup { ... }` so the device checks the written copy. The device replies `BackupChecked`. I've read the message handlers (`device/restoration.rs:265`) but not the on-device UI flow.

Restoring from a backup is not in scope. The app already does it, and HWI's `restore` has the wrong shape for threshold shares.

### signtx: co-located mode (default)

All t signing devices are connected to this host. One call does everything and outputs a standard PSBT.

1. Run `TransactionTemplate::from_psbt(psbt, &[master_appkey])` (`psbt.rs:35`). It matches inputs and change by fingerprint and path, then checks them against the actual script.
2. Choose t connected signers. If the nonce cache is short for any of them, send `OpenNonceStreams` first. The devices are already here, so this costs one exchange.
3. Call `start_sign`, then `request_device_sign` for each device. The user confirms on each device. Feed every `SignatureShare` to `recv_device_message`, which verifies the share (`coordinator.rs:909`). Then call `complete_sign_session`.
4. Call `attach_signatures_to_psbt` (`psbt.rs:163`) and print `{"psbt": <base64>}`. On cancel or error, print `{"error": "..."}` and exit 0, as HWI does, so that Core shows the message.

The replenished nonces that come back with each share go into the cache. Any signing session left open by an earlier run is cancelled first, since it would hold a nonce stream.

**Core sends version 2 PSBTs.** This was found by running Core 32.1: `walletcreatefundedpsbt` defaults to `psbt_version=2`. Core's source builds version 2 for `send` (`ref/bitcoin/src/wallet/rpc/spend.cpp:116`) and `bumpfee` (`feebumper.cpp:345`) too. rust-bitcoin 0.32 only reads version 0. `src/psbt.rs` therefore reads the key-value maps directly and gives `frostsnap_core` a version 0 view. It then returns Core's original PSBT with only `PSBT_IN_TAP_KEY_SIG` added to each signed input. The test vector is one transaction that Core encoded both ways: the version 2 copy converts to exactly Core's version 0 copy, and both round-trip byte for byte.

### signtx: distributed mode

This uses the custom PSBT fields below. The flow:

1. **Initiator:** `frost-hwi sign-begin --signers A,B < psbt`. It chooses the parties, takes their nonces from the cache, and writes the session fields. No device is needed, provided the cache holds nonces for A and B (keygen leaves them there).
2. **Each holder:** `frost-hwi signtx < psbt` on any host with `frost-hwi`, with only their own device connected. It rebuilds the `RequestSign` from the PSBT, the device signs, and it writes `PARTIAL_SIG` for each input.
3. **Anyone:** when every owned input has t partial signatures, `signtx` or `frost-hwi finalize` checks each share, aggregates them, sets `tap_key_sig`, and strips the proprietary fields.

If a device's cached nonces have gone stale, because it signed elsewhere since, it refuses with `IndexUsed`. The fallback is a nonce round: each holder adds their own `PUBNONCE` first, then everyone signs. That's two trips instead of one, using the same fields.

Distributed mode can't go through `FrostCoordinator`'s session state, because the holder's host never saw `start_sign`. The extension builds `GroupSignReq` and `DeviceSignReq` directly from the PSBT fields (both are public structs in `message.rs`). It verifies the returned share with schnorr_fun.

## Nonces

Facts from reading the code:

- **Device side.** Each device has at least 8 nonce slots: at least 16 flash sectors, two per slot (`device/src/esp32_run.rs:120`). Each slot holds one stream, which is a ratchet with a counter. Signing advances the counter and overwrites the seed, so a used secret nonce can't be regenerated. The device refuses any index below its counter (`device_nonces.rs:254`). When it runs out of free slots, it re-seeds the least recently used one (`device_nonces.rs:364`).
- **Batches.** A device hands out 30 public nonces per stream at a time (`NONCE_BATCH_SIZE`, `device.rs:34`). The app keeps 4 streams per device (`frostsnapp/rust/src/coordinator.rs:52`).
- **One session per stream.** While a signing session is open, its stream is excluded from new sessions (`coord_nonces.rs`, `used_streams`). So the number of streams a host keeps is the number of sessions it can have open at once.

What this means for frost-hwi:

- Keep 2 streams per device. Together with the app's 4 that is 6, which fits in 8 slots, so neither coordinator pushes the other's streams out.
- If a stream does get pushed out, or a cache goes stale, the device refuses and we fetch fresh nonces. That costs liveness, never safety.
- In co-located mode, nonces can always be fetched at the start of `signtx`, so a cache is an optimisation there. How long a device takes to produce a batch of 30 hasn't been measured.

## Custom PSBT fields

All fields are proprietary (`0xFC`) with identifier `frostsnap`, so other software carries them through unchanged. The shape follows BIP373, the MuSig2 PSBT fields.

| Subtype | Scope | Key data | Value | Purpose |
|---|---|---|---|---|
| `0x00` KEY | global | none | network, threshold, point polynomial (t × 33 bytes) | Lets a host without the wallet file derive the rootkey, `master_appkey` and decryption contributions. Reveals as much as an xpub. |
| `0x01` SHARE | global | device_id (33) | share_index (32) | Device → share index |
| `0x02` PARTIES | global | none | sorted share indices | The signing set chosen for this session |
| `0x03` NONCE_STATE | global | device_id (33) | stream_id (16), index (u32), remaining (u32) | What the device needs in `DeviceSignReq.nonces` |
| `0x10` PUBNONCE | input | share_index (32) | binonce (66) | This party's nonce for this input's signature |
| `0x11` PARTIAL_SIG | input | share_index (32) | scalar (32) | This party's signature share for this input |

Notes:

- Fields are keyed by share index, not device. A share can live on several devices (`share_index_to_devices` returns a `Vec`), and the signer is the share.
- **The session ID must come out the same on every host.** `GroupSignReq::session_id` hashes the bincode of a request that includes the `WireSignTask`, and each holder rebuilds that task from the PSBT. If `from_psbt` isn't deterministic across hosts, each device signs a different session. This needs a test.
- A cosigner's host sees the rootkey and decryption contributions. That's the same exposure as sharing an xpub with a multisig cosigner, which is normal practice. It's also why `KEY` is optional when both hosts already have the wallet file.

## Security notes

- **Wallet file at rest.** The app encrypts the rootkey under a phone-keystore key (`CompleteKey::encrypted_rootkey`). v0 can encrypt it under a passphrase, or store it unencrypted and say so. Exposure is xpub-class privacy. It also loosens one gate, because the decryption contribution is what stops arbitrary software from making devices show their backups.
- **Keygen confirmation is on the devices.** The host prompt only says "check N on every screen". It never replaces the screens.
- **No genuine check in v0.** A counterfeit device could be enrolled. Porting the check means bringing `rsa` and the certificate logic from `frostsnap_comms`, which is already linked, so the cost is moderate.
- **displayaddress.** The device computes and shows the address. The host only chooses the index.

## Open questions

1. ~~Does Core accept `getdescriptors` returning only `tr`?~~ **Yes, run on Core 32.1 regtest.** `createwallet` with `external_signer=true` imported both descriptors as active. `getnewaddress "" bech32m` gave receive address 0. The default `getnewaddress` failed with "No bech32 addresses available". Earlier reading of the source agreed: `CWallet::SetupDescriptorScriptPubKeyMans` (`ref/bitcoin/src/wallet/wallet.cpp:3519`) imports each returned descriptor as the active one for its output type. It has no list of required types. Change outputs fall back to bech32m when that is the only type (`wallet.cpp:2128`). The default receive type is bech32, so users must run `getnewaddress "" bech32m` or start Core with `-addresstype=bech32m`. Core doesn't check an xpub's depth against its origin path, so our "xpub with lies" parses. `signtx` matches the fingerprint against taproot derivations too (`ref/bitcoin/src/external_signer.cpp:88`).
2. ~~Multiple keys.~~ **`enumerate` lists only keys with a device connected when there are several** (see enumerate). Tested in-process; the USB scan is untested on hardware.
3. ~~Device naming during keygen.~~ **Name first, as the app does.** keygen asks for a name for each device that sent `NeedName`, sends `NameCommand::Preview`, and waits for the device's `SetName`. That's from reading the app and firmware, not run.
4. **Firmware version gate.** Which digest and feature set counts as "new enough", and do we refuse or warn?
5. **Coexisting with the app.** Should there be an import/export between the app's key and the frost-hwi wallet file? Both coordinators would track the same devices' nonce streams. That's liveness-only (see conclusion 3) but would cause refusals when both are in use.
6. **Session ID determinism** across hosts (above).
7. **Packaging.** `cargo install` works. A reproducible release build and the Linux udev rule as a file are still to do.

## Signing one device at a time

The signing session lives in the wallet log, so devices sign whenever they are connected, in any order, across any number of runs. `sign_psbt` resumes an open session whose sign task equals the one built from the PSBT; otherwise it abandons any other open session (it would hold nonce streams) and starts one.

The signing group has to be fixed before the first device signs, because each share depends on the other signers' nonces and on the Lagrange coefficients of the group. When all n devices sign, there is no choice. When some are connected and they cover the threshold, those are used. Otherwise `frost-hwi sign` asks the user, and `signtx` refuses with a message pointing at `frost-hwi sign`, because Core has no way to ask.

Under Core (`signtx`), a run returns as soon as no remaining signer is connected and at least one signed in this run, handing the PSBT back unchanged so Core reports `complete: false`. Core's `send` returns such a PSBT rather than broadcasting (`ref/bitcoin/src/wallet/rpc/spend.cpp:120`), and `walletprocesspsbt` calls the signer again. A run also gives up after 5 minutes without progress, since a device that is declined on says nothing.

## Restore

`frostsnap_core` already does the work (`coordinator/restoration.rs`). frost-hwi sends `RequestHeldShares` to each device as it connects. Devices answer without a prompt with `HeldShares2`: each share's image (the public point at its index), and the key's name, threshold and purpose. From threshold-many images the coordinator recovers the key's public polynomial, and `finish_restoring` writes the key back with the same key ID, so the same fingerprint and descriptor. This works for a key made in the app too. Progress is saved, so devices can come one at a time.

The restored key lists only the devices seen. Running `restore` again with another device connected adds it with `recover_share`. A device whose share was itself restored from a written backup needs a consolidate step, confirmed on the device. That path is written but not covered by tests.

## Build order

1. ~~Framing, USB link, `enumerate`.~~ Built. Framing is unit-tested; the link is untested on hardware.
2. ~~`keygen`, writing the wallet file.~~ Built and tested in-process, including reopening the wallet.
3. ~~`getdescriptors` and `displayaddress`.~~ Built. Tested against Core 32.1 on regtest without devices.
4. ~~Co-located `signtx`.~~ Built, including PSBT version 2. Signing is tested in-process, and Core's real PSBTs parse.
5. ~~`backup`.~~ Built, untested: the in-process devices don't model the backup screens.
6. ~~Signing one device at a time; `restore`; Ctrl-C, idle timeout and a cap on re-sending to a restarting device.~~ Built. Signing one at a time and restore are tested in-process. Ctrl-C was checked by running the binary. Consolidation, the idle timeout and the re-send cap are untested.
7. **Next: run everything on hardware**, then Core on signet end to end.
8. Signing from several computers, with the PSBT fields above and the session ID determinism test first.
