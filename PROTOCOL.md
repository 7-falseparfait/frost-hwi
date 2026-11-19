# Frostsnap USB protocol, as frost-hwi uses it

This describes the bytes between a host and Frostsnap devices, so that someone can write a coordinator without reading frost-hwi. It covers framing, the handshake, routing, and which messages each task uses.

It does not define the contents of the cryptographic messages (key generation, nonces, signing). Today those are defined only by the Rust types in `frostsnap_core/src/message.rs` and the bincode encoding below. A full spec of them is still to be written.

How this was established: by reading `frostsnap_comms/src/lib.rs`, `frostsnap_coordinator/src/usb_serial_manager.rs`, `frostsnap_coordinator/src/serial_port.rs` and `device/src/esp32_run.rs` at frostsnap `03eceb11`. The framing is exercised by the unit tests in `src/wire.rs`. None of it has been checked against hardware from frost-hwi yet.

## Transport

- USB CDC-ACM serial, vendor ID `0x303a` (12346), product ID `0x1001` (4097).
- Open the port at 19200 baud. Over USB the rate is nominal. It matters on the UART links between devices in a chain.
- Devices can be daisy-chained: the host talks to the first device, and each device forwards to the next. One port can therefore reach several devices.
- On Linux the port needs read/write permission. The app's udev rule is:
  `SUBSYSTEM=="tty", SUBSYSTEMS=="usb", ATTRS{idVendor}=="303a", ATTRS{idProduct}=="1001", MODE="0666"`

## Encoding

Everything is bincode 2 with the standard configuration:

- Integers wider than a byte use a variable-length encoding. Values below 251 take one byte. A leading byte of 251, 252 or 253 is followed by a little-endian u16, u32 or u64.
- An enum is its variant index (as a variable-length u32), followed by the variant's fields.
- A `Vec`, `String` or set is its length (variable-length) followed by its elements. A fixed-size array is just its elements.
- A decoder should refuse to allocate more than 32 KiB for one message.

## Frames

The stream in each direction is a sequence of `ReceiveSerial` values with no length prefix or delimiter. A decoder reads as far as one value goes:

| Index | Variant | Contents |
|---|---|---|
| 0 | `MagicBytes` | 7 raw bytes |
| 1 | `Message` | one message (below) |
| 2 | `Conch` | nothing |
| 3 | `Reset` | nothing. The device is starting over: drop everything known about this port. |
| 4–12 | unused | reserved so devices can skip them |

## Handshake

1. The host writes a `MagicBytes` frame every 100 ms: `00 ff 5d a3 85 d4 ee 5a`.
2. The device answers with its own magic bytes, `ff e4 31 b8 02 8b`, followed by `06 + v`. The host scans the raw stream for these bytes and discards everything before them.
3. `v` signals features. `v == 1` means the conch protocol below is on. From reading the code, current firmware sends `v == 2`, which leaves the conch off.
4. From here on, both directions are a stream of frames.

**Conch.** When it's on, the host may write only while it holds the conch. The host holds it at the start. After writing at most one `Message`, it writes `Conch` and waits. Any `Message` or `Conch` from the device gives the conch back.

## Messages

Host to devices: `CoordinatorSendMessage { target_destinations, message_body }`.

- `target_destinations` is `Destination::All` (0) or `Destination::Particular(set of DeviceId)` (1). A `DeviceId` is a 33-byte compressed public key.
- Each device acts on a message addressed to it, removes itself from the set, and forwards the message down the chain if anyone is left.
- `message_body` is a `WireCoordinatorSendBody`: `AnnounceAck` (2), `Cancel` (3), `Upgrade` (4), or `EncapsV0(bytes)` (5). Indices 0 and 1 are retired. The bytes of `EncapsV0` are a bincode `CoordinatorSendBody`. Everything other than `AnnounceAck`, `Cancel` and `Upgrade` is sent encapsulated, so old devices can skip messages they don't understand.

Devices to host: `DeviceSendMessage { from: DeviceId, body }`.

- `body` is a `WireDeviceSendBody`: `Debug` (1), `Announce { firmware_digest: [u8; 32] }` (2), `SetName` (3), `DisconnectDownstream` (4), `NeedName` (5), or `EncapsV0(bytes)` (7). Indices 0 and 6 are retired. Current firmware encapsulates everything, so the bytes of `EncapsV0` are a bincode `DeviceSendBody`.

## Session

1. After the handshake, each device in the chain sends `Announce { firmware_digest }`, then `SetName { name }` if it has a name or `NeedName` if not.
2. The host replies to each `Announce` with `AnnounceAck`, addressed to that device.
3. `DisconnectDownstream` from a device means every device after it in the chain has gone.
4. `Cancel`, sent to all, returns devices to their home screen.

## Messages each task uses

`Core(..)` is `CoordinatorSendBody::Core` going to the device and `DeviceSendBody::Core` coming back. The inner types are in `frostsnap_core::message`.

| Task | Host sends | Device replies |
|---|---|---|
| Name a device | `Naming(Preview(name))` | `SetName { name }` once the user confirms on the device |
| Key generation | `Core(KeyGen(Begin))`, then `CertifyPlease`, then `Check`, then `Finalize` | `Core(KeyGen(Response))`, then `Certify`, then `Ack` once the user confirms the check code on the device |
| Nonces | `Core(Signing(OpenNonceStreams))` | `Core(Signing(NonceResponse))`, exactly one per request, even when there is nothing new |
| Sign | `Core(Signing(RequestSign))` | `Core(Signing(SignatureShare))` once the user confirms the transaction on the device |
| Verify address | `Core(ScreenVerify(VerifyAddress { master_appkey, derivation_index }))` | nothing. The device shows receive address `index` on account 0. |
| Show backup | `Core(Restoration(DisplayBackup))` | `Misc(BackupRecorded)`. Older firmware sends `Misc(DisplayBackupConfrimed)`. |
| Check backup | `Core(Restoration(CheckBackup))` | `Misc(BackupChecked { access_structure_ref, share_index })` |
| Restore: what do you hold? | `Core(Restoration(RequestHeldShares))` | `Core(Restoration(HeldShares2(..)))`, with no prompt on the device. Each entry has a share image, and the key's name, threshold and purpose where known. |
| Restore: tie a share restored from a written backup to its key | `Core(Restoration(Consolidate(..)))` | `Core(Restoration(FinishedConsolidation { .. }))` once the user confirms |

The host side of key generation, nonce handling and signing is `frostsnap_core::coordinator::FrostCoordinator`. frost-hwi feeds it every `Core` reply and sends whatever it returns.
