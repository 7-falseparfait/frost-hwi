# frost-hwi

A Bitcoin Core external signer for Frostsnap devices. With it, Bitcoin Core (`-signer=frost-hwi`) can use Frostsnap devices to create a wallet, show addresses and send. It can also back up each device, and restore a wallet from the devices alone.

It is a single Rust program. The protocol logic is `frostsnap_core`'s coordinator, linked unchanged and pinned to an upstream commit. frost-hwi itself moves messages over USB, keeps the coordinator's state in a file, and speaks Core's signer command line.

## Status

Built, and not yet tried on real devices.

- **Tested in-process** against frostsnap_core's device code (`cargo test`): key generation, signing, signing one device at a time (across separate runs and with a walk between devices), restoring into an empty wallet one device at a time, and address display. A miniscript interpreter independently checks every signature.
- **Tested against Bitcoin Core 32.1 on regtest, without devices.** Core accepts the Taproot-only signer, creates the wallet, and gives out matching addresses. frost-hwi reads Core's real version 0 and version 2 PSBTs and gets as far as waiting for devices.
- **Not yet run with hardware:** the USB link, naming, and every flow on real devices. Backup and the restore of a device that was itself restored from a written backup aren't covered by the in-process tests either.

## Install

```
cargo install --path .
```

On Linux, let your user open the devices' serial ports (this is the rule the Frostsnap app installs):

```
echo 'SUBSYSTEM=="tty", SUBSYSTEMS=="usb", ATTRS{idVendor}=="303a", ATTRS{idProduct}=="1001", MODE="0666"' | sudo tee /etc/udev/rules.d/99-frostsnap.rules
sudo udevadm control --reload-rules
```

## Use

Create a key. Connect every device that will hold a share, then run:

```
frost-hwi --chain signet keygen --threshold 2 --name Family
```

It lists the devices and asks you to confirm. Any device without a name gets named first. Each device then shows a check code. **Confirm on each device only if every device shows the same code.** The devices are the check here; the code frost-hwi prints is only a convenience.

Start Bitcoin Core with `-signer=frost-hwi` and create the wallet:

```
bitcoin-cli -chain=signet createwallet "Family" true false "" false true true true
```

Core asks frost-hwi for the descriptors. Frostsnap keys only have Taproot addresses, so ask for those:

```
bitcoin-cli -chain=signet -rpcwallet=Family getnewaddress "" bech32m
```

Or start Core with `-addresstype=bech32m`. Core's default address type fails with "No bech32 addresses available".

- **Check an address:** `walletdisplayaddress <address>` shows it on a connected device. Only receive addresses can be shown, not change.
- **Send:** `send`, `sendall` or `bumpfee` as usual. Confirm the transaction on each device.
- **Back up:** `frost-hwi backup`. Each connected device shows its backup, then asks you to enter it back to check you wrote it down correctly.

### Signing one device at a time

The devices don't need to be connected together. The computer keeps the signing session, so you can carry it from device to device.

If every device has to sign (a 2-of-2, say), Core can do this alone. `send` signs with whichever devices are connected, then returns `"complete": false` and the PSBT. Connect the next device and run `walletprocesspsbt <psbt>`, repeating until it reports `"complete": true`, then `sendrawtransaction <hex>`.

If only some of the devices sign (a 2-of-3), frost-hwi has to know which ones before the first signs, because each signature depends on who else is signing. Core can't ask, so use frost-hwi directly:

```
bitcoin-cli -rpcwallet=Family walletcreatefundedpsbt '[]' '[{"<address>": 0.01}]'
frost-hwi sign <psbt>
```

It asks which devices will sign, then tells you which to plug in next. Stopping and running it again with the same PSBT carries on where it left off. It prints the signed PSBT; finish with `bitcoin-cli finalizepsbt <psbt>` and `sendrawtransaction <hex>`.

If enough devices are connected at once, `send` and `frost-hwi sign` just use them.

### Restoring

```
frost-hwi --chain signet restore
```

This rebuilds a key from the devices that hold it, for when the wallet folder is lost, or to take over a wallet made in the Frostsnap app. Connect as many devices as the key's threshold, together or one at a time. The devices report which key they hold without needing a confirmation, and nothing secret leaves them. The key only lists the devices that were connected during the restore, so run `restore` again with any other device connected to add it.

Core uses one signer at a time, and refuses when it finds more than one, as it does with ordinary hardware wallets. With one key in the wallet, frost-hwi always offers it. With several, it offers only the keys that have a device plugged in, so plug in a device of the wallet you want to use. A device that holds shares of two keys makes both qualify, and then Core refuses. frost-hwi's own commands take `--fingerprint` to pick a key.

## Files

The wallet lives in `$FROST_HWI_DIR`, or `~/.local/share/frost-hwi` (`$XDG_DATA_HOME`, or `%APPDATA%` on Windows):

- `coordinator.log`: the coordinator's state, as an append-only log of its changes.
- `device-names.json`: names devices last reported, so frost-hwi can ask for one that isn't connected.
- `encryption.key`: the key that encrypts the root public key inside the log. The app keeps this key in the phone's keystore. Here it's a file next to the log, so the log is only as private as this folder.

Anyone who can read the folder can find every address of every key in it. They can also ask a connected device to show its backup, though the device still asks its owner to confirm. They can't spend: every signature needs the devices.

## Limitations

- No genuine check. frost-hwi doesn't verify that a device is a real Frostsnap.
- No firmware version check. Backup checking needs firmware 0.3.0 or later.
- When Core is waiting and nothing happens for 5 minutes, for instance because someone declined on a device, frost-hwi gives back what it has. The devices send nothing when declined, so frost-hwi can't tell sooner.
- Signing needs one computer that every signing device is connected to at some point. Signing from several computers (passing a PSBT between people) is designed in DESIGN.md but not built.

See [PROTOCOL.md](PROTOCOL.md) for the USB protocol and [DESIGN.md](DESIGN.md) for how it fits together.

`ref/` holds throwaway reference clones of HWI and Bitcoin Core, and isn't part of the project.
