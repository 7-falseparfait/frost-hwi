use frostsnap_comms::{CoordinatorSendMessage, DeviceSendBody};
use frostsnap_core::DeviceId;
use std::collections::BTreeMap;
use std::time::Duration;

/// What the flows need from a set of connected devices. [`crate::link::Link`] implements it over
/// USB; the tests implement it with in-process devices.
pub trait Devices {
    fn send(&mut self, message: CoordinatorSendMessage);

    /// Waits up to `timeout` for something to happen.
    fn next_event(&mut self, timeout: Duration) -> anyhow::Result<Option<Event>>;

    /// Devices that have finished the handshake, with their names. `None` means the device has
    /// never been named.
    fn connected(&self) -> BTreeMap<DeviceId, Option<String>>;

    /// Blocks until everything sent so far has been written out.
    fn flush(&mut self) -> anyhow::Result<()>;
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // short-lived, one at a time
pub enum Event {
    /// A device connected, disconnected or got a name. Look at [`Devices::connected`].
    Changed,
    Message {
        from: DeviceId,
        body: DeviceSendBody,
    },
}

/// Set by the Ctrl-C handler. Waits for devices notice it and stop with an error, so the caller
/// can tell the devices to cancel before exiting.
pub static INTERRUPTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
