//! Framing for the byte stream between this host and the first device on a USB port.
//!
//! Nothing here touches a port: bytes go in, frames come out, so it can be tested without
//! hardware. See PROTOCOL.md for the format.

use bincode::error::DecodeError;
use frostsnap_comms::{
    CoordinatorSendMessage, DeviceSupportedFeatures, Downstream, MagicBytes, ReceiveSerial,
    Upstream, BINCODE_CONFIG,
};

pub type DeviceFrame = ReceiveSerial<Downstream>;

/// Splits bytes read from a port into frames.
#[derive(Default)]
pub struct Decoder {
    buf: Vec<u8>,
    magic_progress: usize,
}

impl Decoder {
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Before the handshake: scans for the device's magic bytes, discarding everything up to and
    /// including them. A device may print boot noise before it starts speaking the protocol.
    pub fn find_magic_bytes(&mut self) -> Option<DeviceSupportedFeatures> {
        let mut consumed = 0;
        let (progress, found) = frostsnap_comms::make_progress_on_magic_bytes::<Downstream>(
            self.buf.iter().copied().inspect(|_| consumed += 1),
            self.magic_progress,
        );
        self.buf.drain(..consumed);
        self.magic_progress = progress;
        found.map(DeviceSupportedFeatures::from_version)
    }

    /// The next complete frame, or `None` until more bytes arrive. An error means the stream is
    /// out of sync and the port should be dropped.
    pub fn next_frame(&mut self) -> Result<Option<DeviceFrame>, DecodeError> {
        if self.buf.is_empty() {
            return Ok(None);
        }
        match bincode::decode_from_slice::<DeviceFrame, _>(&self.buf, BINCODE_CONFIG) {
            Ok((frame, len)) => {
                self.buf.drain(..len);
                Ok(Some(frame))
            }
            Err(DecodeError::UnexpectedEnd { .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

pub fn magic_bytes() -> Vec<u8> {
    encode(ReceiveSerial::<Upstream>::MagicBytes(MagicBytes::default()))
}

pub fn conch() -> Vec<u8> {
    encode(ReceiveSerial::<Upstream>::Conch)
}

pub fn message(message: CoordinatorSendMessage) -> Vec<u8> {
    encode(ReceiveSerial::<Upstream>::Message(message.into()))
}

fn encode(frame: ReceiveSerial<Upstream>) -> Vec<u8> {
    bincode::encode_to_vec(frame, BINCODE_CONFIG).expect("encoding to a vec cannot fail")
}

#[cfg(test)]
mod test {
    use super::*;
    use frostsnap_comms::{DeviceSendBody, DeviceSendMessage, Sha256Digest, WireDeviceSendBody};
    use frostsnap_core::DeviceId;

    fn device_frame(body: DeviceSendBody) -> Vec<u8> {
        let message: DeviceSendMessage<WireDeviceSendBody> = DeviceSendMessage {
            from: DeviceId([2; 33]),
            body,
        }
        .into();
        bincode::encode_to_vec(
            ReceiveSerial::<Downstream>::Message(message),
            BINCODE_CONFIG,
        )
        .unwrap()
    }

    fn device_magic_bytes() -> Vec<u8> {
        bincode::encode_to_vec(
            ReceiveSerial::<Downstream>::MagicBytes(MagicBytes::default()),
            BINCODE_CONFIG,
        )
        .unwrap()
    }

    #[test]
    fn magic_bytes_found_after_noise_in_pieces() {
        let mut decoder = Decoder::default();
        let mut bytes = b"boot noise".to_vec();
        bytes.extend(device_magic_bytes());
        let (a, b) = bytes.split_at(bytes.len() - 3);
        decoder.push(a);
        assert_eq!(decoder.find_magic_bytes(), None);
        decoder.push(b);
        assert!(decoder.find_magic_bytes().is_some());
        assert_eq!(decoder.next_frame().unwrap().map(|_| ()), None);
    }

    #[test]
    fn frames_split_across_reads() {
        let announce = DeviceSendBody::Announce {
            firmware_digest: Sha256Digest([7; 32]),
        };
        let mut bytes = device_frame(announce);
        bytes.extend(device_frame(DeviceSendBody::NeedName));

        let mut decoder = Decoder::default();
        let mut frames = vec![];
        for byte in bytes {
            decoder.push(&[byte]);
            while let Some(frame) = decoder.next_frame().unwrap() {
                frames.push(frame);
            }
        }

        let bodies: Vec<_> = frames
            .into_iter()
            .map(|frame| match frame {
                ReceiveSerial::Message(m) => m.body.decode().unwrap(),
                _ => panic!("expected a message"),
            })
            .collect();
        assert!(matches!(
            bodies[..],
            [
                DeviceSendBody::Announce {
                    firmware_digest: Sha256Digest([7, ..])
                },
                DeviceSendBody::NeedName
            ]
        ));
    }
}
