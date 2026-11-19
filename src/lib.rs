//! A Bitcoin Core external signer for Frostsnap devices.
//!
//! The protocol logic is frostsnap_core's coordinator, linked unchanged. This crate moves its
//! messages over USB ([`link`]), keeps its state in a file ([`wallet`]), and maps Core's signer
//! commands onto it ([`flows`]).

pub mod devices;
pub mod flows;
pub mod link;
pub mod psbt;
pub mod wallet;
pub mod wire;
