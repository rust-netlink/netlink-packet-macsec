// SPDX-License-Identifier: MIT

//! The `netlink-packet-macsec` crate is designed to parse and emit generic
//! netlink packets of the MACsec family. The goal of this crate is saving
//! crate users from reading the kernel netlink code.
//!
//! The MACsec generic netlink family is defined in
//! `include/uapi/linux/if_macsec.h` of the Linux kernel.
//!
//! ```no_run
//! use netlink_packet_macsec::{
//!     MacSecAttribute, MacSecCmd, MacSecMessage, MacSecSci,
//!     MacSecSecyAttribute,
//! };
//!
//! let sci = MacSecSci::new([0x0e, 0xd1, 0x49, 0x08, 0x27, 0x84], 1);
//! let message = MacSecMessage::new(MacSecCmd::GetTxSc).with_attributes(vec![
//!     MacSecAttribute::Secy(vec![MacSecSecyAttribute::Sci(sci)]),
//! ]);
//! ```

mod attribute;
mod message;
// Test data use hard-coded little-endian byte order, not big-endian.
#[cfg(not(target_endian = "big"))]
#[cfg(test)]
mod test;

pub use attribute::{
    MacSecAttribute, MacSecCipherId, MacSecKey, MacSecKeyId, MacSecOffload,
    MacSecOffloadAttribute, MacSecRxScAttribute, MacSecRxScStatsAttribute,
    MacSecSaAttribute, MacSecSaStatsAttribute, MacSecSalt, MacSecSci,
    MacSecSecyAttribute, MacSecSecyStatsAttribute, MacSecTxScStatsAttribute,
    MacSecValidate,
};
pub use message::{MacSecCmd, MacSecMessage};
