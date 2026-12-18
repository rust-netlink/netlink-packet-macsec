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
//!     MacsecAttribute, MacsecCmd, MacsecMessage, MacsecSci,
//!     MacsecSecyAttribute,
//! };
//!
//! let sci = MacsecSci::new([0x0e, 0xd1, 0x49, 0x08, 0x27, 0x84], 1);
//! let message = MacsecMessage::new(MacsecCmd::GetTxSc).with_attributes(vec![
//!     MacsecAttribute::Secy(vec![MacsecSecyAttribute::Sci(sci)]),
//! ]);
//! ```

mod attribute;
mod message;
// Test data use hard-coded little-endian byte order, not big-endian.
#[cfg(not(target_endian = "big"))]
#[cfg(test)]
mod test;

pub use attribute::{
    MacsecAttribute, MacsecCipherId, MacsecKey, MacsecKeyId, MacsecOffload,
    MacsecOffloadAttribute, MacsecRxScAttribute, MacsecRxScStatsAttribute,
    MacsecSaAttribute, MacsecSaStatsAttribute, MacsecSalt, MacsecSci,
    MacsecSecyAttribute, MacsecSecyStatsAttribute, MacsecTxScStatsAttribute,
    MacsecValidate,
};
pub use message::{MacsecCmd, MacsecMessage};
