// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ParseableParametrized,
};
use netlink_packet_generic::{GenlFamily, GenlHeader};

use crate::{MacsecAttribute, attribute::parse_attributes};

const MACSEC_GENL_NAME: &str = "macsec";
const MACSEC_GENL_VERSION: u8 = 1;

const MACSEC_CMD_GET_TXSC: u8 = 0;
const MACSEC_CMD_ADD_RXSC: u8 = 1;
const MACSEC_CMD_DEL_RXSC: u8 = 2;
const MACSEC_CMD_UPD_RXSC: u8 = 3;
const MACSEC_CMD_ADD_TXSA: u8 = 4;
const MACSEC_CMD_DEL_TXSA: u8 = 5;
const MACSEC_CMD_UPD_TXSA: u8 = 6;
const MACSEC_CMD_ADD_RXSA: u8 = 7;
const MACSEC_CMD_DEL_RXSA: u8 = 8;
const MACSEC_CMD_UPD_RXSA: u8 = 9;
const MACSEC_CMD_UPD_OFFLOAD: u8 = 10;

/// Commands of the MACsec generic netlink family, see
/// `enum macsec_nl_commands` of the kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum MacsecCmd {
    #[default]
    GetTxSc,
    AddRxSc,
    DeleteRxSc,
    UpdateRxSc,
    AddTxSa,
    DeleteTxSa,
    UpdateTxSa,
    AddRxSa,
    DeleteRxSa,
    UpdateRxSa,
    UpdateOffload,
    Other(u8),
}

impl From<u8> for MacsecCmd {
    fn from(value: u8) -> Self {
        match value {
            MACSEC_CMD_GET_TXSC => Self::GetTxSc,
            MACSEC_CMD_ADD_RXSC => Self::AddRxSc,
            MACSEC_CMD_DEL_RXSC => Self::DeleteRxSc,
            MACSEC_CMD_UPD_RXSC => Self::UpdateRxSc,
            MACSEC_CMD_ADD_TXSA => Self::AddTxSa,
            MACSEC_CMD_DEL_TXSA => Self::DeleteTxSa,
            MACSEC_CMD_UPD_TXSA => Self::UpdateTxSa,
            MACSEC_CMD_ADD_RXSA => Self::AddRxSa,
            MACSEC_CMD_DEL_RXSA => Self::DeleteRxSa,
            MACSEC_CMD_UPD_RXSA => Self::UpdateRxSa,
            MACSEC_CMD_UPD_OFFLOAD => Self::UpdateOffload,
            value => Self::Other(value),
        }
    }
}

impl From<MacsecCmd> for u8 {
    fn from(value: MacsecCmd) -> Self {
        match value {
            MacsecCmd::GetTxSc => MACSEC_CMD_GET_TXSC,
            MacsecCmd::AddRxSc => MACSEC_CMD_ADD_RXSC,
            MacsecCmd::DeleteRxSc => MACSEC_CMD_DEL_RXSC,
            MacsecCmd::UpdateRxSc => MACSEC_CMD_UPD_RXSC,
            MacsecCmd::AddTxSa => MACSEC_CMD_ADD_TXSA,
            MacsecCmd::DeleteTxSa => MACSEC_CMD_DEL_TXSA,
            MacsecCmd::UpdateTxSa => MACSEC_CMD_UPD_TXSA,
            MacsecCmd::AddRxSa => MACSEC_CMD_ADD_RXSA,
            MacsecCmd::DeleteRxSa => MACSEC_CMD_DEL_RXSA,
            MacsecCmd::UpdateRxSa => MACSEC_CMD_UPD_RXSA,
            MacsecCmd::UpdateOffload => MACSEC_CMD_UPD_OFFLOAD,
            MacsecCmd::Other(value) => value,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MacsecMessage {
    pub cmd: MacsecCmd,
    pub attributes: Vec<MacsecAttribute>,
}

impl MacsecMessage {
    pub fn new(cmd: MacsecCmd) -> Self {
        Self::from_parts(cmd, Vec::new())
    }

    pub fn from_parts(
        cmd: MacsecCmd,
        attributes: Vec<MacsecAttribute>,
    ) -> Self {
        Self { cmd, attributes }
    }

    pub fn with_attributes(mut self, attributes: Vec<MacsecAttribute>) -> Self {
        self.attributes = attributes;
        self
    }
}

impl GenlFamily for MacsecMessage {
    fn family_name() -> &'static str {
        MACSEC_GENL_NAME
    }

    fn outbound_version() -> u8 {
        MACSEC_GENL_VERSION
    }

    fn command(&self) -> u8 {
        self.cmd.into()
    }
}

impl Emitable for MacsecMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.as_slice().emit_nested(out)
    }
}

impl ParseableParametrized<[u8], GenlHeader> for MacsecMessage {
    fn parse_with_param(
        buf: &[u8],
        header: GenlHeader,
    ) -> Result<Self, DecodeError> {
        Ok(Self {
            cmd: header.cmd.into(),
            attributes: parse_attributes(buf)?,
        })
    }
}
