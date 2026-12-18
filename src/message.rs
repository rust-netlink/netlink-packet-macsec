// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ParseableParametrized,
};
use netlink_packet_generic::{GenlFamily, GenlHeader};

use crate::{MacSecAttribute, attribute::parse_attributes};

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
pub enum MacSecCmd {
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

impl From<u8> for MacSecCmd {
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

impl From<MacSecCmd> for u8 {
    fn from(value: MacSecCmd) -> Self {
        match value {
            MacSecCmd::GetTxSc => MACSEC_CMD_GET_TXSC,
            MacSecCmd::AddRxSc => MACSEC_CMD_ADD_RXSC,
            MacSecCmd::DeleteRxSc => MACSEC_CMD_DEL_RXSC,
            MacSecCmd::UpdateRxSc => MACSEC_CMD_UPD_RXSC,
            MacSecCmd::AddTxSa => MACSEC_CMD_ADD_TXSA,
            MacSecCmd::DeleteTxSa => MACSEC_CMD_DEL_TXSA,
            MacSecCmd::UpdateTxSa => MACSEC_CMD_UPD_TXSA,
            MacSecCmd::AddRxSa => MACSEC_CMD_ADD_RXSA,
            MacSecCmd::DeleteRxSa => MACSEC_CMD_DEL_RXSA,
            MacSecCmd::UpdateRxSa => MACSEC_CMD_UPD_RXSA,
            MacSecCmd::UpdateOffload => MACSEC_CMD_UPD_OFFLOAD,
            MacSecCmd::Other(value) => value,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MacSecMessage {
    pub cmd: MacSecCmd,
    pub attributes: Vec<MacSecAttribute>,
}

impl MacSecMessage {
    pub fn new(cmd: MacSecCmd) -> Self {
        Self::from_parts(cmd, Vec::new())
    }

    pub fn from_parts(
        cmd: MacSecCmd,
        attributes: Vec<MacSecAttribute>,
    ) -> Self {
        Self { cmd, attributes }
    }

    pub fn with_attributes(mut self, attributes: Vec<MacSecAttribute>) -> Self {
        self.attributes = attributes;
        self
    }
}

impl GenlFamily for MacSecMessage {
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

impl Emitable for MacSecMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.as_slice().emit_nested(out)
    }
}

impl ParseableParametrized<[u8], GenlHeader> for MacSecMessage {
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
