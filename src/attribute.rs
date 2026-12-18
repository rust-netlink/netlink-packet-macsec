// SPDX-License-Identifier: MIT

use std::fmt;

use netlink_packet_core::{
    DecodeError, DecodeErrorKind, DefaultNla, EmitWriter, Emitable,
    EncodeError, ErrorContext, Nla, NlaBuffer, NlasIterator, Parseable,
    append_bytes, append_u32, append_u32_be, append_u64, append_u64_be,
    parse_u8, parse_u32, parse_u32_be, parse_u64, parse_u64_be,
};
use zeroize::Zeroize;

/// An attribute set of the MACsec generic netlink family.
pub(crate) trait AttributeSet: for<'a> Parseable<NlaBuffer<'a>> {
    /// The `*_PAD` attribute the kernel inserts through
    /// `nla_put_u64_64bit()` to 8-byte align 64-bit attributes of this set.
    const PAD: Option<u16>;
}

pub(crate) fn parse_attributes<T>(buf: &[u8]) -> Result<Vec<T>, DecodeError>
where
    T: AttributeSet,
{
    let mut attributes = Vec::new();
    for nla in NlasIterator::new(buf)? {
        // PAD attributes are wire framing, not message data.
        if T::PAD == Some(nla.kind_bare()) {
            continue;
        }
        attributes.push(
            T::parse(&nla)
                .context("failed to parse macsec netlink attributes")?,
        );
    }
    Ok(attributes)
}

fn parse_bool(payload: &[u8]) -> Result<bool, DecodeError> {
    match parse_u8(payload)? {
        0 => Ok(false),
        1 => Ok(true),
        value => Err(DecodeError::new(
            DecodeErrorKind::InvalidValue,
            format!("expected 0 or 1, got {value}"),
        )),
    }
}

const MACSEC_CIPHER_ID_GCM_AES_128: u64 = 0x0080C20001000001;
const MACSEC_CIPHER_ID_GCM_AES_256: u64 = 0x0080C20001000002;
const MACSEC_CIPHER_ID_GCM_AES_XPN_128: u64 = 0x0080C20001000003;
const MACSEC_CIPHER_ID_GCM_AES_XPN_256: u64 = 0x0080C20001000004;

const MACSEC_VALIDATE_DISABLED: u8 = 0;
const MACSEC_VALIDATE_CHECK: u8 = 1;
const MACSEC_VALIDATE_STRICT: u8 = 2;

const MACSEC_OFFLOAD_OFF: u8 = 0;
const MACSEC_OFFLOAD_PHY: u8 = 1;
const MACSEC_OFFLOAD_MAC: u8 = 2;

/// Cipher suite of a MACsec secure channel, see `enum macsec_cipher_id` of
/// the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MacSecCipherId {
    GcmAes128,
    GcmAes256,
    GcmAesXpn128,
    GcmAesXpn256,
    Other(u64),
}

impl From<u64> for MacSecCipherId {
    fn from(value: u64) -> Self {
        match value {
            MACSEC_CIPHER_ID_GCM_AES_128 => Self::GcmAes128,
            MACSEC_CIPHER_ID_GCM_AES_256 => Self::GcmAes256,
            MACSEC_CIPHER_ID_GCM_AES_XPN_128 => Self::GcmAesXpn128,
            MACSEC_CIPHER_ID_GCM_AES_XPN_256 => Self::GcmAesXpn256,
            value => Self::Other(value),
        }
    }
}

impl From<MacSecCipherId> for u64 {
    fn from(value: MacSecCipherId) -> Self {
        match value {
            MacSecCipherId::GcmAes128 => MACSEC_CIPHER_ID_GCM_AES_128,
            MacSecCipherId::GcmAes256 => MACSEC_CIPHER_ID_GCM_AES_256,
            MacSecCipherId::GcmAesXpn128 => MACSEC_CIPHER_ID_GCM_AES_XPN_128,
            MacSecCipherId::GcmAesXpn256 => MACSEC_CIPHER_ID_GCM_AES_XPN_256,
            MacSecCipherId::Other(value) => value,
        }
    }
}

/// Validation mode of a MACsec secure channel, see
/// `enum macsec_validation_type` of the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MacSecValidate {
    Disabled,
    Check,
    Strict,
    Other(u8),
}

impl From<u8> for MacSecValidate {
    fn from(value: u8) -> Self {
        match value {
            MACSEC_VALIDATE_DISABLED => Self::Disabled,
            MACSEC_VALIDATE_CHECK => Self::Check,
            MACSEC_VALIDATE_STRICT => Self::Strict,
            value => Self::Other(value),
        }
    }
}

impl From<MacSecValidate> for u8 {
    fn from(value: MacSecValidate) -> Self {
        match value {
            MacSecValidate::Disabled => MACSEC_VALIDATE_DISABLED,
            MacSecValidate::Check => MACSEC_VALIDATE_CHECK,
            MacSecValidate::Strict => MACSEC_VALIDATE_STRICT,
            MacSecValidate::Other(value) => value,
        }
    }
}

/// Offload mode of a MACsec secure channel, see `enum macsec_offload` of the
/// kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MacSecOffload {
    Off,
    Phy,
    Mac,
    Other(u8),
}

impl From<u8> for MacSecOffload {
    fn from(value: u8) -> Self {
        match value {
            MACSEC_OFFLOAD_OFF => Self::Off,
            MACSEC_OFFLOAD_PHY => Self::Phy,
            MACSEC_OFFLOAD_MAC => Self::Mac,
            value => Self::Other(value),
        }
    }
}

impl From<MacSecOffload> for u8 {
    fn from(value: MacSecOffload) -> Self {
        match value {
            MacSecOffload::Off => MACSEC_OFFLOAD_OFF,
            MacSecOffload::Phy => MACSEC_OFFLOAD_PHY,
            MacSecOffload::Mac => MACSEC_OFFLOAD_MAC,
            MacSecOffload::Other(value) => value,
        }
    }
}

const MACSEC_ATTR_IFINDEX: u16 = 1;
const MACSEC_ATTR_RXSC_CONFIG: u16 = 2;
const MACSEC_ATTR_SA_CONFIG: u16 = 3;
const MACSEC_ATTR_SECY: u16 = 4;
const MACSEC_ATTR_TXSA_LIST: u16 = 5;
const MACSEC_ATTR_RXSC_LIST: u16 = 6;
const MACSEC_ATTR_TXSC_STATS: u16 = 7;
const MACSEC_ATTR_SECY_STATS: u16 = 8;
const MACSEC_ATTR_OFFLOAD: u16 = 9;

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MacSecAttribute {
    IfIndex(u32),
    RxScConfig(Vec<MacSecRxScAttribute>),
    SaConfig(Vec<MacSecSaAttribute>),
    Secy(Vec<MacSecSecyAttribute>),
    /// The TX SAs of the TX SC, one attribute list per SA.
    TxSaList(Vec<Vec<MacSecSaAttribute>>),
    /// The RX SCs, one attribute list per RX SC.
    RxScList(Vec<Vec<MacSecRxScAttribute>>),
    TxScStats(Vec<MacSecTxScStatsAttribute>),
    SecyStats(Vec<MacSecSecyStatsAttribute>),
    Offload(Vec<MacSecOffloadAttribute>),
    Other(DefaultNla),
}

impl Nla for MacSecAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::IfIndex(_) => MACSEC_ATTR_IFINDEX,
            Self::RxScConfig(_) => MACSEC_ATTR_RXSC_CONFIG,
            Self::SaConfig(_) => MACSEC_ATTR_SA_CONFIG,
            Self::Secy(_) => MACSEC_ATTR_SECY,
            Self::TxSaList(_) => MACSEC_ATTR_TXSA_LIST,
            Self::RxScList(_) => MACSEC_ATTR_RXSC_LIST,
            Self::TxScStats(_) => MACSEC_ATTR_TXSC_STATS,
            Self::SecyStats(_) => MACSEC_ATTR_SECY_STATS,
            Self::Offload(_) => MACSEC_ATTR_OFFLOAD,
            Self::Other(nla) => nla.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::IfIndex(value) => append_u32(out, *value),
            Self::RxScConfig(attrs) => attrs.as_slice().emit_nested(out)?,
            Self::SaConfig(attrs) => attrs.as_slice().emit_nested(out)?,
            Self::Secy(attrs) => attrs.as_slice().emit_nested(out)?,
            Self::TxSaList(list) => MacSecNlaList(list).emit_nested(out)?,
            Self::RxScList(list) => MacSecNlaList(list).emit_nested(out)?,
            Self::TxScStats(attrs) => attrs.as_slice().emit_nested(out)?,
            Self::SecyStats(attrs) => attrs.as_slice().emit_nested(out)?,
            Self::Offload(attrs) => attrs.as_slice().emit_nested(out)?,
            Self::Other(nla) => return nla.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for MacSecAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            MACSEC_ATTR_IFINDEX => Self::IfIndex(
                parse_u32(payload).context("invalid MACSEC_ATTR_IFINDEX")?,
            ),
            MACSEC_ATTR_RXSC_CONFIG => {
                Self::RxScConfig(parse_attributes(payload)?)
            }
            MACSEC_ATTR_SA_CONFIG => Self::SaConfig(parse_attributes(payload)?),
            MACSEC_ATTR_SECY => Self::Secy(parse_attributes(payload)?),
            MACSEC_ATTR_TXSA_LIST => Self::TxSaList(parse_nla_list(payload)?),
            MACSEC_ATTR_RXSC_LIST => Self::RxScList(parse_nla_list(payload)?),
            MACSEC_ATTR_TXSC_STATS => {
                Self::TxScStats(parse_attributes(payload)?)
            }
            MACSEC_ATTR_SECY_STATS => {
                Self::SecyStats(parse_attributes(payload)?)
            }
            MACSEC_ATTR_OFFLOAD => Self::Offload(parse_attributes(payload)?),
            kind => Self::Other(
                DefaultNla::parse(buf)
                    .context(format!("unknown MACSEC NLA type {kind}"))?,
            ),
        })
    }
}

impl AttributeSet for MacSecAttribute {
    const PAD: Option<u16> = None;
}

// The elements of `MACSEC_ATTR_TXSA_LIST`, `MACSEC_ATTR_RXSC_LIST` and
// `MACSEC_RXSC_ATTR_SA_LIST` are nested attribute lists using their position
// in the list, starting from 1, as attribute kind. The public API exposes
// these lists as vectors of attribute lists, and we use this struct for
// serialization.
struct MacSecNlaList<'a, T>(&'a [Vec<T>]);

struct MacSecNlaListEntry<'a, T> {
    index: u16,
    attributes: &'a [T],
}

impl<T: Nla> Nla for MacSecNlaListEntry<'_, T> {
    fn kind(&self) -> u16 {
        self.index
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.emit_nested(out)
    }
}

impl<T: Nla> Emitable for MacSecNlaList<'_, T> {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        for (i, attributes) in self.0.iter().enumerate() {
            let index = u16::try_from(i + 1).map_err(|_| {
                EncodeError::too_large("too many MACsec nested list entries")
            })?;
            MacSecNlaListEntry {
                index,
                attributes: attributes.as_slice(),
            }
            .emit_nested(out)?;
        }
        Ok(())
    }
}

fn parse_nla_list<T>(payload: &[u8]) -> Result<Vec<Vec<T>>, DecodeError>
where
    T: AttributeSet,
{
    let mut list = Vec::new();
    for nla in NlasIterator::new(payload)? {
        list.push(parse_attributes(nla.value())?);
    }
    Ok(list)
}

/// A MACsec secure channel identifier (SCI).
///
/// An SCI is made of the MAC address of the system transmitting on the
/// secure channel and of a port number. On the wire, it is the MAC address
/// followed by the port number in network byte order, on every host.
///
/// It converts from and to `u64` in network byte order, the form printed by
/// `ip macsec show`:
///
/// ```
/// use netlink_packet_macsec::MacSecSci;
///
/// let sci = MacSecSci::new([0x0e, 0xd1, 0x49, 0x08, 0x27, 0x84], 1);
/// assert_eq!(u64::from(sci), 0x0ed1490827840001);
/// assert_eq!(MacSecSci::from(0x0ed1490827840001), sci);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub struct MacSecSci {
    /// The MAC address of the system transmitting on the secure channel.
    pub address: [u8; 6],
    /// The port number of the secure channel.
    pub port: u16,
}

impl MacSecSci {
    /// Create an SCI from a MAC address and a port number.
    pub const fn new(address: [u8; 6], port: u16) -> Self {
        Self { address, port }
    }
}

impl From<u64> for MacSecSci {
    fn from(sci: u64) -> Self {
        let [a0, a1, a2, a3, a4, a5, p0, p1] = sci.to_be_bytes();
        Self::new([a0, a1, a2, a3, a4, a5], u16::from_be_bytes([p0, p1]))
    }
}

impl From<MacSecSci> for u64 {
    fn from(sci: MacSecSci) -> Self {
        let [a0, a1, a2, a3, a4, a5] = sci.address;
        let [p0, p1] = sci.port.to_be_bytes();
        u64::from_be_bytes([a0, a1, a2, a3, a4, a5, p0, p1])
    }
}

const MACSEC_SECY_ATTR_SCI: u16 = 1;
const MACSEC_SECY_ATTR_ENCODING_SA: u16 = 2;
const MACSEC_SECY_ATTR_WINDOW: u16 = 3;
const MACSEC_SECY_ATTR_CIPHER_SUITE: u16 = 4;
const MACSEC_SECY_ATTR_ICV_LEN: u16 = 5;
const MACSEC_SECY_ATTR_PROTECT: u16 = 6;
const MACSEC_SECY_ATTR_REPLAY: u16 = 7;
const MACSEC_SECY_ATTR_OPER: u16 = 8;
const MACSEC_SECY_ATTR_VALIDATE: u16 = 9;
const MACSEC_SECY_ATTR_ENCRYPT: u16 = 10;
const MACSEC_SECY_ATTR_INC_SCI: u16 = 11;
const MACSEC_SECY_ATTR_ES: u16 = 12;
const MACSEC_SECY_ATTR_SCB: u16 = 13;
const MACSEC_SECY_ATTR_PAD: u16 = 14;

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MacSecSecyAttribute {
    Sci(MacSecSci),
    EncodingSa(u8),
    Window(u32),
    CipherSuite(MacSecCipherId),
    IcvLen(u8),
    Protect(bool),
    ReplayProtect(bool),
    Oper(bool),
    Validate(MacSecValidate),
    Encrypt(bool),
    IncSci(bool),
    Es(bool),
    Scb(bool),
    Other(DefaultNla),
}

impl Nla for MacSecSecyAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Sci(_) => MACSEC_SECY_ATTR_SCI,
            Self::EncodingSa(_) => MACSEC_SECY_ATTR_ENCODING_SA,
            Self::Window(_) => MACSEC_SECY_ATTR_WINDOW,
            Self::CipherSuite(_) => MACSEC_SECY_ATTR_CIPHER_SUITE,
            Self::IcvLen(_) => MACSEC_SECY_ATTR_ICV_LEN,
            Self::Protect(_) => MACSEC_SECY_ATTR_PROTECT,
            Self::ReplayProtect(_) => MACSEC_SECY_ATTR_REPLAY,
            Self::Oper(_) => MACSEC_SECY_ATTR_OPER,
            Self::Validate(_) => MACSEC_SECY_ATTR_VALIDATE,
            Self::Encrypt(_) => MACSEC_SECY_ATTR_ENCRYPT,
            Self::IncSci(_) => MACSEC_SECY_ATTR_INC_SCI,
            Self::Es(_) => MACSEC_SECY_ATTR_ES,
            Self::Scb(_) => MACSEC_SECY_ATTR_SCB,
            Self::Other(nla) => nla.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Sci(value) => append_u64_be(out, u64::from(*value)),
            Self::EncodingSa(value) | Self::IcvLen(value) => out.push(*value),
            Self::Protect(value)
            | Self::ReplayProtect(value)
            | Self::Oper(value)
            | Self::Encrypt(value)
            | Self::IncSci(value)
            | Self::Es(value)
            | Self::Scb(value) => out.push(u8::from(*value)),
            Self::Window(value) => append_u32(out, *value),
            Self::CipherSuite(value) => append_u64(out, (*value).into()),
            Self::Validate(value) => out.push((*value).into()),
            Self::Other(nla) => return nla.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for MacSecSecyAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            MACSEC_SECY_ATTR_SCI => Self::Sci(
                parse_u64_be(payload)
                    .context("invalid MACSEC_SECY_ATTR_SCI")?
                    .into(),
            ),
            MACSEC_SECY_ATTR_ENCODING_SA => Self::EncodingSa(
                parse_u8(payload)
                    .context("invalid MACSEC_SECY_ATTR_ENCODING_SA")?,
            ),
            MACSEC_SECY_ATTR_WINDOW => Self::Window(
                parse_u32(payload)
                    .context("invalid MACSEC_SECY_ATTR_WINDOW")?,
            ),
            MACSEC_SECY_ATTR_CIPHER_SUITE => Self::CipherSuite(
                parse_u64(payload)
                    .context("invalid MACSEC_SECY_ATTR_CIPHER_SUITE")?
                    .into(),
            ),
            MACSEC_SECY_ATTR_ICV_LEN => Self::IcvLen(
                parse_u8(payload)
                    .context("invalid MACSEC_SECY_ATTR_ICV_LEN")?,
            ),
            MACSEC_SECY_ATTR_PROTECT => Self::Protect(
                parse_bool(payload)
                    .context("invalid MACSEC_SECY_ATTR_PROTECT")?,
            ),
            MACSEC_SECY_ATTR_REPLAY => Self::ReplayProtect(
                parse_bool(payload)
                    .context("invalid MACSEC_SECY_ATTR_REPLAY")?,
            ),
            MACSEC_SECY_ATTR_OPER => Self::Oper(
                parse_bool(payload).context("invalid MACSEC_SECY_ATTR_OPER")?,
            ),
            MACSEC_SECY_ATTR_VALIDATE => Self::Validate(
                parse_u8(payload)
                    .context("invalid MACSEC_SECY_ATTR_VALIDATE")?
                    .into(),
            ),
            MACSEC_SECY_ATTR_ENCRYPT => Self::Encrypt(
                parse_bool(payload)
                    .context("invalid MACSEC_SECY_ATTR_ENCRYPT")?,
            ),
            MACSEC_SECY_ATTR_INC_SCI => Self::IncSci(
                parse_bool(payload)
                    .context("invalid MACSEC_SECY_ATTR_INC_SCI")?,
            ),
            MACSEC_SECY_ATTR_ES => Self::Es(
                parse_bool(payload).context("invalid MACSEC_SECY_ATTR_ES")?,
            ),
            MACSEC_SECY_ATTR_SCB => Self::Scb(
                parse_bool(payload).context("invalid MACSEC_SECY_ATTR_SCB")?,
            ),
            kind => Self::Other(
                DefaultNla::parse(buf)
                    .context(format!("unknown MACSEC SECY NLA type {kind}"))?,
            ),
        })
    }
}

impl AttributeSet for MacSecSecyAttribute {
    const PAD: Option<u16> = Some(MACSEC_SECY_ATTR_PAD);
}

const MACSEC_RXSC_ATTR_SCI: u16 = 1;
const MACSEC_RXSC_ATTR_ACTIVE: u16 = 2;
const MACSEC_RXSC_ATTR_SA_LIST: u16 = 3;
const MACSEC_RXSC_ATTR_STATS: u16 = 4;
const MACSEC_RXSC_ATTR_PAD: u16 = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MacSecRxScAttribute {
    Sci(MacSecSci),
    Active(bool),
    /// The RX SAs of the RX SC, one attribute list per SA.
    SaList(Vec<Vec<MacSecSaAttribute>>),
    Stats(Vec<MacSecRxScStatsAttribute>),
    Other(DefaultNla),
}

impl Nla for MacSecRxScAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Sci(_) => MACSEC_RXSC_ATTR_SCI,
            Self::Active(_) => MACSEC_RXSC_ATTR_ACTIVE,
            Self::SaList(_) => MACSEC_RXSC_ATTR_SA_LIST,
            Self::Stats(_) => MACSEC_RXSC_ATTR_STATS,
            Self::Other(nla) => nla.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Sci(value) => append_u64_be(out, u64::from(*value)),
            Self::Active(value) => out.push(u8::from(*value)),
            Self::SaList(list) => MacSecNlaList(list).emit_nested(out)?,
            Self::Stats(attrs) => attrs.as_slice().emit_nested(out)?,
            Self::Other(nla) => return nla.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for MacSecRxScAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            MACSEC_RXSC_ATTR_SCI => Self::Sci(
                parse_u64_be(payload)
                    .context("invalid MACSEC_RXSC_ATTR_SCI")?
                    .into(),
            ),
            MACSEC_RXSC_ATTR_ACTIVE => Self::Active(
                parse_bool(payload)
                    .context("invalid MACSEC_RXSC_ATTR_ACTIVE")?,
            ),
            MACSEC_RXSC_ATTR_SA_LIST => Self::SaList(parse_nla_list(payload)?),
            MACSEC_RXSC_ATTR_STATS => Self::Stats(parse_attributes(payload)?),
            kind => Self::Other(
                DefaultNla::parse(buf)
                    .context(format!("unknown MACSEC RXSC NLA type {kind}"))?,
            ),
        })
    }
}

impl AttributeSet for MacSecRxScAttribute {
    const PAD: Option<u16> = Some(MACSEC_RXSC_ATTR_PAD);
}

const MACSEC_SA_ATTR_AN: u16 = 1;
const MACSEC_SA_ATTR_ACTIVE: u16 = 2;
const MACSEC_SA_ATTR_PN: u16 = 3;
const MACSEC_SA_ATTR_KEY: u16 = 4;
const MACSEC_SA_ATTR_KEYID: u16 = 5;
const MACSEC_SA_ATTR_STATS: u16 = 6;
const MACSEC_SA_ATTR_PAD: u16 = 7;
const MACSEC_SA_ATTR_SSCI: u16 = 8;
const MACSEC_SA_ATTR_SALT: u16 = 9;

const MACSEC_KEYID_LEN: usize = 16;
const MACSEC_SALT_LEN: usize = 12;

/// A 128-bit MACsec key identifier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MacSecKeyId([u8; MACSEC_KEYID_LEN]);

impl MacSecKeyId {
    /// The length of a MACsec key identifier.
    pub const LEN: usize = MACSEC_KEYID_LEN;

    /// Create a key identifier from its wire representation.
    pub const fn new(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// Return the key identifier bytes.
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl From<[u8; MacSecKeyId::LEN]> for MacSecKeyId {
    fn from(bytes: [u8; Self::LEN]) -> Self {
        Self::new(bytes)
    }
}

impl TryFrom<&[u8]> for MacSecKeyId {
    type Error = DecodeError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let bytes = bytes
            .try_into()
            .map_err(|_| DecodeError::invalid_number(Self::LEN, bytes.len()))?;
        Ok(Self(bytes))
    }
}

/// The 96-bit salt used by an XPN MACsec secure association.
///
/// The salt is wiped from memory when dropped. Copies made elsewhere, like
/// the array it was created from or the netlink buffers it was parsed from
/// or emitted to, are not wiped.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct MacSecSalt([u8; MACSEC_SALT_LEN]);

impl MacSecSalt {
    /// The length of a MACsec XPN salt.
    pub const LEN: usize = MACSEC_SALT_LEN;

    /// Create a salt from its wire representation.
    pub const fn new(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// Return the salt bytes.
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl From<[u8; MacSecSalt::LEN]> for MacSecSalt {
    fn from(bytes: [u8; Self::LEN]) -> Self {
        Self::new(bytes)
    }
}

impl TryFrom<&[u8]> for MacSecSalt {
    type Error = DecodeError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let bytes = bytes
            .try_into()
            .map_err(|_| DecodeError::invalid_number(Self::LEN, bytes.len()))?;
        Ok(Self(bytes))
    }
}

impl fmt::Debug for MacSecSalt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacSecSalt([REDACTED])")
    }
}

impl Drop for MacSecSalt {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The secret key of a MACsec secure association.
///
/// The kernel requires it to be as long as the key of the cipher suite of
/// the SecY: 16 bytes for GCM-AES-128 and GCM-AES-XPN-128, 32 bytes for
/// GCM-AES-256 and GCM-AES-XPN-256. The `Debug` output does not include the
/// key.
///
/// The key is wiped from memory when dropped. Copies made elsewhere, like
/// the netlink buffers it was parsed from or emitted to, are not wiped.
#[derive(Clone, PartialEq, Eq)]
pub struct MacSecKey(Vec<u8>);

impl MacSecKey {
    /// Create a key from its wire representation.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Return the key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for MacSecKey {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

impl fmt::Debug for MacSecKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacSecKey([REDACTED])")
    }
}

impl Drop for MacSecKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MacSecSaAttribute {
    An(u8),
    Active(bool),
    Pn32(u32),
    Pn64(u64),
    Key(MacSecKey),
    KeyId(MacSecKeyId),
    Stats(Vec<MacSecSaStatsAttribute>),
    Ssci(u32),
    Salt(MacSecSalt),
    Other(DefaultNla),
}

impl Nla for MacSecSaAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::An(_) => MACSEC_SA_ATTR_AN,
            Self::Active(_) => MACSEC_SA_ATTR_ACTIVE,
            Self::Pn32(_) | Self::Pn64(_) => MACSEC_SA_ATTR_PN,
            Self::Key(_) => MACSEC_SA_ATTR_KEY,
            Self::KeyId(_) => MACSEC_SA_ATTR_KEYID,
            Self::Stats(_) => MACSEC_SA_ATTR_STATS,
            Self::Ssci(_) => MACSEC_SA_ATTR_SSCI,
            Self::Salt(_) => MACSEC_SA_ATTR_SALT,
            Self::Other(nla) => nla.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::An(value) => out.push(*value),
            Self::Active(value) => out.push(u8::from(*value)),
            Self::Pn32(value) => append_u32(out, *value),
            Self::Pn64(value) => append_u64(out, *value),
            Self::Key(value) => append_bytes(out, value.as_bytes()),
            Self::KeyId(value) => append_bytes(out, value.as_bytes()),
            Self::Stats(attrs) => attrs.as_slice().emit_nested(out)?,
            Self::Ssci(value) => append_u32_be(out, *value),
            Self::Salt(value) => append_bytes(out, value.as_bytes()),
            Self::Other(nla) => return nla.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for MacSecSaAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            MACSEC_SA_ATTR_AN => Self::An(
                parse_u8(payload).context("invalid MACSEC_SA_ATTR_AN")?,
            ),
            MACSEC_SA_ATTR_ACTIVE => Self::Active(
                parse_bool(payload).context("invalid MACSEC_SA_ATTR_ACTIVE")?,
            ),
            MACSEC_SA_ATTR_PN => {
                if payload.len() == 8 {
                    Self::Pn64(
                        parse_u64(payload)
                            .context("invalid MACSEC_SA_ATTR_PN")?,
                    )
                } else {
                    Self::Pn32(
                        parse_u32(payload)
                            .context("invalid MACSEC_SA_ATTR_PN")?,
                    )
                }
            }
            MACSEC_SA_ATTR_KEY => Self::Key(MacSecKey::new(payload.to_vec())),
            MACSEC_SA_ATTR_KEYID => Self::KeyId(
                MacSecKeyId::try_from(payload)
                    .context("invalid MACSEC_SA_ATTR_KEYID")?,
            ),
            MACSEC_SA_ATTR_STATS => Self::Stats(parse_attributes(payload)?),
            MACSEC_SA_ATTR_SSCI => Self::Ssci(
                parse_u32_be(payload).context("invalid MACSEC_SA_ATTR_SSCI")?,
            ),
            MACSEC_SA_ATTR_SALT => Self::Salt(
                MacSecSalt::try_from(payload)
                    .context("invalid MACSEC_SA_ATTR_SALT")?,
            ),
            kind => Self::Other(
                DefaultNla::parse(buf)
                    .context(format!("unknown MACSEC SA NLA type {kind}"))?,
            ),
        })
    }
}

impl AttributeSet for MacSecSaAttribute {
    const PAD: Option<u16> = Some(MACSEC_SA_ATTR_PAD);
}

const MACSEC_OFFLOAD_ATTR_TYPE: u16 = 1;
const MACSEC_OFFLOAD_ATTR_PAD: u16 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MacSecOffloadAttribute {
    Type(MacSecOffload),
    Other(DefaultNla),
}

impl Nla for MacSecOffloadAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Type(_) => MACSEC_OFFLOAD_ATTR_TYPE,
            Self::Other(nla) => nla.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Type(value) => out.push((*value).into()),
            Self::Other(nla) => return nla.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for MacSecOffloadAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            MACSEC_OFFLOAD_ATTR_TYPE => Self::Type(
                parse_u8(payload)
                    .context("invalid MACSEC_OFFLOAD_ATTR_TYPE")?
                    .into(),
            ),
            kind => {
                Self::Other(DefaultNla::parse(buf).context(format!(
                    "unknown MACSEC OFFLOAD NLA type {kind}"
                ))?)
            }
        })
    }
}

impl AttributeSet for MacSecOffloadAttribute {
    const PAD: Option<u16> = Some(MACSEC_OFFLOAD_ATTR_PAD);
}

macro_rules! stats_attribute {
    (
        $name:ident,
        $type:ty,
        $parse:ident,
        $append:ident,
        $pad:expr,
        $(
            $variant:ident => $kind:ident,
        )+
    ) => {
        #[derive(Clone, Debug, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum $name {
            $($variant($type),)+
            Other(DefaultNla),
        }

        impl Nla for $name {
            fn kind(&self) -> u16 {
                match self {
                    $(Self::$variant(_) => $kind,)+
                    Self::Other(nla) => nla.kind(),
                }
            }

            fn emit_value(
                &self,
                out: &mut EmitWriter<'_>,
            ) -> Result<(), EncodeError> {
                match self {
                    $(Self::$variant(value) => $append(out, *value),)+
                    Self::Other(nla) => return nla.emit_value(out),
                }
                Ok(())
            }
        }

        impl<'a> Parseable<NlaBuffer<'a>> for $name {
            fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
                let payload = buf.value();
                Ok(match buf.kind_bare() {
                    $($kind => Self::$variant(
                        $parse(payload).context(concat!(
                            "invalid ",
                            stringify!($name),
                            " value",
                        ))?,
                    ),)+
                    kind => Self::Other(DefaultNla::parse(buf).context(
                        format!("unknown {} NLA type {kind}", stringify!($name))
                    )?),
                })
            }
        }

        impl AttributeSet for $name {
            const PAD: Option<u16> = $pad;
        }
    };
}

const MACSEC_RXSC_STATS_ATTR_IN_OCTETS_VALIDATED: u16 = 1;
const MACSEC_RXSC_STATS_ATTR_IN_OCTETS_DECRYPTED: u16 = 2;
const MACSEC_RXSC_STATS_ATTR_IN_PKTS_UNCHECKED: u16 = 3;
const MACSEC_RXSC_STATS_ATTR_IN_PKTS_DELAYED: u16 = 4;
const MACSEC_RXSC_STATS_ATTR_IN_PKTS_OK: u16 = 5;
const MACSEC_RXSC_STATS_ATTR_IN_PKTS_INVALID: u16 = 6;
const MACSEC_RXSC_STATS_ATTR_IN_PKTS_LATE: u16 = 7;
const MACSEC_RXSC_STATS_ATTR_IN_PKTS_NOT_VALID: u16 = 8;
const MACSEC_RXSC_STATS_ATTR_IN_PKTS_NOT_USING_SA: u16 = 9;
const MACSEC_RXSC_STATS_ATTR_IN_PKTS_UNUSED_SA: u16 = 10;
const MACSEC_RXSC_STATS_ATTR_PAD: u16 = 11;

stats_attribute!(
    MacSecRxScStatsAttribute,
    u64,
    parse_u64,
    append_u64,
    Some(MACSEC_RXSC_STATS_ATTR_PAD),
    InOctetsValidated => MACSEC_RXSC_STATS_ATTR_IN_OCTETS_VALIDATED,
    InOctetsDecrypted => MACSEC_RXSC_STATS_ATTR_IN_OCTETS_DECRYPTED,
    InPktsUnchecked => MACSEC_RXSC_STATS_ATTR_IN_PKTS_UNCHECKED,
    InPktsDelayed => MACSEC_RXSC_STATS_ATTR_IN_PKTS_DELAYED,
    InPktsOk => MACSEC_RXSC_STATS_ATTR_IN_PKTS_OK,
    InPktsInvalid => MACSEC_RXSC_STATS_ATTR_IN_PKTS_INVALID,
    InPktsLate => MACSEC_RXSC_STATS_ATTR_IN_PKTS_LATE,
    InPktsNotValid => MACSEC_RXSC_STATS_ATTR_IN_PKTS_NOT_VALID,
    InPktsNotUsingSa => MACSEC_RXSC_STATS_ATTR_IN_PKTS_NOT_USING_SA,
    InPktsUnusedSa => MACSEC_RXSC_STATS_ATTR_IN_PKTS_UNUSED_SA,
);

const MACSEC_SA_STATS_ATTR_IN_PKTS_OK: u16 = 1;
const MACSEC_SA_STATS_ATTR_IN_PKTS_INVALID: u16 = 2;
const MACSEC_SA_STATS_ATTR_IN_PKTS_NOT_VALID: u16 = 3;
const MACSEC_SA_STATS_ATTR_IN_PKTS_NOT_USING_SA: u16 = 4;
const MACSEC_SA_STATS_ATTR_IN_PKTS_UNUSED_SA: u16 = 5;
const MACSEC_SA_STATS_ATTR_OUT_PKTS_PROTECTED: u16 = 6;
const MACSEC_SA_STATS_ATTR_OUT_PKTS_ENCRYPTED: u16 = 7;

stats_attribute!(
    MacSecSaStatsAttribute,
    u32,
    parse_u32,
    append_u32,
    None,
    InPktsOk => MACSEC_SA_STATS_ATTR_IN_PKTS_OK,
    InPktsInvalid => MACSEC_SA_STATS_ATTR_IN_PKTS_INVALID,
    InPktsNotValid => MACSEC_SA_STATS_ATTR_IN_PKTS_NOT_VALID,
    InPktsNotUsingSa => MACSEC_SA_STATS_ATTR_IN_PKTS_NOT_USING_SA,
    InPktsUnusedSa => MACSEC_SA_STATS_ATTR_IN_PKTS_UNUSED_SA,
    OutPktsProtected => MACSEC_SA_STATS_ATTR_OUT_PKTS_PROTECTED,
    OutPktsEncrypted => MACSEC_SA_STATS_ATTR_OUT_PKTS_ENCRYPTED,
);

const MACSEC_TXSC_STATS_ATTR_OUT_PKTS_PROTECTED: u16 = 1;
const MACSEC_TXSC_STATS_ATTR_OUT_PKTS_ENCRYPTED: u16 = 2;
const MACSEC_TXSC_STATS_ATTR_OUT_OCTETS_PROTECTED: u16 = 3;
const MACSEC_TXSC_STATS_ATTR_OUT_OCTETS_ENCRYPTED: u16 = 4;
const MACSEC_TXSC_STATS_ATTR_PAD: u16 = 5;

stats_attribute!(
    MacSecTxScStatsAttribute,
    u64,
    parse_u64,
    append_u64,
    Some(MACSEC_TXSC_STATS_ATTR_PAD),
    OutPktsProtected => MACSEC_TXSC_STATS_ATTR_OUT_PKTS_PROTECTED,
    OutPktsEncrypted => MACSEC_TXSC_STATS_ATTR_OUT_PKTS_ENCRYPTED,
    OutOctetsProtected => MACSEC_TXSC_STATS_ATTR_OUT_OCTETS_PROTECTED,
    OutOctetsEncrypted => MACSEC_TXSC_STATS_ATTR_OUT_OCTETS_ENCRYPTED,
);

const MACSEC_SECY_STATS_ATTR_OUT_PKTS_UNTAGGED: u16 = 1;
const MACSEC_SECY_STATS_ATTR_IN_PKTS_UNTAGGED: u16 = 2;
const MACSEC_SECY_STATS_ATTR_OUT_PKTS_TOO_LONG: u16 = 3;
const MACSEC_SECY_STATS_ATTR_IN_PKTS_NO_TAG: u16 = 4;
const MACSEC_SECY_STATS_ATTR_IN_PKTS_BAD_TAG: u16 = 5;
const MACSEC_SECY_STATS_ATTR_IN_PKTS_UNKNOWN_SCI: u16 = 6;
const MACSEC_SECY_STATS_ATTR_IN_PKTS_NO_SCI: u16 = 7;
const MACSEC_SECY_STATS_ATTR_IN_PKTS_OVERRUN: u16 = 8;
const MACSEC_SECY_STATS_ATTR_PAD: u16 = 9;

stats_attribute!(
    MacSecSecyStatsAttribute,
    u64,
    parse_u64,
    append_u64,
    Some(MACSEC_SECY_STATS_ATTR_PAD),
    OutPktsUntagged => MACSEC_SECY_STATS_ATTR_OUT_PKTS_UNTAGGED,
    InPktsUntagged => MACSEC_SECY_STATS_ATTR_IN_PKTS_UNTAGGED,
    OutPktsTooLong => MACSEC_SECY_STATS_ATTR_OUT_PKTS_TOO_LONG,
    InPktsNoTag => MACSEC_SECY_STATS_ATTR_IN_PKTS_NO_TAG,
    InPktsBadTag => MACSEC_SECY_STATS_ATTR_IN_PKTS_BAD_TAG,
    InPktsUnknownSci => MACSEC_SECY_STATS_ATTR_IN_PKTS_UNKNOWN_SCI,
    InPktsNoSci => MACSEC_SECY_STATS_ATTR_IN_PKTS_NO_SCI,
    InPktsOverrun => MACSEC_SECY_STATS_ATTR_IN_PKTS_OVERRUN,
);
