// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeErrorKind, DefaultNla, Emitable, Nla, NlaBuffer, Parseable,
    ParseableParametrized,
};
use netlink_packet_generic::{GenlFamily, GenlHeader};
use pretty_assertions::assert_eq;

use crate::{
    MacSecCipherId, MacSecOffload, MacSecValidate, MacsecAttribute, MacsecCmd,
    MacsecKeyId, MacsecMessage, MacsecOffloadAttribute, MacsecRxScAttribute,
    MacsecRxScStatsAttribute, MacsecSaAttribute, MacsecSaStatsAttribute,
    MacsecSalt, MacsecSecyAttribute,
};

/// Parse `raw` (generic netlink header followed by attributes) and check
/// that emitting the parsed message reproduces `raw` byte for byte.
fn assert_parse_and_emit(raw: &[u8], expected: &MacsecMessage) {
    let header = GenlHeader::parse(raw).unwrap();
    assert_eq!(
        &MacsecMessage::parse_with_param(&raw[4..], header).unwrap(),
        expected
    );

    let mut buffer = Vec::new();
    header.emit(&mut buffer).unwrap();
    expected.emit(&mut buffer).unwrap();
    assert_eq!(&buffer, &raw);
}

// nlmon capture of the kernel reply to `ip macsec show` in a network
// namespace holding one MACsec interface with an XPN TX SA and an XPN RX SC
// with one SA. Only the netlink header of the message is purged, the generic
// netlink header is kept as the first 4 bytes below.
#[test]
fn test_parse_kernel_reply() {
    let raw: Vec<u8> = vec![
        0x00, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x0c, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x09, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x6c, 0x00, 0x04, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x0e, 0xd1, 0x49, 0x08,
        0x27, 0x84, 0x00, 0x01, 0x0c, 0x00, 0x04, 0x00, 0x03, 0x00, 0x00, 0x01,
        0x00, 0xc2, 0x80, 0x00, 0x05, 0x00, 0x05, 0x00, 0x10, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x09, 0x00, 0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0a, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0b, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0d, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x34, 0x00, 0x07, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x64, 0x00, 0x08, 0x00, 0x0c, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x05, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x06, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x07, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x08, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x54, 0x00, 0x05, 0x00,
        0x50, 0x00, 0x01, 0x00, 0x14, 0x00, 0x06, 0x00, 0x08, 0x00, 0x06, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00,
        0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x05, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x07,
        0x05, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0x01, 0x06, 0x00,
        0x00, 0x01, 0x01, 0x00, 0x05, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x01, 0x00, 0x0e, 0xd1, 0x49, 0x08, 0x27, 0x84, 0x00, 0x09,
        0x7c, 0x00, 0x04, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x6c, 0x00, 0x03, 0x00, 0x68, 0x00, 0x01, 0x00,
        0x2c, 0x00, 0x06, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00, 0x08, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x09, 0x05, 0x00, 0x02, 0x00,
        0x01, 0x00, 0x00, 0x00,
    ];

    let header = GenlHeader::parse(&raw).unwrap();
    let message = MacsecMessage::parse_with_param(&raw[4..], header).unwrap();
    assert_eq!(message.cmd, MacsecCmd::GetTxSc);

    let mut emitted = Vec::new();
    header.emit(&mut emitted).unwrap();
    message.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

#[test]
fn test_parse_kernel_dump_request() {
    let raw: Vec<u8> = vec![
        0x00, 0x01, 0x00,
        0x00, // genlmsghdr: MACSEC_CMD_GET_TXSC, version 1
    ];

    assert_parse_and_emit(&raw, &MacsecMessage::new(MacsecCmd::GetTxSc));
}

#[test]
fn test_emit_add_txsa() {
    let message = MacsecMessage::from_parts(
        MacsecCmd::AddTxSa,
        vec![
            MacsecAttribute::IfIndex(3),
            MacsecAttribute::SaConfig(vec![
                MacsecSaAttribute::An(0),
                MacsecSaAttribute::Pn32(1),
                MacsecSaAttribute::KeyId(MacsecKeyId::new([1; 16])),
                MacsecSaAttribute::Key(vec![0x10; 16]),
                MacsecSaAttribute::Active(true),
            ]),
        ],
    );

    let mut buffer = Vec::new();
    GenlHeader {
        cmd: message.command(),
        version: message.version(),
    }
    .emit(&mut buffer)
    .unwrap();
    message.emit(&mut buffer).unwrap();

    let header = GenlHeader::parse(&buffer).unwrap();
    let parsed = MacsecMessage::parse_with_param(&buffer[4..], header).unwrap();
    assert_eq!(parsed, message);
}

#[test]
fn test_emit_add_rxsc() {
    let message = MacsecMessage::from_parts(
        MacsecCmd::AddRxSc,
        vec![MacsecAttribute::RxScConfig(vec![
            MacsecRxScAttribute::Sci(0x0ed1490827840009),
            MacsecRxScAttribute::Active(true),
        ])],
    );

    let mut buffer = Vec::new();
    GenlHeader {
        cmd: message.command(),
        version: message.version(),
    }
    .emit(&mut buffer)
    .unwrap();
    message.emit(&mut buffer).unwrap();

    let header = GenlHeader::parse(&buffer).unwrap();
    let parsed = MacsecMessage::parse_with_param(&buffer[4..], header).unwrap();
    assert_eq!(parsed, message);
}

#[test]
fn test_emit_offload() {
    let message = MacsecMessage::from_parts(
        MacsecCmd::UpdateOffload,
        vec![
            MacsecAttribute::IfIndex(3),
            MacsecAttribute::Offload(vec![MacsecOffloadAttribute::Type(
                MacSecOffload::Mac,
            )]),
        ],
    );

    let mut buffer = Vec::new();
    GenlHeader {
        cmd: message.command(),
        version: message.version(),
    }
    .emit(&mut buffer)
    .unwrap();
    message.emit(&mut buffer).unwrap();

    let header = GenlHeader::parse(&buffer).unwrap();
    let parsed = MacsecMessage::parse_with_param(&buffer[4..], header).unwrap();
    assert_eq!(parsed, message);
}

#[test]
fn test_attribute_conversions() {
    assert_eq!(
        MacSecCipherId::from(0x0080020001000001),
        MacSecCipherId::Other(0x0080020001000001)
    );
    assert_eq!(
        u64::from(MacSecCipherId::Other(0x0080020001000001)),
        0x0080020001000001
    );
    assert_eq!(
        MacSecCipherId::from(0x0080C20001000004),
        MacSecCipherId::GcmAesXpn256
    );
    assert_eq!(u64::from(MacSecCipherId::GcmAes256), 0x0080C20001000002);
    assert_eq!(MacSecValidate::from(2), MacSecValidate::Strict);
    assert_eq!(u8::from(MacSecValidate::Check), 1);
    assert_eq!(MacSecOffload::from(1), MacSecOffload::Phy);
    assert_eq!(u8::from(MacSecOffload::Off), 0);
}

#[test]
fn test_removed_default_cipher_round_trip() {
    let raw = [12, 0, 4, 0, 0x01, 0x00, 0x00, 0x01, 0x00, 0x02, 0x80, 0x00];
    let nla = NlaBuffer::new(&raw).unwrap();
    let expected = MacsecSecyAttribute::CipherSuite(MacSecCipherId::Other(
        0x0080020001000001,
    ));
    let parsed = MacsecSecyAttribute::parse(&nla).unwrap();
    assert_eq!(parsed, expected);

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

#[test]
fn test_boolean_rejects_non_boolean() {
    let raw = [5, 0, 2, 0, 2];
    let nla = NlaBuffer::new(&raw).unwrap();
    let error = MacsecSaAttribute::parse(&nla).unwrap_err();
    assert_eq!(error.kind(), DecodeErrorKind::InvalidValue);
}

#[test]
fn test_stats_widths_are_exact() {
    let sa_raw = [8, 0, 1, 0, 0x34, 0x12, 0x00, 0x00];
    let sa_nla = NlaBuffer::new(&sa_raw).unwrap();
    let sa = MacsecSaStatsAttribute::parse(&sa_nla).unwrap();
    assert_eq!(sa, MacsecSaStatsAttribute::InPktsOk(0x1234));
    let mut emitted = Vec::new();
    sa.emit(&mut emitted).unwrap();
    assert_eq!(emitted, sa_raw);

    let rx_sc_raw =
        [12, 0, 1, 0, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    let rx_sc_nla = NlaBuffer::new(&rx_sc_raw).unwrap();
    let rx_sc = MacsecRxScStatsAttribute::parse(&rx_sc_nla).unwrap();
    assert_eq!(rx_sc, MacsecRxScStatsAttribute::InOctetsValidated(0x1234));
    let mut emitted = Vec::new();
    rx_sc.emit(&mut emitted).unwrap();
    assert_eq!(emitted, rx_sc_raw);

    let wrong_width = [12, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let wrong_nla = NlaBuffer::new(&wrong_width).unwrap();
    let error = MacsecSaStatsAttribute::parse(&wrong_nla).unwrap_err();
    assert_eq!(error.kind(), DecodeErrorKind::InvalidValue);
}

#[test]
fn test_fixed_size_sa_material() {
    let key_id_raw = [
        20, 0, 5, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    ];
    let key_id_nla = NlaBuffer::new(&key_id_raw).unwrap();
    let key_id = MacsecSaAttribute::parse(&key_id_nla).unwrap();
    assert_eq!(
        key_id,
        MacsecSaAttribute::KeyId(MacsecKeyId::new([
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
        ]))
    );
    let mut emitted = Vec::new();
    key_id.emit(&mut emitted).unwrap();
    assert_eq!(emitted, key_id_raw);

    let salt_raw = [16, 0, 9, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let salt_nla = NlaBuffer::new(&salt_raw).unwrap();
    let salt = MacsecSaAttribute::parse(&salt_nla).unwrap();
    assert_eq!(
        salt,
        MacsecSaAttribute::Salt(MacsecSalt::new([
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        ]))
    );
    let mut emitted = Vec::new();
    salt.emit(&mut emitted).unwrap();
    assert_eq!(emitted, salt_raw);
}

#[test]
fn test_invalid_fixed_size_sa_material() {
    let key_id_raw = [5, 0, 5, 0, 1];
    let key_id_nla = NlaBuffer::new(&key_id_raw).unwrap();
    let error = MacsecSaAttribute::parse(&key_id_nla).unwrap_err();
    assert_eq!(error.kind(), DecodeErrorKind::InvalidValue);

    let salt_raw = [5, 0, 9, 0, 1];
    let salt_nla = NlaBuffer::new(&salt_raw).unwrap();
    let error = MacsecSaAttribute::parse(&salt_nla).unwrap_err();
    assert_eq!(error.kind(), DecodeErrorKind::InvalidValue);
}

#[test]
fn test_key_material_is_redacted() {
    let message = MacsecMessage::from_parts(
        MacsecCmd::AddTxSa,
        vec![MacsecAttribute::SaConfig(vec![
            MacsecSaAttribute::Key(vec![0x81; 16]),
            MacsecSaAttribute::Salt(MacsecSalt::new([0x82; 12])),
        ])],
    );
    let debug = format!("{message:?}");
    assert!(!debug.contains("129"));
    assert!(!debug.contains("130"));
    assert!(debug.contains("Key([REDACTED])"));
    assert!(debug.contains("MacsecSalt([REDACTED])"));
}

#[test]
fn test_unknown_command_round_trip() {
    let raw = [42, 1, 0, 0];
    assert_parse_and_emit(&raw, &MacsecMessage::new(MacsecCmd::Other(42)));
}

#[test]
fn test_unknown_attribute_round_trip() {
    let raw = [7, 0, 99, 0, 1, 2, 3, 0];
    let nla = NlaBuffer::new(&raw).unwrap();
    let parsed = MacsecAttribute::parse(&nla).unwrap();
    assert_eq!(
        parsed,
        MacsecAttribute::Other(DefaultNla::new(99, vec![1, 2, 3]))
    );

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

#[test]
fn test_family_name() {
    assert_eq!(MacsecMessage::family_name(), "macsec");
}

#[test]
fn test_default_message() {
    assert_eq!(
        MacsecMessage::default(),
        MacsecMessage::new(MacsecCmd::GetTxSc)
    );
}
