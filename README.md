# netlink-packet-macsec

MACsec generic netlink packet definitions for the
[rust-netlink](https://github.com/rust-netlink) project.

This crate only parses and emits the netlink payload of the `macsec` generic
netlink family (`include/uapi/linux/if_macsec.h` in the Linux kernel). To
talk to the kernel, use a netlink generic connection, for example the
`genetlink` crate.

```rust,no_run
use netlink_packet_macsec::{
    MacSecAttribute, MacSecCmd, MacSecMessage, MacSecSci,
    MacSecSecyAttribute,
};

let sci = MacSecSci::new([0x0e, 0xd1, 0x49, 0x08, 0x27, 0x84], 1);
let message = MacSecMessage::new(MacSecCmd::GetTxSc).with_attributes(vec![
    MacSecAttribute::Secy(vec![MacSecSecyAttribute::Sci(sci)]),
]);
```

License: MIT
