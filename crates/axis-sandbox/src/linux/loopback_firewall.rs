// Copyright 2026 Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The firewall of a loopback-only sandbox network namespace.
//!
//! Everything such a namespace sends leaves through `lo`. Its output chain
//! accepts traffic to loopback, where the proxy listens, and logs anything
//! else with the sandbox's bypass prefix before refusing it, as the `OUTPUT`
//! rules of a named namespace do. The PID namespace init installs the chain as
//! one nf_tables transaction over netlink, so a launch runs no firewall tool.

use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

// Attribute types of <linux/netfilter/nf_tables.h>, which the libc crate
// does not define.
const NFTA_TABLE_NAME: u16 = 1;
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_TYPE: u16 = 7;
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;
const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;
const NFTA_PAYLOAD_DREG: u16 = 1;
const NFTA_PAYLOAD_BASE: u16 = 2;
const NFTA_PAYLOAD_OFFSET: u16 = 3;
const NFTA_PAYLOAD_LEN: u16 = 4;
const NFTA_CMP_SREG: u16 = 1;
const NFTA_CMP_OP: u16 = 2;
const NFTA_CMP_DATA: u16 = 3;
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;
const NFTA_VERDICT_CODE: u16 = 1;
const NFTA_IMMEDIATE_DREG: u16 = 1;
const NFTA_IMMEDIATE_DATA: u16 = 2;
const NFTA_LOG_PREFIX: u16 = 2;
const NFTA_LOG_LEVEL: u16 = 5;
const NFTA_META_DREG: u16 = 1;
const NFTA_META_KEY: u16 = 2;
const NFTA_REJECT_TYPE: u16 = 1;
const NFTA_REJECT_ICMP_CODE: u16 = 2;
/// <linux/icmp.h>'s code for the ICMP error a plain `REJECT` sends.
const ICMP_PORT_UNREACH: u8 = 3;
/// The named namespace's `LOG` rule logs at `--log-level 4`.
const LOG_LEVEL_WARNING: u32 = 4;
const IPV4_DESTINATION_OFFSET: u32 = 16;
const LOOPBACK_NETWORK: u8 = 127;

const TABLE: &str = "axis";
const CHAIN: &str = "output";

/// Installs the firewall in the calling process's network namespace.
pub(super) fn install(bypass_log_prefix: &str) -> Result<(), String> {
    let (batch, acknowledgements) = firewall_batch(bypass_log_prefix);
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_NETFILTER,
        )
    };
    if fd < 0 {
        return Err(errno_message("open netfilter netlink socket"));
    }
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let sent = unsafe { libc::send(socket.as_raw_fd(), batch.as_ptr().cast(), batch.len(), 0) };
    if sent != batch.len() as isize {
        return Err(errno_message("send the namespace firewall"));
    }
    read_acknowledgements(&socket, acknowledgements)
}

/// The kernel processes a batch while sending it, so every acknowledgement is
/// queued by the time `send` returns, and a missing one is an error.
fn read_acknowledgements(socket: &OwnedFd, mut expected: usize) -> Result<(), String> {
    let mut reply = [0u8; 8192];
    while expected > 0 {
        let received = unsafe {
            libc::recv(
                socket.as_raw_fd(),
                reply.as_mut_ptr().cast(),
                reply.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if received < 0 {
            return Err(errno_message(
                "receive the namespace firewall's acknowledgement",
            ));
        }
        if received == 0 {
            return Err("the namespace firewall was not acknowledged".into());
        }
        let mut messages = &reply[..received as usize];
        while !messages.is_empty() {
            let (kind, payload, rest) = split_message(messages)
                .ok_or("malformed acknowledgement of the namespace firewall")?;
            if kind == libc::NLMSG_ERROR as u16 {
                let error = payload
                    .first_chunk::<4>()
                    .map(|bytes| i32::from_ne_bytes(*bytes))
                    .ok_or("short acknowledgement of the namespace firewall")?;
                if error != 0 {
                    return Err(format!(
                        "install the namespace firewall: {}",
                        std::io::Error::from_raw_os_error(-error)
                    ));
                }
                expected = expected.saturating_sub(1);
            }
            messages = rest;
        }
    }
    Ok(())
}

/// Splits the first netlink message off `messages`: its type, its payload and
/// the messages after it.
fn split_message(messages: &[u8]) -> Option<(u16, &[u8], &[u8])> {
    const HEADER_LEN: usize = std::mem::size_of::<libc::nlmsghdr>();
    let len = u32::from_ne_bytes(*messages.first_chunk::<4>()?) as usize;
    if len < HEADER_LEN || len > messages.len() {
        return None;
    }
    let kind = u16::from_ne_bytes([messages[4], messages[5]]);
    let next = len.next_multiple_of(4).min(messages.len());
    Some((kind, &messages[HEADER_LEN..len], &messages[next..]))
}

/// The transaction that creates the firewall, between the nfnetlink batch
/// markers, and the number of its messages the kernel acknowledges:
///
/// ```text
/// table ip axis {
///     chain output {
///         type filter hook output priority filter; policy drop;
///         ip daddr 127.0.0.0/8 accept
///         log prefix "AXIS-BYPASS:<token> " level warn
///         meta l4proto tcp reject with tcp reset
///         reject with icmp port-unreachable
///     }
/// }
/// ```
///
/// TCP gets a reset, so a connect fails at once: the ICMP error of a plain
/// reject does not reach it here.
fn firewall_batch(bypass_log_prefix: &str) -> (Vec<u8>, usize) {
    let mut batch = Messages::default();
    batch.marker(libc::NFNL_MSG_BATCH_BEGIN);
    batch.nftables(libc::NFT_MSG_NEWTABLE, libc::NLM_F_EXCL, |table| {
        table.string(NFTA_TABLE_NAME, TABLE);
    });
    batch.nftables(libc::NFT_MSG_NEWCHAIN, libc::NLM_F_EXCL, |chain| {
        chain.string(NFTA_CHAIN_TABLE, TABLE);
        chain.string(NFTA_CHAIN_NAME, CHAIN);
        chain.nested(NFTA_CHAIN_HOOK, |hook| {
            hook.be32(NFTA_HOOK_HOOKNUM, libc::NF_INET_LOCAL_OUT as u32);
            hook.be32(NFTA_HOOK_PRIORITY, 0);
        });
        chain.be32(NFTA_CHAIN_POLICY, libc::NF_DROP as u32);
        chain.string(NFTA_CHAIN_TYPE, "filter");
    });
    batch.rule(|rule| {
        rule.expression("payload", |payload| {
            payload.be32(NFTA_PAYLOAD_DREG, libc::NFT_REG_1 as u32);
            payload.be32(NFTA_PAYLOAD_BASE, libc::NFT_PAYLOAD_NETWORK_HEADER as u32);
            payload.be32(NFTA_PAYLOAD_OFFSET, IPV4_DESTINATION_OFFSET);
            payload.be32(NFTA_PAYLOAD_LEN, 1);
        });
        rule.compare_register_1(LOOPBACK_NETWORK);
        rule.expression("immediate", |immediate| {
            immediate.be32(NFTA_IMMEDIATE_DREG, libc::NFT_REG_VERDICT as u32);
            immediate.nested(NFTA_IMMEDIATE_DATA, |data| {
                data.nested(NFTA_DATA_VERDICT, |verdict| {
                    verdict.be32(NFTA_VERDICT_CODE, libc::NF_ACCEPT as u32);
                });
            });
        });
    });
    batch.rule(|rule| {
        rule.expression("log", |log| {
            log.string(NFTA_LOG_PREFIX, bypass_log_prefix);
            log.be32(NFTA_LOG_LEVEL, LOG_LEVEL_WARNING);
        });
    });
    batch.rule(|rule| {
        rule.expression("meta", |meta| {
            meta.be32(NFTA_META_DREG, libc::NFT_REG_1 as u32);
            meta.be32(NFTA_META_KEY, libc::NFT_META_L4PROTO as u32);
        });
        rule.compare_register_1(libc::IPPROTO_TCP as u8);
        rule.expression("reject", |reject| {
            reject.be32(NFTA_REJECT_TYPE, libc::NFT_REJECT_TCP_RST as u32);
        });
    });
    batch.rule(|rule| {
        rule.expression("reject", |reject| {
            reject.be32(NFTA_REJECT_TYPE, libc::NFT_REJECT_ICMP_UNREACH as u32);
            reject.attribute(NFTA_REJECT_ICMP_CODE, &[ICMP_PORT_UNREACH]);
        });
    });
    batch.marker(libc::NFNL_MSG_BATCH_END);
    (batch.bytes, batch.acknowledged)
}

/// Netlink messages, each a header and attributes, and how many of them ask
/// for an acknowledgement.
#[derive(Default)]
struct Messages {
    bytes: Vec<u8>,
    sequence: u32,
    acknowledged: usize,
}

impl Messages {
    fn marker(&mut self, kind: libc::c_int) {
        self.message(
            kind as u16,
            libc::NLM_F_REQUEST,
            libc::AF_UNSPEC as u8,
            libc::NFNL_SUBSYS_NFTABLES as u16,
            |_| {},
        );
    }

    fn nftables(
        &mut self,
        kind: libc::c_int,
        flags: libc::c_int,
        attributes: impl FnOnce(&mut Self),
    ) {
        self.acknowledged += 1;
        self.message(
            ((libc::NFNL_SUBSYS_NFTABLES << 8) | kind) as u16,
            libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | flags,
            libc::NFPROTO_IPV4 as u8,
            0,
            attributes,
        );
    }

    /// Appends a rule to the end of the chain.
    fn rule(&mut self, expressions: impl FnOnce(&mut Self)) {
        self.nftables(libc::NFT_MSG_NEWRULE, libc::NLM_F_APPEND, |rule| {
            rule.string(NFTA_RULE_TABLE, TABLE);
            rule.string(NFTA_RULE_CHAIN, CHAIN);
            rule.nested(NFTA_RULE_EXPRESSIONS, expressions);
        });
    }

    fn message(
        &mut self,
        kind: u16,
        flags: libc::c_int,
        family: u8,
        resource: u16,
        attributes: impl FnOnce(&mut Self),
    ) {
        self.sequence += 1;
        let start = self.bytes.len();
        self.bytes.extend_from_slice(&0u32.to_ne_bytes());
        self.bytes.extend_from_slice(&kind.to_ne_bytes());
        self.bytes.extend_from_slice(&(flags as u16).to_ne_bytes());
        self.bytes.extend_from_slice(&self.sequence.to_ne_bytes());
        self.bytes.extend_from_slice(&0u32.to_ne_bytes());
        // struct nfgenmsg
        self.bytes.push(family);
        self.bytes.push(libc::NFNETLINK_V0 as u8);
        self.bytes.extend_from_slice(&resource.to_be_bytes());
        attributes(self);
        let len = (self.bytes.len() - start) as u32;
        self.bytes[start..start + 4].copy_from_slice(&len.to_ne_bytes());
    }

    fn expression(&mut self, name: &str, data: impl FnOnce(&mut Self)) {
        self.nested(NFTA_LIST_ELEM, |element| {
            element.string(NFTA_EXPR_NAME, name);
            element.nested(NFTA_EXPR_DATA, data);
        });
    }

    fn compare_register_1(&mut self, value: u8) {
        self.expression("cmp", |cmp| {
            cmp.be32(NFTA_CMP_SREG, libc::NFT_REG_1 as u32);
            cmp.be32(NFTA_CMP_OP, libc::NFT_CMP_EQ as u32);
            cmp.nested(NFTA_CMP_DATA, |data| {
                data.attribute(NFTA_DATA_VALUE, &[value])
            });
        });
    }

    fn nested(&mut self, kind: u16, attributes: impl FnOnce(&mut Self)) {
        let start = self.bytes.len();
        self.bytes.extend_from_slice(&0u16.to_ne_bytes());
        self.bytes
            .extend_from_slice(&(kind | libc::NLA_F_NESTED as u16).to_ne_bytes());
        attributes(self);
        let len = (self.bytes.len() - start) as u16;
        self.bytes[start..start + 2].copy_from_slice(&len.to_ne_bytes());
    }

    fn string(&mut self, kind: u16, value: &str) {
        let mut bytes = Vec::with_capacity(value.len() + 1);
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(0);
        self.attribute(kind, &bytes);
    }

    fn be32(&mut self, kind: u16, value: u32) {
        self.attribute(kind, &value.to_be_bytes());
    }

    fn attribute(&mut self, kind: u16, value: &[u8]) {
        self.bytes
            .extend_from_slice(&((4 + value.len()) as u16).to_ne_bytes());
        self.bytes.extend_from_slice(&kind.to_ne_bytes());
        self.bytes.extend_from_slice(value);
        self.bytes.resize(self.bytes.len().next_multiple_of(4), 0);
    }
}

fn errno_message(label: &str) -> String {
    format!("{label} failed: {}", std::io::Error::last_os_error())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Renders attributes as `type=value`: nested ones in parentheses, NUL
    /// terminated text quoted, other 4-byte values as big-endian numbers and
    /// the rest in hex.
    fn render(mut attributes: &[u8]) -> String {
        let mut rendered = Vec::new();
        while !attributes.is_empty() {
            let len = u16::from_ne_bytes([attributes[0], attributes[1]]) as usize;
            let kind = u16::from_ne_bytes([attributes[2], attributes[3]]);
            assert!(
                (4..=attributes.len()).contains(&len),
                "attribute length {len}"
            );
            let value = &attributes[4..len];
            let text = value.strip_suffix(&[0]).filter(|text| {
                !text.is_empty()
                    && text
                        .iter()
                        .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
            });
            let shown = if kind & libc::NLA_F_NESTED as u16 != 0 {
                format!("({})", render(value))
            } else if let Some(text) = text {
                format!("{:?}", std::str::from_utf8(text).unwrap())
            } else if let Ok(number) = <[u8; 4]>::try_from(value) {
                u32::from_be_bytes(number).to_string()
            } else {
                value.iter().map(|byte| format!("{byte:02x}")).collect()
            };
            rendered.push(format!("{}={shown}", kind & !(libc::NLA_F_NESTED as u16)));
            attributes = &attributes[len.next_multiple_of(4).min(attributes.len())..];
        }
        rendered.join(" ")
    }

    #[test]
    fn firewall_batch_logs_and_refuses_everything_not_sent_to_loopback() {
        let prefix = "AXIS-BYPASS:0123456789abcdef ";
        let (batch, acknowledgements) = firewall_batch(prefix);
        let mut messages = Vec::new();
        let mut rest = batch.as_slice();
        while !rest.is_empty() {
            let flags = u16::from_ne_bytes([rest[6], rest[7]]) as libc::c_int;
            let (kind, payload, next) = split_message(rest).unwrap();
            let (header, attributes) = payload.split_at(4);
            messages.push((kind, flags, header.to_vec(), render(attributes)));
            rest = next;
        }

        let nftables = |message: libc::c_int| ((libc::NFNL_SUBSYS_NFTABLES << 8) | message) as u16;
        let create = libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE;
        let ipv4 = [libc::NFPROTO_IPV4 as u8, 0, 0, 0];
        let marker_header = [
            libc::AF_UNSPEC as u8,
            0,
            0,
            libc::NFNL_SUBSYS_NFTABLES as u8,
        ];
        let rule = |expressions: &str| format!("1=\"axis\" 2=\"output\" 4=({expressions})");
        let expected = [
            (
                libc::NFNL_MSG_BATCH_BEGIN as u16,
                libc::NLM_F_REQUEST,
                marker_header,
                String::new(),
            ),
            (
                nftables(libc::NFT_MSG_NEWTABLE),
                create | libc::NLM_F_EXCL,
                ipv4,
                "1=\"axis\"".to_string(),
            ),
            (
                nftables(libc::NFT_MSG_NEWCHAIN),
                create | libc::NLM_F_EXCL,
                ipv4,
                // Hook 3 is output, at priority 0; policy 0 drops.
                "1=\"axis\" 3=\"output\" 4=(1=3 2=0) 5=0 7=\"filter\"".to_string(),
            ),
            (
                nftables(libc::NFT_MSG_NEWRULE),
                create | libc::NLM_F_APPEND,
                ipv4,
                // The first byte of the IPv4 destination is 127: accept.
                rule(
                    "1=(1=\"payload\" 2=(1=1 2=1 3=16 4=1)) \
                     1=(1=\"cmp\" 2=(1=1 2=0 3=(1=7f))) \
                     1=(1=\"immediate\" 2=(1=0 2=(2=(1=1))))",
                ),
            ),
            (
                nftables(libc::NFT_MSG_NEWRULE),
                create | libc::NLM_F_APPEND,
                ipv4,
                rule(&format!("1=(1=\"log\" 2=(2=\"{prefix}\" 5=4))")),
            ),
            (
                nftables(libc::NFT_MSG_NEWRULE),
                create | libc::NLM_F_APPEND,
                ipv4,
                // The layer 4 protocol is TCP: reject with a reset.
                rule(
                    "1=(1=\"meta\" 2=(1=1 2=16)) \
                     1=(1=\"cmp\" 2=(1=1 2=0 3=(1=06))) \
                     1=(1=\"reject\" 2=(1=1))",
                ),
            ),
            (
                nftables(libc::NFT_MSG_NEWRULE),
                create | libc::NLM_F_APPEND,
                ipv4,
                // Reject with ICMP port unreachable.
                rule("1=(1=\"reject\" 2=(1=0 2=03))"),
            ),
            (
                libc::NFNL_MSG_BATCH_END as u16,
                libc::NLM_F_REQUEST,
                marker_header,
                String::new(),
            ),
        ]
        .map(|(kind, flags, header, attributes)| (kind, flags, header.to_vec(), attributes));
        assert_eq!(messages, expected);
        assert_eq!(acknowledgements, 6);
    }

    #[test]
    fn every_acknowledgement_must_report_success() {
        let ack = |error: i32| {
            let mut message = Vec::new();
            message.extend_from_slice(&36u32.to_ne_bytes());
            message.extend_from_slice(&(libc::NLMSG_ERROR as u16).to_ne_bytes());
            message.extend_from_slice(&[0; 10]);
            message.extend_from_slice(&error.to_ne_bytes());
            message.extend_from_slice(&[0; 16]);
            message
        };
        // The reader, and the writer, kept open, that queued `datagrams` for it.
        let queued = |datagrams: &[Vec<u8>]| {
            let mut fds = [0; 2];
            let created = unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                    0,
                    fds.as_mut_ptr(),
                )
            };
            assert_eq!(created, 0);
            let (reader, writer) =
                unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
            for datagram in datagrams {
                let sent = unsafe {
                    libc::send(
                        writer.as_raw_fd(),
                        datagram.as_ptr().cast(),
                        datagram.len(),
                        0,
                    )
                };
                assert_eq!(sent, datagram.len() as isize);
            }
            (reader, writer)
        };

        assert_eq!(
            read_acknowledgements(&queued(&[ack(0), ack(0)]).0, 2),
            Ok(())
        );
        assert_eq!(
            read_acknowledgements(&queued(&[[ack(0), ack(0)].concat()]).0, 2),
            Ok(())
        );
        let refused =
            read_acknowledgements(&queued(&[ack(0), ack(-libc::ENOENT)]).0, 2).unwrap_err();
        assert!(
            refused.contains(&std::io::Error::from_raw_os_error(libc::ENOENT).to_string()),
            "{refused}"
        );
        let missing = read_acknowledgements(&queued(&[ack(0)]).0, 2).unwrap_err();
        assert!(
            missing.starts_with("receive the namespace firewall's acknowledgement failed"),
            "{missing}"
        );
        let truncated = read_acknowledgements(&queued(&[ack(0)[..20].to_vec()]).0, 1).unwrap_err();
        assert!(truncated.starts_with("malformed"), "{truncated}");
    }
}
