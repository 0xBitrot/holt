//! Platform-independent WFP network policy classification (`#![no_std]`).
//!
//! Enforces `offline` (blocking all IPv4/IPv6 flows including loopback) and
//! `wan-only` (blocking loopback, RFC1918 LAN, CGNAT, link-local metadata, ULA,
//! multicast, and IPv4-mapped IPv6 bypasses).

use holt_abi::NetworkMode;

/// Decision returned by WFP ALE connect/listen policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetDecision {
    Permit,
    Block,
}

/// Evaluates an outbound IPv4 flow (`remote_ip_host` in host byte order, as
/// delivered in `FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS`).
pub const fn classify_ipv4_connect(mode: NetworkMode, remote_ip_host: u32) -> NetDecision {
    match mode {
        NetworkMode::Offline | NetworkMode::Tunnel => NetDecision::Block,
        NetworkMode::WanOnly => {
            let [a, b, _, _] = remote_ip_host.to_be_bytes();
            let is_private_or_local = a == 0
                || a == 127
                || a == 10
                || (a == 172 && b >= 16 && b <= 31)
                || (a == 192 && b == 168)
                || (a == 169 && b == 254)
                || (a == 100 && b >= 64 && b <= 127)
                || a >= 224;
            if is_private_or_local {
                NetDecision::Block
            } else {
                NetDecision::Permit
            }
        }
    }
}

/// Evaluates an outbound IPv6 flow (`remote_ip_be` in network byte order, as
/// delivered in `FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS`).
pub const fn classify_ipv6_connect(mode: NetworkMode, remote_ip_be: [u8; 16]) -> NetDecision {
    match mode {
        NetworkMode::Offline | NetworkMode::Tunnel => NetDecision::Block,
        NetworkMode::WanOnly => {
            // Unspecified `::`
            let is_unspec = matches!(
                remote_ip_be,
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            );
            // Loopback `::1`
            let is_loopback = matches!(
                remote_ip_be,
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
            );
            if is_unspec || is_loopback {
                return NetDecision::Block;
            }
            // IPv4-mapped IPv6 `::ffff:a.b.c.d` delegates to IPv4 classification so
            // dual-stack sockets cannot reach `127.0.0.1` or RFC1918 via IPv6.
            if matches!(
                remote_ip_be,
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, _, _, _, _]
            ) {
                let v4 = u32::from_be_bytes([
                    remote_ip_be[12],
                    remote_ip_be[13],
                    remote_ip_be[14],
                    remote_ip_be[15],
                ]);
                return classify_ipv4_connect(mode, v4);
            }
            // Link-local `fe80::/10`, ULA `fc00::/7`, multicast `ff00::/8`.
            let b0 = remote_ip_be[0];
            let b1 = remote_ip_be[1];
            let is_local = (b0 == 0xfe && (b1 & 0xc0) == 0x80) || (b0 & 0xfe) == 0xfc || b0 == 0xff;
            if is_local {
                NetDecision::Block
            } else {
                NetDecision::Permit
            }
        }
    }
}

/// Evaluates an inbound socket listen bind under `mode`.
pub const fn classify_listen(mode: NetworkMode) -> NetDecision {
    match mode {
        NetworkMode::Offline | NetworkMode::Tunnel => NetDecision::Block,
        NetworkMode::WanOnly => NetDecision::Block,
    }
}

/// Evaluates a local socket resource assignment (`bind`) under `mode`.
pub const fn classify_resource_assignment(mode: NetworkMode) -> NetDecision {
    match mode {
        NetworkMode::Offline => NetDecision::Block,
        NetworkMode::WanOnly | NetworkMode::Tunnel => NetDecision::Permit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn v4(a: u8, b: u8, c: u8, d: u8) -> u32 {
        u32::from_be_bytes([a, b, c, d])
    }

    #[test]
    fn offline_blocks_all_including_loopback() {
        assert_eq!(
            classify_ipv4_connect(NetworkMode::Offline, v4(127, 0, 0, 1)),
            NetDecision::Block
        );
        assert_eq!(
            classify_ipv4_connect(NetworkMode::Offline, v4(1, 1, 1, 1)),
            NetDecision::Block
        );
        let mut lo6 = [0u8; 16];
        lo6[15] = 1;
        assert_eq!(
            classify_ipv6_connect(NetworkMode::Offline, lo6),
            NetDecision::Block
        );
    }

    #[test]
    fn wan_only_blocks_lan_loopback_metadata_and_v4_mapped_v6() {
        for ip in [
            v4(127, 0, 0, 1),
            v4(10, 0, 0, 5),
            v4(172, 16, 0, 1),
            v4(172, 31, 255, 254),
            v4(192, 168, 1, 1),
            v4(169, 254, 169, 254),
            v4(100, 64, 0, 1),
            v4(224, 0, 0, 251),
            v4(0, 0, 0, 0),
        ] {
            assert_eq!(
                classify_ipv4_connect(NetworkMode::WanOnly, ip),
                NetDecision::Block
            );
        }
        assert_eq!(
            classify_ipv4_connect(NetworkMode::WanOnly, v4(1, 1, 1, 1)),
            NetDecision::Permit
        );
        assert_eq!(
            classify_ipv4_connect(NetworkMode::WanOnly, v4(8, 8, 8, 8)),
            NetDecision::Permit
        );

        // `::ffff:127.0.0.1` must be blocked under wan-only.
        let v4_mapped_lo = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1];
        assert_eq!(
            classify_ipv6_connect(NetworkMode::WanOnly, v4_mapped_lo),
            NetDecision::Block
        );
        // Public IPv6 `2606:4700:4700::1111` permitted.
        let cf_v6 = [
            0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
        ];
        assert_eq!(
            classify_ipv6_connect(NetworkMode::WanOnly, cf_v6),
            NetDecision::Permit
        );
        // Link-local `fe80::1` and ULA `fd00::1` blocked.
        let mut fe80 = [0u8; 16];
        fe80[0] = 0xfe;
        fe80[1] = 0x80;
        fe80[15] = 1;
        assert_eq!(
            classify_ipv6_connect(NetworkMode::WanOnly, fe80),
            NetDecision::Block
        );
    }

    #[test]
    fn offline_blocks_resource_assignment_while_wan_permits_ephemeral_binds() {
        assert_eq!(
            classify_resource_assignment(NetworkMode::Offline),
            NetDecision::Block
        );
        assert_eq!(
            classify_resource_assignment(NetworkMode::WanOnly),
            NetDecision::Permit
        );
        assert_eq!(
            classify_resource_assignment(NetworkMode::Tunnel),
            NetDecision::Permit
        );
    }
}
