//! Readers for the output of macOS network commands. No I/O here.

use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PingStats {
    pub sent: u32,
    pub received: u32,
    pub avg_ms: Option<f64>,
}

impl PingStats {
    pub fn loss_percent(&self) -> u32 {
        if self.sent == 0 {
            return 100;
        }
        (self.sent - self.received.min(self.sent)) * 100 / self.sent
    }
}

pub fn ping(out: &str) -> Option<PingStats> {
    let summary = out.lines().find(|l| l.contains("packets transmitted"))?;
    let mut counts = summary
        .split(',')
        .filter_map(|part| part.split_whitespace().next()?.parse::<u32>().ok());
    let sent = counts.next()?;
    let received = counts.next()?;
    let avg_ms = out
        .lines()
        .find(|l| l.starts_with("round-trip"))
        .and_then(|l| l.split(" = ").nth(1))
        .and_then(|v| v.split('/').nth(1))
        .and_then(|v| v.parse().ok());
    Some(PingStats { sent, received, avg_ms })
}

#[derive(Debug, PartialEq, Default)]
pub struct Routes {
    /// Gateway and interface of the first default route on real hardware (enX).
    pub physical: Option<(Ipv4Addr, String)>,
    /// A VPN tunnel is carrying all or most traffic.
    pub vpn: bool,
}

pub fn routes(netstat: &str) -> Routes {
    let mut found = Routes::default();
    for line in netstat.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let (dest, gateway, iface) = (f[0], f[1], f[3]);
        // VPNs either replace the default route or split it into two halves.
        let catches_all = matches!(dest, "default" | "0/1" | "128.0/1");
        if catches_all && ["utun", "ppp", "ipsec"].iter().any(|p| iface.starts_with(p)) {
            found.vpn = true;
        }
        if dest == "default" && iface.starts_with("en") && found.physical.is_none() {
            if let Ok(ip) = gateway.parse() {
                found.physical = Some((ip, iface.to_string()));
            }
        }
    }
    found
}

#[derive(Debug, Clone, PartialEq)]
pub struct Interface {
    pub name: String,
    pub active: bool,
    pub ip: Option<Ipv4Addr>,
    pub mask: Option<Ipv4Addr>,
}

impl Interface {
    /// Is this address on the Mac's own network, not past the router?
    pub fn is_local(&self, other: Ipv4Addr) -> bool {
        match (self.ip, self.mask) {
            (Some(ip), Some(mask)) => u32::from(ip) & u32::from(mask) == u32::from(other) & u32::from(mask),
            _ => false,
        }
    }
}

pub fn interfaces(ifconfig: &str) -> Vec<Interface> {
    let mut all: Vec<Interface> = Vec::new();
    for line in ifconfig.lines() {
        if !line.starts_with(char::is_whitespace) {
            if let Some((name, _)) = line.split_once(": ") {
                all.push(Interface { name: name.into(), active: false, ip: None, mask: None });
            }
            continue;
        }
        let Some(current) = all.last_mut() else { continue };
        let line = line.trim();
        if line == "status: active" {
            current.active = true;
        } else if let Some(rest) = line.strip_prefix("inet ") {
            if current.ip.is_none() {
                let f: Vec<&str> = rest.split_whitespace().collect();
                current.ip = f.first().and_then(|s| s.parse().ok());
                current.mask = f
                    .iter()
                    .position(|w| *w == "netmask")
                    .and_then(|i| u32::from_str_radix(f.get(i + 1)?.trim_start_matches("0x"), 16).ok())
                    .map(Ipv4Addr::from);
            }
        }
    }
    all.retain(|i| i.name.starts_with("en"));
    all
}

/// Device name of the Wi-Fi port, from `networksetup -listallhardwareports`.
pub fn wifi_device(ports: &str) -> Option<String> {
    let mut lines = ports.lines().skip_while(|l| l.trim() != "Hardware Port: Wi-Fi");
    lines.next()?;
    Some(lines.next()?.trim().strip_prefix("Device: ")?.to_string())
}

pub fn arp_mac(out: &str) -> Option<String> {
    let mac = out.split(" at ").nth(1)?.split_whitespace().next()?;
    (mac.split(':').count() == 6).then(|| mac.to_string())
}

/// Hop number and address of every hop that answered.
fn hops(traceroute: &str) -> impl Iterator<Item = (u32, Ipv4Addr)> + '_ {
    traceroute.lines().filter_map(|l| {
        let mut f = l.split_whitespace();
        Some((f.next()?.parse().ok()?, f.next()?.parse().ok()?))
    })
}

/// First address past the router that isn't the modem.
pub fn first_isp_hop(traceroute: &str, router: Ipv4Addr, modem: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
    hops(traceroute).map(|(_, ip)| ip).find(|ip| *ip != router && Some(*ip) != modem)
}

/// The box right after the router, if its address is one used in homes.
///
/// ISPs use 10.x and 100.64.x for their own equipment, so those don't count.
pub fn modem_hop(traceroute: &str) -> Option<Ipv4Addr> {
    hops(traceroute)
        .find(|(n, _)| *n == 2)
        .map(|(_, ip)| ip)
        .filter(|ip| ip.octets()[..2] == [192, 168])
}

pub fn dig_answered(out: &str) -> bool {
    out.contains("status: NOERROR") && !out.contains("ANSWER: 0,") && out.contains("ANSWER: ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
    const MODEM: Ipv4Addr = Ipv4Addr::new(192, 168, 100, 1);

    #[test]
    fn ping_success() {
        let out = "3 packets transmitted, 3 packets received, 0.0% packet loss\n\
                   round-trip min/avg/max/stddev = 1.846/1.905/1.962/0.047 ms\n";
        let p = ping(out).unwrap();
        assert_eq!((p.sent, p.received, p.avg_ms), (3, 3, Some(1.905)));
        assert_eq!(p.loss_percent(), 0);
    }

    #[test]
    fn ping_total_loss() {
        let p = ping("Request timeout for icmp_seq 0\n\n3 packets transmitted, 0 packets received, 100.0% packet loss\n").unwrap();
        assert_eq!((p.received, p.avg_ms, p.loss_percent()), (0, None, 100));
    }

    #[test]
    fn ping_with_duplicates_and_garbage() {
        let p = ping("10 packets transmitted, 11 packets received, +1 duplicates, 0.0% packet loss").unwrap();
        assert_eq!(p.loss_percent(), 0);
        assert_eq!(ping("ping: sendto: No route to host"), None);
    }

    #[test]
    fn plain_default_route() {
        let r = routes("Destination Gateway Flags Netif Expire\ndefault 192.168.1.1 UGScg en0\n127 127.0.0.1 UCS lo0\n");
        assert_eq!(r, Routes { physical: Some((ROUTER, "en0".into())), vpn: false });
    }

    #[test]
    fn vpn_does_not_hide_the_router() {
        let full = routes("default link#20 UCSg utun4\ndefault 192.168.1.1 UGScIg en0\n");
        assert_eq!(full, Routes { physical: Some((ROUTER, "en0".into())), vpn: true });
        let split = routes("0/1 10.8.0.1 UGSc utun4\ndefault 192.168.1.1 UGScg en0\n128.0/1 10.8.0.1 UGSc utun4\n");
        assert!(split.vpn && split.physical.is_some());
    }

    #[test]
    fn no_default_route() {
        assert_eq!(routes("127 127.0.0.1 UCS lo0\n"), Routes::default());
    }

    #[test]
    fn reads_interfaces() {
        let out = "lo0: flags=8049<UP> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n\
                   en0: flags=8863<UP> mtu 1500\n\tinet6 fe80::1%en0 prefixlen 64\n\tinet 192.168.1.20 netmask 0xffffff00\n\tstatus: active\n\
                   en1: flags=8963<UP> mtu 1500\n\tstatus: inactive\n";
        let got = interfaces(out);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], Interface { name: "en0".into(), active: true, ip: Some(Ipv4Addr::new(192, 168, 1, 20)), mask: Some(Ipv4Addr::new(255, 255, 255, 0)) });
        assert!(got[0].is_local(Ipv4Addr::new(192, 168, 1, 254)));
        assert!(!got[0].is_local(MODEM) && !got[1].is_local(MODEM));
        assert!(!got[1].active && got[1].ip.is_none());
    }

    #[test]
    fn finds_wifi() {
        let out = "\nHardware Port: Thunderbolt Bridge\nDevice: bridge0\n\nHardware Port: Wi-Fi\nDevice: en0\nEthernet Address: 02:00:00:00:00:01\n";
        assert_eq!(wifi_device(out).as_deref(), Some("en0"));
        assert_eq!(wifi_device("Hardware Port: Ethernet\nDevice: en4\n"), None);
    }

    #[test]
    fn arp_entries() {
        assert_eq!(arp_mac("? (192.168.1.1) at 02:00:00:00:00:02 on en0 ifscope [ethernet]").as_deref(), Some("02:00:00:00:00:02"));
        assert_eq!(arp_mac("? (192.168.1.1) at (incomplete) on en0 ifscope [ethernet]"), None);
        assert_eq!(arp_mac("192.168.1.250 (192.168.1.250) -- no entry"), None);
    }

    #[test]
    fn isp_hop_skips_router_modem_and_silence() {
        let out = "traceroute to 1.1.1.1 (1.1.1.1), 5 hops max, 40 byte packets\n 1  192.168.1.1  2.5 ms\n 2  *\n 3  10.20.30.40  15.1 ms\n";
        assert_eq!(first_isp_hop(out, ROUTER, None), Some(Ipv4Addr::new(10, 20, 30, 40)));
        assert_eq!(first_isp_hop(" 1  192.168.1.1  2 ms\n 2  *\n", ROUTER, None), None);
        assert_eq!(first_isp_hop(" 1  192.168.1.1  2 ms\n 2  192.168.100.1  4 ms\n", ROUTER, Some(MODEM)), None);
    }

    #[test]
    fn modem_hop_is_second_and_home_style() {
        assert_eq!(modem_hop(" 1  192.168.1.1  2 ms\n 2  192.168.0.1  4 ms\n"), Some(Ipv4Addr::new(192, 168, 0, 1)));
        assert_eq!(modem_hop(" 1  192.168.1.1  2 ms\n 2  10.20.30.40  15 ms\n"), None);
        assert_eq!(modem_hop(" 1  192.168.1.1  2 ms\n 2  *\n 3  192.168.5.1  9 ms\n"), None);
    }

    #[test]
    fn dig_status() {
        assert!(dig_answered(";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0"));
        assert!(!dig_answered("status: NOERROR, id: 1\nQUERY: 1, ANSWER: 0, AUTHORITY: 0"));
        assert!(!dig_answered("status: SERVFAIL, id: 1\nQUERY: 1, ANSWER: 0, AUTHORITY: 0"));
        assert!(!dig_answered(";; connection timed out; no servers could be reached"));
    }
}
