//! Runs macOS's own network tools and turns the results into facts.

use crate::parse::{self, Interface, PingStats};
use crate::verdict::{Link, Reach};
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::time::Duration;

const TCP_TIMEOUT: Duration = Duration::from_secs(2);
/// One stray lost packet is normal on Wi-Fi; two in ten is not.
const LOSSY_PERCENT: u32 = 20;

fn run(program: &str, args: &[&str]) -> String {
    match Command::new(program).args(args).stdin(Stdio::null()).output() {
        Ok(out) => String::from_utf8_lossy(&out.stdout).into_owned(),
        Err(e) => {
            eprintln!("warning: could not run {program}: {e}");
            String::new()
        }
    }
}

pub struct Local {
    pub link: Link,
    pub iface: Option<Interface>,
    pub is_wifi: bool,
    pub router: Option<Ipv4Addr>,
    pub vpn: bool,
}

pub fn local() -> Local {
    let routes = parse::routes(&run("/usr/sbin/netstat", &["-rn", "-f", "inet"]));
    let wifi = parse::wifi_device(&run("/usr/sbin/networksetup", &["-listallhardwareports"]));
    let interfaces = parse::interfaces(&run("/sbin/ifconfig", &[]));
    let (router, route_iface) = routes.physical.unzip();
    let (link, iface) = classify(&interfaces, route_iface.as_deref(), wifi.as_deref());
    let is_wifi = iface.is_some() && iface.as_ref().map(|i| &i.name) == wifi.as_ref();
    Local { link, iface, is_wifi, router, vpn: routes.vpn }
}

/// Picks the interface that matters and says how far its setup got.
fn classify(all: &[Interface], route_iface: Option<&str>, wifi: Option<&str>) -> (Link, Option<Interface>) {
    let real_ip = |i: &Interface| i.ip.is_some_and(|ip| !ip.is_link_local());
    let mut active = all.iter().filter(|i| i.active);

    if let Some(i) = active.clone().find(|i| Some(i.name.as_str()) == route_iface && real_ip(i)) {
        return (Link::Ready, Some(i.clone()));
    }
    if let Some(i) = active.clone().find(|i| real_ip(i)) {
        return (Link::NoRouter, Some(i.clone()));
    }
    // Some Macs show internal enX ports as active with no address, so without
    // an address only the Wi-Fi port counts as a connection.
    match active.find(|i| i.ip.is_some() || Some(i.name.as_str()) == wifi) {
        Some(i) => (Link::NoAddress, Some(i.clone())),
        None => (Link::Disconnected, None),
    }
}

/// What a set of checks against one address showed.
pub struct Probe {
    pub reach: Reach,
    pub ping: Option<PingStats>,
    /// It ignored pings but answered a TCP connection.
    pub via_tcp: bool,
}

pub fn ping(ip: Ipv4Addr, iface: &str) -> Probe {
    // -b pins the ping to the real interface, so a VPN can't carry it.
    let out = run(
        "/sbin/ping",
        &["-n", "-c", "10", "-i", "0.2", "-t", "4", "-b", iface, &ip.to_string()],
    );
    let ping = parse::ping(&out);
    Probe { reach: reach(ping), ping, via_tcp: false }
}

fn reach(ping: Option<PingStats>) -> Reach {
    match ping {
        Some(p) if p.received == 0 => Reach::Down,
        Some(p) if p.loss_percent() >= LOSSY_PERCENT => Reach::Lossy,
        Some(_) => Reach::Up,
        None => Reach::Down,
    }
}

/// Ping, then try TCP ports if nothing came back.
///
/// `refused_counts`: a refused connection proves the box is there. Only true
/// for the router; past it, the router itself may send the refusal.
pub fn ping_or_tcp(ip: Ipv4Addr, iface: &str, ports: &[u16], refused_counts: bool) -> Probe {
    let mut probe = ping(ip, iface);
    if probe.reach == Reach::Down
        && ports.iter().any(|&port| {
            match TcpStream::connect_timeout(&SocketAddr::from((ip, port)), TCP_TIMEOUT) {
                Ok(_) => true,
                Err(e) => refused_counts && e.kind() == ErrorKind::ConnectionRefused,
            }
        })
    {
        probe.reach = Reach::Up;
        probe.via_tcp = true;
    }
    probe
}

pub fn router_mac(ip: Ipv4Addr) -> Option<String> {
    parse::arp_mac(&run("/usr/sbin/arp", &["-n", &ip.to_string()]))
}

/// Uses dig because it skips the Mac's DNS cache, which can hide a failure.
pub fn dns() -> bool {
    ["example.com", "apple.com"]
        .iter()
        .any(|name| parse::dig_answered(&run("/usr/bin/dig", &["+time=2", "+tries=1", name, "A"])))
}

pub fn find_isp_hop(router: Ipv4Addr, modem: Ipv4Addr) -> Option<Ipv4Addr> {
    let out = run("/usr/sbin/traceroute", &["-n", "-m", "5", "-q", "1", "-w", "1", "1.1.1.1"]);
    parse::first_isp_hop(&out, router, modem)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, active: bool, ip: Option<[u8; 4]>) -> Interface {
        Interface { name: name.into(), active, ip: ip.map(Ipv4Addr::from) }
    }

    #[test]
    fn link_states() {
        let home = Some([192, 168, 1, 20]);
        let case = |i: Interface, route| classify(&[iface("en4", true, None), i], route, Some("en0")).0;
        assert_eq!(case(iface("en0", true, home), Some("en0")), Link::Ready);
        assert_eq!(case(iface("en0", true, home), None), Link::NoRouter);
        assert_eq!(case(iface("en0", true, Some([169, 254, 3, 4])), None), Link::NoAddress);
        assert_eq!(case(iface("en0", true, None), None), Link::NoAddress);
        assert_eq!(case(iface("en0", false, None), None), Link::Disconnected);
    }

    #[test]
    fn loss_thresholds() {
        let r = |received| reach(Some(PingStats { sent: 10, received, avg_ms: None }));
        assert_eq!([r(10), r(9), r(8), r(1), r(0)], [Reach::Up, Reach::Up, Reach::Lossy, Reach::Lossy, Reach::Down]);
        assert_eq!(reach(None), Reach::Down);
    }
}
