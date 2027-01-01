mod baseline;
mod parse;
mod probe;
mod upnp;
mod verdict;

use baseline::Baseline;
use probe::Probe;
use std::io::IsTerminal;
use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::thread;
use verdict::{Findings, Link, Reach, Verdict};

const INTERNET: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];

const HELP: &str = "\
netcheck: find out where your internet connection is broken

Usage: netcheck [--modem <ip>]

  --modem <ip>   Your modem's address, if netcheck can't find it
  -h, --help     Show this help

Run it once while the internet works, so it can remember your modem and ISP.

Exit codes: 0 working, 1 Mac to router, 2 router to modem, 3 modem to ISP,
            4 name lookups (DNS), 5 unstable, 64 bad arguments";

enum Args {
    Help,
    Run { modem: Option<Ipv4Addr> },
}

fn parse_args(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut modem = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Args::Help),
            "--modem" => {
                let value = args.next().ok_or("--modem needs an address")?;
                modem = Some(value.parse().map_err(|_| format!("'{value}' is not an IPv4 address"))?);
            }
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    Ok(Args::Run { modem })
}

struct Printer {
    color: bool,
}

impl Printer {
    fn paint(&self, code: &str, text: &str) -> String {
        if self.color { format!("\x1b[{code}m{text}\x1b[0m") } else { text.to_string() }
    }

    fn step(&self, name: &str, reach: Reach, detail: &str) {
        let tag = match reach {
            Reach::Up => self.paint("32", "OK      "),
            Reach::Lossy => self.paint("33", "UNSTABLE"),
            Reach::Down => self.paint("31", "FAILED  "),
        };
        self.line(name, &tag, detail);
    }

    fn line(&self, name: &str, tag: &str, detail: &str) {
        println!("  {name:<9} {tag}  {detail}");
    }

    fn probe(&self, name: &str, ip: Ipv4Addr, p: &Probe) {
        self.step(name, p.reach, &format!("{ip}  {}", describe(p)));
    }
}

fn describe(p: &Probe) -> String {
    if p.via_tcp {
        return "ignores pings, but accepts connections".into();
    }
    match p.ping {
        Some(s) if s.received > 0 => {
            let time = s.avg_ms.map(|ms| format!("{ms:.0} ms, ")).unwrap_or_default();
            format!("{time}{}% loss", s.loss_percent())
        }
        _ => "no answer".into(),
    }
}

fn better(a: Reach, b: Reach) -> Reach {
    match (a, b) {
        (Reach::Up, _) | (_, Reach::Up) => Reach::Up,
        (Reach::Lossy, _) | (_, Reach::Lossy) => Reach::Lossy,
        _ => Reach::Down,
    }
}

fn diagnose(out: &Printer, modem_arg: Option<Ipv4Addr>) -> Verdict {
    let local = probe::local();
    let mut findings = Findings {
        link: local.link,
        router: Reach::Down,
        modem: None,
        modem_port: None,
        isp: None,
        internet: Reach::Down,
        dns: false,
    };

    let detail = match &local.iface {
        Some(i) => format!(
            "{} ({}), {}",
            if local.is_wifi { "Wi-Fi" } else { "Ethernet" },
            i.name,
            i.ip.map_or("no address".into(), |ip| format!("address {ip}")),
        ),
        None => "no Wi-Fi or Ethernet connection".into(),
    };
    let link_reach = if local.link == Link::Ready { Reach::Up } else { Reach::Down };
    out.step("Mac", link_reach, &detail);

    let (Link::Ready, Some(router), Some(iface)) = (local.link, local.router, &local.iface) else {
        return verdict::decide(&findings);
    };
    let (adapter, iface) = (iface, iface.name.as_str());
    if local.vpn {
        println!("            A VPN is on. If websites fail but this looks fine, turn it off and retry.");
    }

    let known = probe::router_mac(router).and_then(|mac| baseline::load(&mac));
    let isp = known.and_then(|b| b.isp);

    // All at once, so every step is measured under the same conditions.
    let (router_p, modem, port, isp_p, net_p, dns) = thread::scope(|s| {
        let router_t = s.spawn(|| probe::ping_or_tcp(router, iface, &[80, 443, 53], true));
        let modem_t = s.spawn(|| match modem_arg {
            Some(ip) => Some((ip, probe::ping_or_tcp(ip, iface, &[80, 443], false))),
            None => probe::find_modem(adapter, known.and_then(|b| b.modem), isp),
        });
        let port_t = s.spawn(|| upnp::modem_port_connected(adapter.ip?, router));
        let isp_t = isp.map(|ip| s.spawn(move || probe::ping(ip, iface)));
        let net_t = INTERNET.map(|ip| s.spawn(move || probe::ping_or_tcp(ip, iface, &[443], false)));
        let dns_t = s.spawn(probe::dns);
        (
            router_t.join().unwrap(),
            modem_t.join().unwrap(),
            port_t.join().unwrap(),
            isp_t.map(|t| t.join().unwrap()),
            net_t.map(|t| t.join().unwrap()),
            dns_t.join().unwrap(),
        )
    });
    // Read again: the pings may have only just taught the Mac this address.
    let mac = probe::router_mac(router);

    findings.router = router_p.reach;
    findings.modem = modem.as_ref().map(|(_, p)| p.reach);
    findings.modem_port = port;
    findings.isp = isp_p.as_ref().map(|p| p.reach);
    findings.internet = better(net_p[0].reach, net_p[1].reach);
    findings.dns = dns;

    out.probe("Router", router, &router_p);
    if router_p.reach == Reach::Down && mac.is_some() {
        println!("            Your Mac has a recent hardware address for it, so it may have only just stopped answering.");
    }
    print_modem(out, modem.as_ref(), port, findings.internet);
    if let (Some(ip), Some(p)) = (isp, &isp_p) {
        out.probe("ISP", ip, p);
    }
    for (ip, p) in INTERNET.iter().zip(&net_p) {
        out.probe("Internet", *ip, p);
    }
    out.step(
        "DNS",
        if dns { Reach::Up } else { Reach::Down },
        if dns { "names resolve" } else { "name lookups fail" },
    );

    let verdict = verdict::decide(&findings);
    if verdict == Verdict::Healthy {
        if let Some(mac) = mac {
            let modem = modem.filter(|(_, p)| p.reach != Reach::Down).map(|(ip, _)| ip);
            remember(&mac, router, modem, iface, known);
        }
    }
    verdict
}

fn print_modem(out: &Printer, modem: Option<&(Ipv4Addr, Probe)>, port: Option<bool>, internet: Reach) {
    let port = match port {
        Some(true) => "; router says it's connected",
        Some(false) => "; router says nothing is connected",
        None => "",
    };
    match modem {
        Some((ip, p)) if p.reach != Reach::Down => out.probe("Modem", *ip, p),
        // Traffic is getting through it, so it works whether or not it answers.
        _ if internet != Reach::Down => {
            out.step("Modem", Reach::Up, &format!("passing traffic, but has no address I can check{port}"))
        }
        Some((ip, _)) => out.step("Modem", Reach::Down, &format!("{ip}  no answer{port}")),
        None => out.line("Modem", &out.paint("33", "UNKNOWN "), &format!("no address I can check{port}")),
    }
}

fn remember(mac: &str, router: Ipv4Addr, modem: Option<Ipv4Addr>, iface: &str, old: Option<Baseline>) {
    // Only keep an ISP hop that answers pings; a silent one proves nothing later.
    let isp = probe::find_isp_hop(router, modem).filter(|ip| probe::ping(*ip, iface).reach != Reach::Down);
    let old = old.unwrap_or_default();
    // A modem that's silent while the internet works was replaced or hides its
    // address. Forget it, or the next outage would be blamed on it.
    let new = Baseline { modem, isp: isp.or(old.isp) };
    if let Err(e) = baseline::save(mac, router, new) {
        eprintln!("warning: could not save addresses for next time: {e}");
    }
}

fn main() -> ExitCode {
    let modem = match parse_args(std::env::args().skip(1)) {
        Ok(Args::Help) => {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
        Ok(Args::Run { modem }) => modem,
        Err(e) => {
            eprintln!("netcheck: {e}\n\n{HELP}");
            return ExitCode::from(64);
        }
    };
    let out = Printer { color: std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() };

    println!("Checking your connection. This takes up to 15 seconds.\n");
    let verdict = diagnose(&out, modem);
    println!("\n{}", out.paint("1", verdict.headline()));
    for (n, tip) in verdict.advice().iter().enumerate() {
        println!("  {}. {tip}", n + 1);
    }
    ExitCode::from(verdict.exit_code())
}
