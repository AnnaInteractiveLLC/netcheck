//! Decides where the fault is from what the probes saw. No I/O here.

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Reach {
    Up,
    /// Answers, but drops a noticeable share of packets.
    Lossy,
    Down,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Link {
    /// Has an address and a route to a router.
    Ready,
    /// No Wi-Fi or Ethernet connection at all.
    Disconnected,
    /// Connected, but the router never handed out an address.
    NoAddress,
    /// Has an address but no router to send traffic to.
    NoRouter,
}

#[derive(Debug, Clone, Copy)]
pub struct Findings {
    pub link: Link,
    pub router: Reach,
    /// None when no modem address could be found. Many modems don't have one.
    pub modem: Option<Reach>,
    /// The router's own report on its modem port. None if it won't say.
    pub modem_port: Option<bool>,
    /// None when no ISP hop has been recorded for this network.
    pub isp: Option<Reach>,
    pub internet: Reach,
    pub dns: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Segment {
    MacToRouter,
    RouterToModem,
    ModemToIsp,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Verdict {
    Healthy,
    NotConnected,
    NoAddress,
    NoRouter,
    RouterDown,
    RouterToModem,
    /// The router says nothing is connected to its modem port.
    ModemPortDown,
    /// The modem can't be checked, but the router says it's connected.
    LikelyModemToIsp,
    /// Past the router, with nothing to say about the modem.
    PastRouter,
    ModemToIsp,
    /// The ISP's first hop answers, so the fault is deeper in their network.
    InsideIsp,
    Dns,
    Unstable(Segment),
}

pub fn decide(f: &Findings) -> Verdict {
    match f.link {
        Link::Disconnected => return Verdict::NotConnected,
        Link::NoAddress => return Verdict::NoAddress,
        Link::NoRouter => return Verdict::NoRouter,
        Link::Ready => {}
    }
    let down = |r: Reach| r == Reach::Down;

    // Work inwards: if something far away answers, everything before it works,
    // even if a nearer box ignores pings.
    match f.internet {
        Reach::Up if f.dns => return Verdict::Healthy,
        Reach::Up => return Verdict::Dns,
        Reach::Lossy => {
            return Verdict::Unstable(if f.router == Reach::Lossy {
                Segment::MacToRouter
            } else if f.modem == Some(Reach::Lossy) {
                Segment::RouterToModem
            } else {
                Segment::ModemToIsp
            })
        }
        Reach::Down => {}
    }
    if f.isp.is_some_and(|r| !down(r)) {
        Verdict::InsideIsp
    } else if f.modem.is_some_and(|r| !down(r)) {
        Verdict::ModemToIsp
    } else if f.modem_port == Some(false) {
        // The router told us this, so the router itself is fine.
        Verdict::ModemPortDown
    } else if down(f.router) && f.modem_port.is_none() {
        Verdict::RouterDown
    } else if f.modem.is_some() {
        Verdict::RouterToModem
    } else if f.modem_port == Some(true) {
        Verdict::LikelyModemToIsp
    } else {
        Verdict::PastRouter
    }
}

impl Verdict {
    pub fn exit_code(self) -> u8 {
        match self {
            Verdict::Healthy => 0,
            Verdict::NotConnected | Verdict::NoAddress | Verdict::NoRouter | Verdict::RouterDown => 1,
            Verdict::RouterToModem | Verdict::ModemPortDown | Verdict::PastRouter => 2,
            Verdict::ModemToIsp | Verdict::LikelyModemToIsp | Verdict::InsideIsp => 3,
            Verdict::Dns => 4,
            Verdict::Unstable(_) => 5,
        }
    }

    pub fn headline(self) -> &'static str {
        match self {
            Verdict::Healthy => "Everything is working.",
            Verdict::NotConnected => "The problem is between your Mac and the router: your Mac isn't connected to any network.",
            Verdict::NoAddress => "The problem is between your Mac and the router: you're connected, but the router didn't give your Mac an address.",
            Verdict::NoRouter => "The problem is between your Mac and the router: your Mac has an address but no router to send traffic to.",
            Verdict::RouterDown => "The problem is between your Mac and the router: the router isn't answering.",
            Verdict::RouterToModem => "The problem is likely between your router and modem: the router answers, the modem doesn't.",
            Verdict::ModemPortDown => "The problem is between your router and modem: the router says nothing is connected to its modem port.",
            Verdict::LikelyModemToIsp => "The problem is likely between your modem and your ISP: the router says the modem is connected, but I can't check the modem itself.",
            Verdict::PastRouter => "The problem is past your router, but I can't tell whether it's the modem or your ISP.",
            Verdict::ModemToIsp => "The problem is between your modem and your ISP: your router and modem both answer.",
            Verdict::InsideIsp => "The problem is inside your ISP's network: your equipment and their first hop both answer.",
            Verdict::Dns => "Your connection works, but looking up website names doesn't (DNS).",
            Verdict::Unstable(Segment::MacToRouter) => "Your connection is unstable, and packets are already being lost between your Mac and the router.",
            Verdict::Unstable(Segment::RouterToModem) => "Your connection is unstable, and packets start getting lost between your router and modem.",
            Verdict::Unstable(Segment::ModemToIsp) => "Your connection is unstable, and packets are being lost past your modem.",
        }
    }

    pub fn advice(self) -> &'static [&'static str] {
        match self {
            Verdict::Healthy => &[],
            Verdict::NotConnected => &[
                "Turn Wi-Fi on and join your network, or check the Ethernet cable.",
                "If your network isn't in the Wi-Fi list, the router is probably off: check its power.",
            ],
            Verdict::NoAddress | Verdict::NoRouter => &[
                "Turn Wi-Fi off and on, or unplug and replug the Ethernet cable.",
                "If other devices have the same problem, restart the router.",
            ],
            Verdict::RouterDown => &[
                "Turn Wi-Fi off and on, and move closer to the router.",
                "If other devices are offline too, restart the router.",
            ],
            Verdict::RouterToModem => &[
                "Check that the modem has power, and that the cable from it to the router's WAN port is firmly in.",
                "Restart the modem, wait until its lights settle, then restart the router.",
                "Some routers stop reaching the modem when the ISP drops. If the modem's online light is off or blinking, suspect the ISP.",
            ],
            Verdict::ModemPortDown => &[
                "Check that the modem has power.",
                "Unplug and replug the cable between the modem and the router's WAN port, or try another cable.",
            ],
            Verdict::LikelyModemToIsp => &[
                "Check the modem's lights. Online light off or blinking: suspect the ISP. No lights: it's the modem's power.",
                "Some routers say the modem is connected even when it isn't, so check that cable too.",
                "Restart the modem once. If that doesn't help, check for an outage or call your ISP.",
            ],
            Verdict::PastRouter => &[
                "Check the modem's lights. No power: it's the modem. Online light off or blinking: suspect the ISP.",
                "Check the cable between the modem and the router's WAN port.",
            ],
            Verdict::ModemToIsp => &[
                "Check the modem's online light and the cable coming in from the wall.",
                "Restart the modem once. If that doesn't help, check for an outage or call your ISP.",
            ],
            Verdict::InsideIsp => &["Nothing at home needs fixing. Check for an outage or call your ISP."],
            Verdict::Dns => &[
                "Restart the router, which usually handles name lookups.",
                "Or set your Mac's DNS server to 1.1.1.1 in System Settings > Network > Details > DNS.",
            ],
            Verdict::Unstable(Segment::MacToRouter) => &[
                "Move closer to the router, or connect by Ethernet and run this again.",
            ],
            Verdict::Unstable(Segment::RouterToModem) => &[
                "Reseat or replace the cable between the router and modem, then restart both.",
            ],
            Verdict::Unstable(Segment::ModemToIsp) => &[
                "Check that the ISP's cable is tight at the modem and the wall.",
                "If it keeps happening, call your ISP and tell them you see packet loss past the modem.",
            ],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Reach::*;

    const GOOD: Findings = Findings {
        link: Link::Ready,
        router: Up,
        modem: Some(Up),
        modem_port: None,
        isp: Some(Up),
        internet: Up,
        dns: true,
    };
    const ISP_OUT: Findings = Findings { isp: Some(Down), internet: Down, dns: false, ..GOOD };

    #[test]
    fn healthy() {
        assert_eq!(decide(&GOOD), Verdict::Healthy);
    }

    #[test]
    fn silent_boxes_dont_matter_when_the_internet_works() {
        assert_eq!(decide(&Findings { router: Down, modem: Some(Down), isp: None, ..GOOD }), Verdict::Healthy);
    }

    #[test]
    fn mac_side_faults() {
        let f = Findings { router: Down, modem: None, ..ISP_OUT };
        assert_eq!(decide(&f), Verdict::RouterDown);
        assert_eq!(decide(&Findings { link: Link::Disconnected, ..f }), Verdict::NotConnected);
        assert_eq!(decide(&Findings { link: Link::NoAddress, ..f }), Verdict::NoAddress);
        assert_eq!(decide(&Findings { link: Link::NoRouter, ..f }), Verdict::NoRouter);
    }

    #[test]
    fn modem_silent() {
        assert_eq!(decide(&Findings { modem: Some(Down), ..ISP_OUT }), Verdict::RouterToModem);
    }

    #[test]
    fn modem_without_an_address() {
        let f = Findings { modem: None, ..ISP_OUT };
        assert_eq!(decide(&Findings { internet: Up, dns: true, ..f }), Verdict::Healthy);
        assert_eq!(decide(&f), Verdict::PastRouter);
        assert_eq!(decide(&Findings { modem_port: Some(true), ..f }), Verdict::LikelyModemToIsp);
        assert_eq!(decide(&Findings { modem_port: Some(false), ..f }), Verdict::ModemPortDown);
    }

    #[test]
    fn a_port_report_proves_the_router_is_up() {
        let f = Findings { router: Down, modem: None, modem_port: Some(false), ..ISP_OUT };
        assert_eq!(decide(&f), Verdict::ModemPortDown);
    }

    #[test]
    fn isp_faults() {
        assert_eq!(decide(&ISP_OUT), Verdict::ModemToIsp);
        assert_eq!(decide(&Findings { isp: None, ..ISP_OUT }), Verdict::ModemToIsp);
        assert_eq!(decide(&Findings { isp: Some(Up), ..ISP_OUT }), Verdict::InsideIsp);
    }

    #[test]
    fn modem_answering_clears_a_router_that_ignores_pings() {
        assert_eq!(decide(&Findings { router: Down, ..ISP_OUT }), Verdict::ModemToIsp);
    }

    #[test]
    fn dns_only() {
        assert_eq!(decide(&Findings { dns: false, ..GOOD }), Verdict::Dns);
    }

    #[test]
    fn loss_is_blamed_on_the_first_lossy_segment() {
        let f = Findings { internet: Lossy, ..GOOD };
        assert_eq!(decide(&f), Verdict::Unstable(Segment::ModemToIsp));
        assert_eq!(decide(&Findings { modem: Some(Lossy), ..f }), Verdict::Unstable(Segment::RouterToModem));
        assert_eq!(decide(&Findings { router: Lossy, modem: Some(Lossy), ..f }), Verdict::Unstable(Segment::MacToRouter));
    }
}
