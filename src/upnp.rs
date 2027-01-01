//! Asks the router, over UPnP, whether its modem port is connected.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(2);
const MAX_REPLY: u64 = 256 * 1024;
const GATEWAY: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";

/// Some(true) if connected, Some(false) if not, None if the router won't say.
///
/// Some routers always claim to be connected, so only "not connected" is proof.
pub fn modem_port_connected(mac_ip: Ipv4Addr, router: Ipv4Addr) -> Option<bool> {
    let (addr, path) = discover(mac_ip, router).ok()??;
    port_status(addr, &path)
}

fn discover(mac_ip: Ipv4Addr, router: Ipv4Addr) -> io::Result<Option<(SocketAddrV4, String)>> {
    let socket = UdpSocket::bind((mac_ip, 0))?;
    socket.set_read_timeout(Some(Duration::from_millis(500)))?;
    let search = format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {GATEWAY}\r\n\r\n"
    );
    let mut buf = [0u8; 4096];
    for _ in 0..2 {
        socket.send_to(search.as_bytes(), "239.255.255.250:1900")?;
        let end = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < end {
            let Ok((n, from)) = socket.recv_from(&mut buf) else { continue };
            if from.ip() != router {
                continue;
            }
            // Only follow links that stay on the router.
            let found = location(&String::from_utf8_lossy(&buf[..n])).filter(|(a, _)| *a.ip() == router);
            if found.is_some() {
                return Ok(found);
            }
        }
    }
    Ok(None)
}

fn port_status(addr: SocketAddrV4, path: &str) -> Option<bool> {
    let description = http(addr, &format!("GET {path} HTTP/1.0\r\nHost: {addr}\r\n\r\n")).ok()?;
    let (service, control) = wan_service(&description)?;
    let control = control_path(&control)?;
    let body = format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
         <u:GetCommonLinkProperties xmlns:u=\"{service}\"></u:GetCommonLinkProperties></s:Body></s:Envelope>"
    );
    let request = format!(
        "POST {control} HTTP/1.0\r\nHost: {addr}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\n\
         SOAPAction: \"{service}#GetCommonLinkProperties\"\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    match tag(&http(addr, &request).ok()?, "NewPhysicalLinkStatus")? {
        "Up" => Some(true),
        "Down" => Some(false),
        _ => None,
    }
}

fn http(addr: SocketAddrV4, request: &str) -> io::Result<String> {
    let mut stream = TcpStream::connect_timeout(&SocketAddr::V4(addr), TIMEOUT)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    stream.write_all(request.as_bytes())?;
    let mut reply = Vec::new();
    // Keep what arrived even if the router is slow to hang up.
    let result = stream.take(MAX_REPLY).read_to_end(&mut reply);
    if reply.is_empty() {
        result?;
    }
    Ok(String::from_utf8_lossy(&reply).into_owned())
}

fn location(reply: &str) -> Option<(SocketAddrV4, String)> {
    let url = reply.lines().find_map(|l| {
        let (key, value) = l.split_once(':')?;
        key.trim().eq_ignore_ascii_case("location").then(|| value.trim())
    })?;
    let rest = url.strip_prefix("http://")?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let addr = host.parse().or_else(|_| host.parse().map(|ip| SocketAddrV4::new(ip, 80))).ok()?;
    Some((addr, format!("/{path}")))
}

fn wan_service(xml: &str) -> Option<(String, String)> {
    xml.split("<service>").skip(1).find_map(|s| {
        let kind = tag(s, "serviceType")?;
        kind.contains(":WANCommonInterfaceConfig:")
            .then(|| Some((kind.to_string(), tag(s, "controlURL")?.to_string())))?
    })
}

fn control_path(url: &str) -> Option<String> {
    let path = match url.strip_prefix("http://") {
        Some(rest) => rest.split_once('/')?.1,
        None => url.trim_start_matches('/'),
    };
    Some(format!("/{path}"))
}

fn tag<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let after = xml.split_once(&format!("<{name}>"))?.1;
    Some(after.split_once(&format!("</{name}>"))?.0.trim())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    const DESCRIPTION: &str = "<root><service><serviceType>urn:x:service:Layer3Forwarding:1</serviceType><controlURL>/ctl/L3F</controlURL></service>\
        <service><serviceType>urn:x:service:WANCommonInterfaceConfig:1</serviceType><controlURL>/ctl/If</controlURL></service></root>";

    #[test]
    fn reads_location() {
        let (addr, path) = location("HTTP/1.1 200 OK\r\nLocation: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n").unwrap();
        assert_eq!((addr.to_string().as_str(), path.as_str()), ("192.168.1.1:5000", "/rootDesc.xml"));
        assert_eq!(location("LOCATION: http://192.168.1.1").unwrap().0.port(), 80);
        assert!(location("HTTP/1.1 200 OK\r\n").is_none());
    }

    #[test]
    fn control_paths() {
        assert_eq!(control_path("/ctl/If").as_deref(), Some("/ctl/If"));
        assert_eq!(control_path("ctl/If").as_deref(), Some("/ctl/If"));
        assert_eq!(control_path("http://192.168.1.1:5000/ctl/If").as_deref(), Some("/ctl/If"));
    }

    /// Plays a router that answers the description, then the status request.
    fn fake_router(status: &'static str) -> Option<bool> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let SocketAddr::V4(addr) = listener.local_addr().unwrap() else { unreachable!() };
        let server = thread::spawn(move || {
            for (want, body) in [
                ("GET /rootDesc.xml ", DESCRIPTION.to_string()),
                ("POST /ctl/If ", format!("<NewPhysicalLinkStatus>{status}</NewPhysicalLinkStatus>")),
            ] {
                let (mut s, _) = listener.accept().unwrap();
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                // Read all of the request, so closing doesn't reset the connection.
                loop {
                    let n = s.read(&mut buf).unwrap();
                    got.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&got);
                    if n == 0 || text.ends_with("</s:Envelope>") || (text.starts_with("GET") && text.ends_with("\r\n\r\n")) {
                        break;
                    }
                }
                assert!(String::from_utf8_lossy(&got).starts_with(want));
                write!(s, "HTTP/1.0 200 OK\r\n\r\n{body}").unwrap();
            }
        });
        let result = port_status(addr, "/rootDesc.xml");
        server.join().unwrap();
        result
    }

    #[test]
    fn port_states() {
        assert_eq!(fake_router("Up"), Some(true));
        assert_eq!(fake_router("Down"), Some(false));
        assert_eq!(fake_router("Unavailable"), None);
    }
}
