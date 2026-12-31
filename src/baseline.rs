//! Remembers the addresses seen on the last good run, one file per router.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::{env, fs, io};

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Baseline {
    pub modem: Option<Ipv4Addr>,
    pub isp: Option<Ipv4Addr>,
}

impl Baseline {
    fn to_text(self, router: Ipv4Addr) -> String {
        let mut s = format!("router={router}\n");
        if let Some(ip) = self.modem {
            s += &format!("modem={ip}\n");
        }
        if let Some(ip) = self.isp {
            s += &format!("isp={ip}\n");
        }
        s
    }

    fn from_text(text: &str) -> Self {
        let get = |key: &str| {
            text.lines()
                .filter_map(|l| l.split_once('='))
                .find(|(k, _)| *k == key)
                .and_then(|(_, v)| v.trim().parse().ok())
        };
        Baseline { modem: get("modem"), isp: get("isp") }
    }
}

/// Keyed by the router's hardware address: many networks use 192.168.1.1.
fn path(router_mac: &str) -> Option<PathBuf> {
    let home = env::var_os("HOME")?;
    let file = format!("{}.txt", router_mac.replace(':', "-"));
    Some(PathBuf::from(home).join("Library/Application Support/netcheck").join(file))
}

pub fn load(router_mac: &str) -> Option<Baseline> {
    Some(Baseline::from_text(&fs::read_to_string(path(router_mac)?).ok()?))
}

pub fn save(router_mac: &str, router: Ipv4Addr, baseline: Baseline) -> io::Result<()> {
    let path = path(router_mac).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not set"))?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(path, baseline.to_text(router))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let router = Ipv4Addr::new(192, 168, 1, 1);
        for b in [
            Baseline { modem: Some(Ipv4Addr::new(192, 168, 100, 1)), isp: Some(Ipv4Addr::new(10, 0, 0, 1)) },
            Baseline::default(),
        ] {
            assert_eq!(Baseline::from_text(&b.to_text(router)), b);
        }
    }

    #[test]
    fn damaged_file_is_ignored() {
        assert_eq!(Baseline::from_text("modem=banana\n???"), Baseline::default());
    }
}
