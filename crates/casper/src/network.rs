//! Bounded, read-only network-namespace evidence. DNS targets are opt-in.
use crate::{
    collect::read_bounded,
    config::{Network, duration},
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Interface {
    pub name: String,
    pub admin_up: bool,
    pub carrier: Option<bool>,
    /// A bridge with no attached ports has no carrier by design (for example
    /// `docker0` with no running containers); it is idle, not failed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub idle_bridge: bool,
    pub rx_errors: u64,
    pub tx_errors: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Listener {
    pub protocol: String,
    pub address: IpAddr,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Snapshot {
    pub interfaces: Vec<Interface>,
    pub listeners: Vec<Listener>,
    pub dns: BTreeMap<String, Option<bool>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inferred_dependencies: Vec<crate::dependency_discovery::Endpoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inference_warnings: Vec<String>,
}

pub(crate) fn endpoint(text: &str, ipv6: bool) -> Result<(IpAddr, u16)> {
    let (address, port) = text.split_once(':').context("invalid socket endpoint")?;
    let port = u16::from_str_radix(port, 16)?;
    let address = if ipv6 {
        if address.len() != 32 {
            bail!("invalid IPv6 socket address");
        }
        let mut bytes = [0; 16];
        for (i, word) in address.as_bytes().as_chunks::<8>().0.iter().enumerate() {
            bytes[i * 4..i * 4 + 4].copy_from_slice(
                &u32::from_str_radix(std::str::from_utf8(word)?, 16)?.to_ne_bytes(),
            );
        }
        IpAddr::V6(Ipv6Addr::from(bytes))
    } else {
        if address.len() != 8 {
            bail!("invalid IPv4 socket address");
        }
        IpAddr::V4(Ipv4Addr::from(
            u32::from_str_radix(address, 16)?.to_ne_bytes(),
        ))
    };
    Ok((address, port))
}

pub fn parse_listeners(
    text: &str,
    protocol: &str,
    ipv6: bool,
    max: usize,
) -> Result<Vec<Listener>> {
    let mut listeners = Vec::new();
    for line in text.lines().skip(1) {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 4 {
            bail!("incomplete socket record");
        }
        let selected = if protocol == "tcp" {
            fields[3] == "0A"
        } else {
            fields[3] == "07"
        };
        if selected {
            let (address, port) = endpoint(fields[1], ipv6)?;
            if port == 0 {
                continue;
            }
            if listeners.len() == max {
                bail!("listener inventory exceeds configured limit");
            }
            listeners.push(Listener {
                protocol: protocol.into(),
                address,
                port,
            });
        }
    }
    Ok(listeners)
}

pub fn collect(proc_root: &Path, sys_root: &Path, config: &Network) -> Result<Snapshot> {
    let dev = read_bounded(&proc_root.join("net/dev"))?;
    let mut interfaces = Vec::new();
    for line in dev.lines().skip(2) {
        let (name, counters) = line.split_once(':').context("invalid interface record")?;
        let name = name.trim();
        if name.is_empty()
            || name.len() > 15
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        {
            bail!("unsupported interface name");
        }
        let counters: Vec<u64> = counters
            .split_whitespace()
            .map(str::parse)
            .collect::<std::result::Result<_, _>>()?;
        if counters.len() != 16 || interfaces.len() == config.max_interfaces {
            bail!("incomplete or excessive interface inventory");
        }
        let base = sys_root.join("class/net").join(name);
        let flags = read_bounded(&base.join("flags"))?;
        let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)?;
        let carrier = read_bounded(&base.join("carrier"))
            .ok()
            .and_then(|s| match s.trim() {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            });
        let idle_bridge = base.join("bridge").is_dir()
            && std::fs::read_dir(base.join("brif")).is_ok_and(|mut ports| ports.next().is_none());
        interfaces.push(Interface {
            name: name.into(),
            admin_up: flags & 1 != 0,
            carrier,
            idle_bridge,
            rx_errors: counters[2],
            tx_errors: counters[10],
        });
    }
    let mut listeners = Vec::new();
    for (file, protocol, ipv6) in [
        ("tcp", "tcp", false),
        ("tcp6", "tcp", true),
        ("udp", "udp", false),
        ("udp6", "udp", true),
    ] {
        let path = proc_root.join("net").join(file);
        // IPv6 can be disabled in the kernel, not merely empty.
        if ipv6 && !path.exists() {
            continue;
        }
        let text = read_bounded(&path)?;
        listeners.extend(parse_listeners(
            &text,
            protocol,
            ipv6,
            config.max_listeners.saturating_sub(listeners.len()),
        )?);
    }
    interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    listeners.sort();
    listeners.dedup();
    let dns = config
        .dns_names
        .iter()
        .map(|name| {
            Ok((
                name.clone(),
                crate::operational::resolve_name(name, duration(&config.dns_timeout)?),
            ))
        })
        .collect::<Result<_>>()?;
    Ok(Snapshot {
        interfaces,
        listeners,
        dns,
        inferred_dependencies: Vec::new(),
        inference_warnings: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interface_fixture_and_missing_data_limits() {
        let dir = tempfile::tempdir().unwrap();
        let proc = dir.path().join("proc");
        let sys = dir.path().join("sys");
        std::fs::create_dir_all(proc.join("net")).unwrap();
        std::fs::create_dir_all(sys.join("class/net/eth0")).unwrap();
        std::fs::write(
            proc.join("net/dev"),
            "header\nheader\n eth0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n",
        )
        .unwrap();
        std::fs::write(sys.join("class/net/eth0/flags"), "0x1003\n").unwrap();
        std::fs::write(sys.join("class/net/eth0/carrier"), "0\n").unwrap();
        for name in ["tcp", "udp"] {
            std::fs::write(proc.join("net").join(name), "header\n").unwrap();
        }
        let mut config = Network::default();
        let snapshot = collect(&proc, &sys, &config).unwrap();
        assert!(snapshot.interfaces[0].admin_up);
        assert_eq!(snapshot.interfaces[0].carrier, Some(false));
        assert!(!snapshot.interfaces[0].idle_bridge);
        std::fs::create_dir_all(sys.join("class/net/eth0/bridge")).unwrap();
        std::fs::create_dir_all(sys.join("class/net/eth0/brif")).unwrap();
        assert!(collect(&proc, &sys, &config).unwrap().interfaces[0].idle_bridge);
        std::fs::create_dir_all(sys.join("class/net/eth0/brif/veth0")).unwrap();
        assert!(!collect(&proc, &sys, &config).unwrap().interfaces[0].idle_bridge);
        assert_eq!(snapshot.interfaces[0].rx_errors, 3);
        assert_eq!(snapshot.interfaces[0].tx_errors, 11);
        assert!(snapshot.dns.is_empty());
        config.max_interfaces = 0;
        assert!(collect(&proc, &sys, &config).is_err());
        config.max_interfaces = 1;
        std::fs::remove_file(proc.join("net/tcp")).unwrap();
        assert!(collect(&proc, &sys, &config).is_err());
    }
    #[test]
    fn socket_addresses_states_and_caps() {
        let text = "header\n0: 0100007F:1F90 00000000:0000 0A\n1: 00000000:0035 00000000:0000 07\n2: 0100007F:1234 00000000:0000 01\n";
        let tcp = parse_listeners(text, "tcp", false, 10).unwrap();
        assert_eq!(tcp[0].address.to_string(), "127.0.0.1");
        assert_eq!(tcp[0].port, 8080);
        assert_eq!(tcp.len(), 1);
        assert_eq!(parse_listeners(text, "udp", false, 10).unwrap()[0].port, 53);
        assert!(parse_listeners(text, "tcp", false, 0).is_err());
        assert_eq!(
            endpoint("00000000000000000000000001000000:0035", true)
                .unwrap()
                .0
                .to_string(),
            "::1"
        );
        assert!(endpoint("bad:1234", true).is_err());
    }
}
