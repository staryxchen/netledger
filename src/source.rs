use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const DEFAULT_PROC_NET_DEV: &str = "/proc/net/dev";
const DEFAULT_SYS_CLASS_NET: &str = "/sys/class/net";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntityKey {
    Interface(String),
    Service(String),
}

impl fmt::Display for EntityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Interface(name) => write!(f, "interface:{name}"),
            Self::Service(unit) => write!(f, "service:{unit}"),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficBytes {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

impl TrafficBytes {
    pub const ZERO: Self = Self {
        rx_bytes: 0,
        tx_bytes: 0,
    };

    pub fn new(rx_bytes: u64, tx_bytes: u64) -> Self {
        Self { rx_bytes, tx_bytes }
    }

    pub fn is_zero(self) -> bool {
        self.rx_bytes == 0 && self.tx_bytes == 0
    }

    pub fn total(self) -> u64 {
        self.rx_bytes.saturating_add(self.tx_bytes)
    }

    pub fn add_assign(&mut self, other: Self) {
        self.rx_bytes = self.rx_bytes.saturating_add(other.rx_bytes);
        self.tx_bytes = self.tx_bytes.saturating_add(other.tx_bytes);
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcNetDevCounters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
}

impl ProcNetDevCounters {
    pub fn new(rx_bytes: u64, tx_bytes: u64, rx_packets: u64, tx_packets: u64) -> Self {
        Self {
            rx_bytes,
            tx_bytes,
            rx_packets,
            tx_packets,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawCounterSample {
    pub entity: EntityKey,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub generation_id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceError {
    pub message: String,
}

impl SourceError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SourceError {}

pub trait CounterSource {
    fn read_counters(&self) -> Result<Vec<RawCounterSample>, SourceError>;
}

#[derive(Debug, Clone)]
pub struct ProcNetDevSource {
    proc_net_dev: PathBuf,
    sys_class_net: PathBuf,
    interfaces: Vec<String>,
}

impl ProcNetDevSource {
    pub fn new(interfaces: Vec<String>) -> Self {
        Self {
            proc_net_dev: PathBuf::from(DEFAULT_PROC_NET_DEV),
            sys_class_net: PathBuf::from(DEFAULT_SYS_CLASS_NET),
            interfaces,
        }
    }

    #[cfg(test)]
    pub fn with_paths(
        proc_net_dev: PathBuf,
        sys_class_net: PathBuf,
        interfaces: Vec<String>,
    ) -> Self {
        Self {
            proc_net_dev,
            sys_class_net,
            interfaces,
        }
    }
}

impl CounterSource for ProcNetDevSource {
    fn read_counters(&self) -> Result<Vec<RawCounterSample>, SourceError> {
        let mut ifindex_before = Vec::with_capacity(self.interfaces.len());
        for iface in &self.interfaces {
            let ifindex_path = self.sys_class_net.join(iface).join("ifindex");
            ifindex_before.push(read_optional_ifindex(&ifindex_path)?);
        }

        let content = fs::read_to_string(&self.proc_net_dev).map_err(|err| {
            SourceError::new(format!(
                "failed to read '{}': {err}",
                self.proc_net_dev.display()
            ))
        })?;
        let parsed = parse_proc_net_dev(&content)?;

        let mut ifindex_after = Vec::with_capacity(self.interfaces.len());
        for iface in &self.interfaces {
            let ifindex_path = self.sys_class_net.join(iface).join("ifindex");
            ifindex_after.push(read_optional_ifindex(&ifindex_path)?);
        }

        Ok(collect_consistent_samples(
            &self.interfaces,
            &parsed,
            &ifindex_before,
            &ifindex_after,
        ))
    }
}

fn collect_consistent_samples(
    interfaces: &[String],
    parsed: &BTreeMap<String, ProcNetDevCounters>,
    ifindex_before: &[Option<u64>],
    ifindex_after: &[Option<u64>],
) -> Vec<RawCounterSample> {
    let mut samples = Vec::with_capacity(interfaces.len());
    for (idx, iface) in interfaces.iter().enumerate() {
        let (Some(before_id), Some(after_id)) = (
            ifindex_before.get(idx).copied().flatten(),
            ifindex_after.get(idx).copied().flatten(),
        ) else {
            continue;
        };
        // Discard sample if the interface was recreated mid-read so old counters are
        // never paired with a new generation_id.
        if before_id != after_id {
            continue;
        }
        let Some(counters) = parsed.get(iface) else {
            continue;
        };
        samples.push(RawCounterSample {
            entity: EntityKey::Interface(iface.clone()),
            rx_bytes: counters.rx_bytes,
            tx_bytes: counters.tx_bytes,
            rx_packets: counters.rx_packets,
            tx_packets: counters.tx_packets,
            generation_id: after_id,
        });
    }
    samples
}

fn read_optional_ifindex(path: &Path) -> Result<Option<u64>, SourceError> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(SourceError::new(format!(
                "failed to read '{}': {err}",
                path.display()
            )));
        }
    };
    let trimmed = raw.trim();
    let ifindex = trimmed.parse::<u64>().map_err(|err| {
        SourceError::new(format!(
            "invalid ifindex '{}' in '{}': {err}",
            trimmed,
            path.display()
        ))
    })?;
    Ok(Some(ifindex))
}

pub fn parse_proc_net_dev(
    content: &str,
) -> Result<BTreeMap<String, ProcNetDevCounters>, SourceError> {
    let mut map = BTreeMap::new();
    for (idx, line) in content.lines().enumerate() {
        if idx < 2 {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((name_part, stats_part)) = trimmed.split_once(':') else {
            return Err(SourceError::new(format!(
                "malformed /proc/net/dev line {}: missing ':'",
                idx + 1
            )));
        };
        let name = name_part.trim();
        if name.is_empty() {
            return Err(SourceError::new(format!(
                "malformed /proc/net/dev line {}: empty interface name",
                idx + 1
            )));
        }
        let fields: Vec<&str> = stats_part.split_ascii_whitespace().collect();
        if fields.len() < 16 {
            return Err(SourceError::new(format!(
                "malformed /proc/net/dev line {} for '{name}': expected 16 counters, got {}",
                idx + 1,
                fields.len()
            )));
        }
        let rx_bytes = fields[0].parse::<u64>().map_err(|err| {
            SourceError::new(format!(
                "invalid rx_bytes '{}' for '{name}': {err}",
                fields[0]
            ))
        })?;
        let rx_packets = fields[1].parse::<u64>().map_err(|err| {
            SourceError::new(format!(
                "invalid rx_packets '{}' for '{name}': {err}",
                fields[1]
            ))
        })?;
        let tx_bytes = fields[8].parse::<u64>().map_err(|err| {
            SourceError::new(format!(
                "invalid tx_bytes '{}' for '{name}': {err}",
                fields[8]
            ))
        })?;
        let tx_packets = fields[9].parse::<u64>().map_err(|err| {
            SourceError::new(format!(
                "invalid tx_packets '{}' for '{name}': {err}",
                fields[9]
            ))
        })?;
        map.insert(
            name.to_string(),
            ProcNetDevCounters::new(rx_bytes, tx_bytes, rx_packets, tx_packets),
        );
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::temp_dir;

    const SAMPLE_PROC_NET_DEV: &str = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 123456     100    0    0    0     0          0         0   123456     100    0    0    0     0       0          0
  eth0: 9876543210  50000    0    0    0     0          0         0 1234567890  40000    0    0    0     0       0          0
   wg0:     4096      10    0    0    0     0          0         0     8192      20    0    0    0     0       0          0
";

    #[test]
    fn parses_proc_net_dev_counters() {
        let parsed = parse_proc_net_dev(SAMPLE_PROC_NET_DEV).unwrap();
        assert_eq!(
            parsed.get("eth0"),
            Some(&ProcNetDevCounters::new(
                9_876_543_210,
                1_234_567_890,
                50_000,
                40_000
            ))
        );
        assert_eq!(
            parsed.get("wg0"),
            Some(&ProcNetDevCounters::new(4096, 8192, 10, 20))
        );
    }

    #[test]
    fn rejects_malformed_proc_net_dev_lines() {
        assert!(parse_proc_net_dev("h1\nh2\nbadline\n").is_err());
        assert!(
            parse_proc_net_dev("h1\nh2\n  : 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n").is_err()
        );
        assert!(parse_proc_net_dev("h1\nh2\neth0: 1 2 3\n").is_err());
        assert!(parse_proc_net_dev("h1\nh2\neth0: abc 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n").is_err());
        let rx_pkt_err =
            parse_proc_net_dev("h1\nh2\neth0: 0 bad 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n").unwrap_err();
        assert!(rx_pkt_err.message.contains("invalid rx_packets"));
        let tx_pkt_err =
            parse_proc_net_dev("h1\nh2\neth0: 0 0 0 0 0 0 0 0 0 -1 0 0 0 0 0 0\n").unwrap_err();
        assert!(tx_pkt_err.message.contains("invalid tx_packets"));
    }

    #[test]
    fn reads_configured_interfaces_and_skips_missing_ones() {
        let root = temp_dir("src");
        let proc_file = root.join("proc_net_dev");
        let sys_net = root.join("sys_class_net");
        fs::create_dir_all(sys_net.join("eth0")).unwrap();
        fs::create_dir_all(sys_net.join("wg0")).unwrap();
        fs::write(&proc_file, SAMPLE_PROC_NET_DEV).unwrap();
        fs::write(sys_net.join("eth0").join("ifindex"), "2\n").unwrap();
        // wg0 deliberately missing ifindex (e.g. torn down mid-read)

        let source = ProcNetDevSource::with_paths(
            proc_file,
            sys_net,
            vec!["eth0".to_string(), "wg0".to_string(), "eth9".to_string()],
        );
        let samples = source.read_counters().unwrap();
        let _ = fs::remove_dir_all(&root);

        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].entity, EntityKey::Interface("eth0".to_string()));
        assert_eq!(samples[0].rx_bytes, 9_876_543_210);
        assert_eq!(samples[0].tx_bytes, 1_234_567_890);
        assert_eq!(samples[0].rx_packets, 50_000);
        assert_eq!(samples[0].tx_packets, 40_000);
        assert_eq!(samples[0].generation_id, 2);
    }

    #[test]
    fn discards_sample_when_ifindex_changes_mid_read() {
        let parsed = parse_proc_net_dev(SAMPLE_PROC_NET_DEV).unwrap();
        let ifaces = vec!["eth0".to_string(), "wg0".to_string()];
        let samples =
            collect_consistent_samples(&ifaces, &parsed, &[Some(2), Some(5)], &[Some(7), Some(5)]);
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].entity, EntityKey::Interface("wg0".to_string()));
        assert_eq!(samples[0].rx_packets, 10);
        assert_eq!(samples[0].tx_packets, 20);
        assert_eq!(samples[0].generation_id, 5);
    }

    #[test]
    fn traffic_bytes_arithmetic_and_display() {
        let mut a = TrafficBytes::new(100, 200);
        assert!(!a.is_zero());
        assert_eq!(a.total(), 300);
        a.add_assign(TrafficBytes::new(50, 75));
        assert_eq!(a, TrafficBytes::new(150, 275));
        assert!(TrafficBytes::ZERO.is_zero());
        assert_eq!(
            EntityKey::Interface("eth0".to_string()).to_string(),
            "interface:eth0"
        );
        assert_eq!(
            EntityKey::Service("xray.service".to_string()).to_string(),
            "service:xray.service"
        );
    }
}
