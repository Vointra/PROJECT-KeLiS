use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::Ipv4Addr;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct AsnInfo {
    pub asn: u32,
    pub org: String,
}

#[derive(Clone, Debug)]
struct AsnRange {
    start_ip: u32,
    end_ip: u32,
    asn: u32,
    org: String,
}

pub struct AsnDb {
    ranges: Vec<AsnRange>,
}

impl AsnDb {
    pub fn load_or_default<P: AsRef<Path>>(tsv_path: Option<P>) -> Self {
        let mut ranges = Vec::new();

        if let Some(p) = tsv_path {
            if p.as_ref().exists() {
                if let Ok(loaded) = Self::parse_ip2asn_tsv(p.as_ref()) {
                    if !loaded.is_empty() {
                        ranges = loaded;
                    }
                }
            }
        }

        if ranges.is_empty() {
            ranges = Self::builtin_seed_ranges();
        }

        ranges.sort_by_key(|r| r.start_ip);
        Self { ranges }
    }

    /// Parser format standar ip2asn-v4.tsv: start_ip \t end_ip \t asn \t country \t org
    fn parse_ip2asn_tsv(path: &Path) -> anyhow::Result<Vec<AsnRange>> {
        let file = File::open(path)?;
        let reader = BufReader::new(file);
        let mut out = Vec::new();

        for line in reader.lines().map_while(Result::ok) {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() < 5 {
                continue;
            }
            let Ok(start) = parts[0].parse::<Ipv4Addr>() else { continue };
            let Ok(end) = parts[1].parse::<Ipv4Addr>() else { continue };
            let Ok(asn) = parts[2].parse::<u32>() else { continue };
            if asn == 0 {
                continue;
            }
            out.push(AsnRange {
                start_ip: u32::from(start),
                end_ip: u32::from(end),
                asn,
                org: parts[4].trim().to_string(),
            });
        }
        Ok(out)
    }

    fn cidr(base: [u8; 4], prefix: u8, asn: u32, org: &str) -> AsnRange {
        let ip = u32::from(Ipv4Addr::from(base));
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
        let start_ip = ip & mask;
        let end_ip = start_ip | !mask;
        AsnRange {
            start_ip,
            end_ip,
            asn,
            org: org.to_string(),
        }
    }

    fn builtin_seed_ranges() -> Vec<AsnRange> {
        vec![
            Self::cidr([3, 0, 0, 0], 8, 16509, "AMAZON-AWS"),
            Self::cidr([13, 64, 0, 0], 11, 8075, "MICROSOFT-AZURE"),
            Self::cidr([13, 96, 0, 0], 13, 8075, "MICROSOFT-AZURE"),
            Self::cidr([13, 104, 0, 0], 14, 8075, "MICROSOFT-CORP"),
            Self::cidr([20, 0, 0, 0], 8, 8075, "MICROSOFT-AZURE"),
            Self::cidr([34, 64, 0, 0], 10, 396982, "GOOGLE-CLOUD"),
            Self::cidr([52, 0, 0, 0], 8, 16509, "CLOUD-INFRA-BLOCK"),
            Self::cidr([104, 16, 0, 0], 12, 13335, "CLOUDFLARENET"),
            Self::cidr([140, 82, 112, 0], 20, 36459, "GITHUB"),
            Self::cidr([142, 250, 0, 0], 15, 15169, "GOOGLE"),
            Self::cidr([151, 101, 0, 0], 16, 54113, "FASTLY"),
            Self::cidr([172, 64, 0, 0], 13, 13335, "CLOUDFLARENET"),
        ]
    }

    pub fn lookup(&self, ip: Ipv4Addr) -> AsnInfo {
        // Khusus pengujian lab terisolasi (air-gapped VM): 127.0.0.2 disimulasikan sebagai ASN Cloud C2
        if ip == Ipv4Addr::new(127, 0, 0, 2) {
            return AsnInfo {
                asn: 64512,
                org: "LAB_SIM_CLOUD_C2".to_string(),
            };
        }

        if ip.is_loopback()
            || ip.is_private()
            || ip.is_link_local()
            || ip.is_multicast()
            || ip.is_unspecified()
        {
            return AsnInfo {
                asn: 0,
                org: "LOCAL_OR_PRIVATE".to_string(),
            };
        }

        let ip_u32 = u32::from(ip);
        let idx = self.ranges.partition_point(|r| r.start_ip <= ip_u32);
        if idx > 0 {
            let candidate = &self.ranges[idx - 1];
            if ip_u32 <= candidate.end_ip {
                return AsnInfo {
                    asn: candidate.asn,
                    org: candidate.org.clone(),
                };
            }
        }

        // Fallback deterministik per /16 jika TSV global belum diunduh
        let oct = ip.octets();
        AsnInfo {
            asn: 0xF000_0000 | (ip_u32 >> 16),
            org: format!("UNMAPPED_SLASH16_{}.{}", oct[0], oct[1]),
        }
    }
}