use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::Path;

use kelis_common::{
    AlertEvent, FLAG_DUP2_SOCKET, FLAG_EXEC_TMP_SHM, FLAG_FD_DIVERGENCE, FLAG_IO_URING_NET,
    FLAG_MPROTECT_EXEC, FLAG_RAW_SOCKET, FLAG_REPARENTED_INIT, INTERVAL_BUCKETS,
};
use log::warn;
use serde::Serialize;

use crate::asn::AsnDb;
use crate::seeder::InodeResolver;
use crate::storage::{StorageEngine, StoredFlowRow};

#[derive(Clone, Copy, Debug)]
pub struct ScoringWeights {
    pub w_beacon: f64,
    pub w_div: f64,
    pub w_lolbin: f64,
    pub w_asn: f64,
    pub threshold: f64,
}

impl Default for ScoringWeights {
    fn default() -> Self {
        Self {
            w_beacon: 0.50,
            w_div: 0.20,
            w_lolbin: 0.15,
            w_asn: 0.15,
            threshold: 0.50,
        }
    }
}

#[derive(Serialize)]
struct JsonlAlert {
    ts_unix: i64,
    alert_kind: &'static str,
    detection_mode: &'static str,
    lineage_hash: String,
    creator_lineage_hash: Option<String>,
    comm: Option<String>,
    exe_path: Option<String>,
    pid: Option<u32>,
    creator_pid: Option<u32>,
    binary_inode: i64,
    dst_ip: String,
    dst_port: u16,
    proto: &'static str,
    asn: u32,
    asn_org: String,
    conn_count: i64,
    small_pkt_count: i64,
    tx_bytes: i64,
    interval_hist: Option<[i64; INTERVAL_BUCKETS]>,
    flags_hex: String,
    s_total: f64,
    s_beacon: f64,
    s_div: f64,
    s_lolbin: f64,
    s_asn_novelty: f64,
}

pub struct ScoringEngine {
    jsonl_file: File,
    weights: ScoringWeights,
    alerted_conns: HashMap<(String, i64, String, u16, u8), (i64, u32)>,
}

impl ScoringEngine {
    pub fn new<P: AsRef<Path>>(jsonl_path: P, weights: ScoringWeights) -> anyhow::Result<Self> {
        if let Some(parent) = jsonl_path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let jsonl_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(jsonl_path)?;

        Ok(Self {
            jsonl_file,
            weights,
            alerted_conns: HashMap::new(),
        })
    }

    fn proto_str(p: u8) -> &'static str {
        match p {
            6 => "TCP",
            17 => "UDP",
            255 => "RAW",
            _ => "OTHER",
        }
    }

    fn score_divergence(flags: u32) -> f64 {
        if (flags & (FLAG_FD_DIVERGENCE | FLAG_IO_URING_NET)) != 0 {
            1.0
        } else {
            0.0
        }
    }

    fn score_lolbin(flags: u32) -> f64 {
        let mut s: f64 = 0.0;
        if (flags & FLAG_EXEC_TMP_SHM) != 0 {
            s += 0.60;
        }
        if (flags & FLAG_RAW_SOCKET) != 0 {
            s += 0.60;
        }
        if (flags & FLAG_DUP2_SOCKET) != 0 {
            s += 0.60;
        }
        if (flags & FLAG_MPROTECT_EXEC) != 0 {
            s += 0.50;
        }
        if (flags & FLAG_REPARENTED_INIT) != 0 {
            s += 0.35;
        }
        s.min(1.0)
    }

    fn score_beacon(row: &StoredFlowRow) -> (f64, &'static str) {
        let mut s_cadence = 0.0;
        let mut cadence_label = "periodic_short_beacon";
        let hist_sum: i64 = row.hist.iter().sum();

        if row.conn_count >= 4 && hist_sum >= 3 {
            let total_h = hist_sum as f64;
            let mut entropy = 0.0;
            for &count in &row.hist {
                if count > 0 {
                    let p = count as f64 / total_h;
                    entropy -= p * p.ln();
                }
            }
            let max_entropy = (INTERVAL_BUCKETS as f64).ln();
            let c_hist = (1.0 - (entropy / max_entropy)).clamp(0.0, 1.0);

            let small_pkt_ratio = (row.small_pkt_count as f64 / row.conn_count as f64).min(1.0);
            let avg_tx = row.tx_bytes as f64 / row.conn_count as f64;
            let size_fit = if (150.0..=3000.0).contains(&avg_tx) {
                1.0
            } else if avg_tx > 3000.0 {
                (3000.0 / avg_tx).clamp(0.0, 1.0)
            } else {
                0.30
            };
            let r_small = 0.60 * small_pkt_ratio + 0.40 * size_fit;
            let sample_conf = (total_h / 4.0).min(1.0);

            let span_secs = (row.last_seen_unix - row.first_seen_unix).max(0) as f64;
            let avg_interval = span_secs / ((row.conn_count - 1).max(1) as f64);
            let burst_dampener = if avg_interval < 1.5 {
                (avg_interval / 1.5) * 0.40
            } else {
                1.0
            };

            let slow_intervals: i64 = row.hist[2..].iter().sum();
            if slow_intervals * 2 >= hist_sum {
                cadence_label = "slow_jitter_beacon";
            }

            s_cadence = sample_conf * burst_dampener * (0.55 * c_hist + 0.45 * r_small);
        }

        let mut s_long_conn = 0.0;
        if row.max_conn_dur_ms >= 1_800_000 && row.small_pkt_count >= 4 {
            let dur_factor = (row.max_conn_dur_ms as f64 / 7_200_000.0).clamp(0.0, 1.0);
            let dur_mins = (row.max_conn_dur_ms as f64 / 60_000.0).max(1.0);
            let bytes_per_min = row.tx_bytes as f64 / dur_mins;
            let low_rate_fit = if bytes_per_min <= 5_000.0 {
                1.0
            } else {
                (5_000.0 / bytes_per_min).clamp(0.0, 1.0)
            };
            s_long_conn = dur_factor * low_rate_fit;
        }

        if s_long_conn > s_cadence {
            (s_long_conn, "long_lived_c2_conn")
        } else {
            (s_cadence, cadence_label)
        }
    }

    fn append_jsonl(&mut self, rec: &JsonlAlert) -> anyhow::Result<()> {
        let line = serde_json::to_string(rec)?;
        writeln!(self.jsonl_file, "{}", line)?;
        self.jsonl_file.flush()?;
        Ok(())
    }

    pub fn write_instant_alert(
        &mut self,
        ev: &AlertEvent,
        comm: &str,
        asn_db: &AsnDb,
        resolver: &InodeResolver,
    ) -> anyhow::Result<()> {
        let ip = Ipv4Addr::from(ev.dst_ip_v4);
        let asn_info = asn_db.lookup(ip);
        let s_div = Self::score_divergence(ev.alert_flags);
        let s_lolbin = Self::score_lolbin(ev.alert_flags);
        let s_total = (0.65 * s_div + 0.65 * s_lolbin).clamp(0.65, 1.0);

        let rec = JsonlAlert {
            ts_unix: StorageEngine::now_unix(),
            alert_kind: "instant_kernel_anomaly",
            detection_mode: "ringbuf_realtime",
            lineage_hash: format!("{:016x}", ev.current_lineage_hash),
            creator_lineage_hash: Some(format!("{:016x}", ev.creator_lineage_hash)),
            comm: Some(comm.to_string()),
            exe_path: resolver.resolve(ev.binary_inode),
            pid: Some(ev.pid),
            creator_pid: Some(ev.creator_pid),
            binary_inode: ev.binary_inode as i64,
            dst_ip: ip.to_string(),
            dst_port: ev.dst_port,
            proto: Self::proto_str(ev.proto),
            asn: asn_info.asn,
            asn_org: asn_info.org,
            conn_count: 1,
            small_pkt_count: 0,
            tx_bytes: 0,
            interval_hist: None,
            flags_hex: format!("0x{:x}", ev.alert_flags),
            s_total: (s_total * 1000.0).round() / 1000.0,
            s_beacon: 0.0,
            s_div,
            s_lolbin,
            s_asn_novelty: 0.0,
        };
        self.append_jsonl(&rec)
    }

    pub fn evaluate_flows(
        &mut self,
        store: &StorageEngine,
        asn_db: &AsnDb,
        resolver: &InodeResolver,
    ) -> anyhow::Result<usize> {
        let candidates = store.fetch_candidate_flows()?;
        let mut triggered = 0usize;

        for row in candidates {
            let Ok(ip) = row.dst_ip.parse::<Ipv4Addr>() else {
                continue;
            };
            let asn_info = asn_db.lookup(ip);

            if asn_info.asn == 0 && row.flags == 0 {
                continue;
            }

            let (s_beacon, mode) = Self::score_beacon(&row);
            let s_div = Self::score_divergence(row.flags);
            let s_lolbin = Self::score_lolbin(row.flags);
            let s_asn_novelty = if asn_info.asn == 0 {
                0.0
            } else {
                let age_days =
                    store.get_asn_age_days(&row.lineage_hash, row.binary_inode, asn_info.asn);
                1.0 / (1.0 + age_days)
            };

            let s_total = self.weights.w_beacon * s_beacon
                + self.weights.w_div * s_div
                + self.weights.w_lolbin * s_lolbin
                + self.weights.w_asn * s_asn_novelty;

            if s_total >= self.weights.threshold {
                let flow_id = (
                    row.lineage_hash.clone(),
                    row.binary_inode,
                    row.dst_ip.clone(),
                    row.dst_port,
                    row.proto,
                );
                if let Some(&(prev_conns, prev_flags)) = self.alerted_conns.get(&flow_id) {
                    if row.conn_count <= prev_conns && row.flags == prev_flags {
                        continue;
                    }
                }
                self.alerted_conns.insert(flow_id, (row.conn_count, row.flags));

                let exe_path = resolver.resolve(row.binary_inode as u64);
                let comm_opt = if row.comm.is_empty() {
                    None
                } else {
                    Some(row.comm.clone())
                };

                warn!(
                    "[SCORE ALERT {:.3}] mode={} comm={:?} path={:?} inode={} dst={}:{} ({}) AS{} ({}) conns={} small_pkt={} flags=0x{:x} [beacon={:.2} asn_nov={:.2} div={:.2} lolbin={:.2}]",
                    s_total,
                    mode,
                    comm_opt.as_deref().unwrap_or("?"),
                    exe_path.as_deref().unwrap_or("?"),
                    row.binary_inode,
                    row.dst_ip,
                    row.dst_port,
                    Self::proto_str(row.proto),
                    asn_info.asn,
                    asn_info.org,
                    row.conn_count,
                    row.small_pkt_count,
                    row.flags,
                    s_beacon,
                    s_asn_novelty,
                    s_div,
                    s_lolbin
                );

                let rec = JsonlAlert {
                    ts_unix: StorageEngine::now_unix(),
                    alert_kind: "multi_factor_flow_score",
                    detection_mode: mode,
                    lineage_hash: row.lineage_hash,
                    creator_lineage_hash: None,
                    comm: comm_opt,
                    exe_path,
                    pid: None,
                    creator_pid: None,
                    binary_inode: row.binary_inode,
                    dst_ip: row.dst_ip,
                    dst_port: row.dst_port,
                    proto: Self::proto_str(row.proto),
                    asn: asn_info.asn,
                    asn_org: asn_info.org,
                    conn_count: row.conn_count,
                    small_pkt_count: row.small_pkt_count,
                    tx_bytes: row.tx_bytes,
                    interval_hist: Some(row.hist),
                    flags_hex: format!("0x{:x}", row.flags),
                    s_total: (s_total * 1000.0).round() / 1000.0,
                    s_beacon: (s_beacon * 1000.0).round() / 1000.0,
                    s_div,
                    s_lolbin,
                    s_asn_novelty: (s_asn_novelty * 1000.0).round() / 1000.0,
                };
                self.append_jsonl(&rec)?;
                triggered += 1;
            }
        }

        Ok(triggered)
    }
}