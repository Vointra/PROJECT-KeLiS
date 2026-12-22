use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use kelis_common::{AlertEvent, FlowSketchKey, FlowSketchVal, INTERVAL_BUCKETS};
use rusqlite::{params, Connection, OptionalExtension};

use crate::asn::AsnDb;

#[derive(Clone, Debug)]
pub struct StoredFlowRow {
    pub lineage_hash: String,
    pub binary_inode: i64,
    pub comm: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub proto: u8,
    pub first_seen_unix: i64,
    pub last_seen_unix: i64,
    pub max_conn_dur_ms: i64,
    pub conn_count: i64,
    pub small_pkt_count: i64,
    pub tx_bytes: i64,
    pub flags: u32,
    pub hist: [i64; INTERVAL_BUCKETS],
}

pub struct StorageEngine {
    conn: Connection,
    prev_snapshots: HashMap<FlowSketchKey, FlowSketchVal>,
}

impl StorageEngine {
    pub fn open<P: AsRef<Path>>(db_path: P) -> anyhow::Result<Self> {
        if let Some(parent) = db_path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;

            CREATE TABLE IF NOT EXISTS flow_sketches (
                lineage_hash     TEXT NOT NULL,
                binary_inode     INTEGER NOT NULL,
                comm             TEXT NOT NULL DEFAULT '',
                dst_ip           TEXT NOT NULL,
                dst_port         INTEGER NOT NULL,
                proto            INTEGER NOT NULL,
                first_seen_unix  INTEGER NOT NULL,
                last_seen_unix   INTEGER NOT NULL,
                max_conn_dur_ms  INTEGER NOT NULL,
                conn_count       INTEGER NOT NULL,
                small_pkt_count  INTEGER NOT NULL,
                tx_bytes         INTEGER NOT NULL,
                flags            INTEGER NOT NULL,
                b0_lt10s         INTEGER NOT NULL,
                b1_10_60s        INTEGER NOT NULL,
                b2_1_15m         INTEGER NOT NULL,
                b3_15_60m        INTEGER NOT NULL,
                b4_1_4h          INTEGER NOT NULL,
                b5_4_12h         INTEGER NOT NULL,
                b6_gt12h         INTEGER NOT NULL,
                PRIMARY KEY (lineage_hash, binary_inode, dst_ip, dst_port, proto)
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id                   INTEGER PRIMARY KEY AUTOINCREMENT,
                observed_unix        INTEGER NOT NULL,
                comm                 TEXT NOT NULL,
                pid                  INTEGER NOT NULL,
                creator_pid          INTEGER NOT NULL,
                binary_inode         INTEGER NOT NULL,
                dst_ip               TEXT NOT NULL,
                dst_port             INTEGER NOT NULL,
                proto                INTEGER NOT NULL,
                alert_flags          INTEGER NOT NULL,
                current_lineage_hash TEXT NOT NULL,
                creator_lineage_hash TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS lineage_asn_history (
                lineage_hash    TEXT NOT NULL,
                binary_inode    INTEGER NOT NULL,
                asn             INTEGER NOT NULL,
                first_seen_unix INTEGER NOT NULL,
                last_seen_unix  INTEGER NOT NULL,
                total_conns     INTEGER NOT NULL,
                PRIMARY KEY (lineage_hash, binary_inode, asn)
            );
            ",
        )?;

        // Migrasi aman jika database Milestone 3 sudah terlanjur dibuat tanpa kolom comm
        let _ = conn.execute(
            "ALTER TABLE flow_sketches ADD COLUMN comm TEXT NOT NULL DEFAULT ''",
            [],
        );

        Ok(Self {
            conn,
            prev_snapshots: HashMap::new(),
        })
    }

    pub fn now_unix() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    pub fn record_alert(&self, ev: &AlertEvent, comm: &str) -> anyhow::Result<()> {
        let now = Self::now_unix();
        let ip = Ipv4Addr::from(ev.dst_ip_v4).to_string();
        self.conn.execute(
            "INSERT INTO alerts (
                observed_unix, comm, pid, creator_pid, binary_inode,
                dst_ip, dst_port, proto, alert_flags,
                current_lineage_hash, creator_lineage_hash
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                now,
                comm,
                ev.pid,
                ev.creator_pid,
                ev.binary_inode as i64,
                ip,
                ev.dst_port,
                ev.proto,
                ev.alert_flags,
                format!("{:016x}", ev.current_lineage_hash),
                format!("{:016x}", ev.creator_lineage_hash),
            ],
        )?;
        Ok(())
    }

    pub fn flush_sketches(
        &mut self,
        entries: &[(FlowSketchKey, FlowSketchVal)],
        asn_db: &AsnDb,
    ) -> anyhow::Result<usize> {
        let now = Self::now_unix();
        let tx = self.conn.transaction()?;
        let mut updated_rows = 0usize;

        for (k, v) in entries {
            let (d_conn, d_small, d_tx, d_hist, d_flags) = match self.prev_snapshots.get(k) {
                Some(prev)
                    if v.first_seen_ns == prev.first_seen_ns && v.conn_count >= prev.conn_count =>
                {
                    let mut dh = [0u32; INTERVAL_BUCKETS];
                    for i in 0..INTERVAL_BUCKETS {
                        dh[i] = v.interval_hist[i].saturating_sub(prev.interval_hist[i]);
                    }
                    (
                        v.conn_count.saturating_sub(prev.conn_count),
                        v.small_payload_count
                            .saturating_sub(prev.small_payload_count),
                        v.tx_bytes.saturating_sub(prev.tx_bytes),
                        dh,
                        v.flags & !prev.flags,
                    )
                }
                _ => (
                    v.conn_count,
                    v.small_payload_count,
                    v.tx_bytes,
                    v.interval_hist,
                    v.flags,
                ),
            };

            self.prev_snapshots.insert(*k, *v);

            if d_conn == 0 && d_tx == 0 && d_flags == 0 {
                continue;
            }

            let lineage_hex = format!("{:016x}", k.lineage_hash);
            let comm_str = String::from_utf8_lossy(&v.comm)
                .trim_end_matches('\0')
                .to_string();
            let ip_addr = Ipv4Addr::from(k.dst_ip_v4);
            let dst_ip = ip_addr.to_string();
            let max_dur_ms = (v.max_conn_duration_ns / 1_000_000) as i64;
            let kernel_span_secs =
                (v.last_seen_ns.saturating_sub(v.first_seen_ns) / 1_000_000_000) as i64;
            let first_seen = now.saturating_sub(kernel_span_secs);

            tx.execute(
                "INSERT INTO flow_sketches (
                    lineage_hash, binary_inode, comm, dst_ip, dst_port, proto,
                    first_seen_unix, last_seen_unix, max_conn_dur_ms,
                    conn_count, small_pkt_count, tx_bytes, flags,
                    b0_lt10s, b1_10_60s, b2_1_15m, b3_15_60m, b4_1_4h, b5_4_12h, b6_gt12h
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6,
                    ?7, ?8, ?9,
                    ?10, ?11, ?12, ?13,
                    ?14, ?15, ?16, ?17, ?18, ?19, ?20
                )
                ON CONFLICT(lineage_hash, binary_inode, dst_ip, dst_port, proto) DO UPDATE SET
                    comm            = CASE WHEN excluded.comm != '' THEN excluded.comm ELSE flow_sketches.comm END,
                    last_seen_unix  = excluded.last_seen_unix,
                    max_conn_dur_ms = MAX(flow_sketches.max_conn_dur_ms, excluded.max_conn_dur_ms),
                    conn_count      = flow_sketches.conn_count + excluded.conn_count,
                    small_pkt_count = flow_sketches.small_pkt_count + excluded.small_pkt_count,
                    tx_bytes        = flow_sketches.tx_bytes + excluded.tx_bytes,
                    flags           = (flow_sketches.flags | excluded.flags),
                    b0_lt10s        = flow_sketches.b0_lt10s + excluded.b0_lt10s,
                    b1_10_60s       = flow_sketches.b1_10_60s + excluded.b1_10_60s,
                    b2_1_15m        = flow_sketches.b2_1_15m + excluded.b2_1_15m,
                    b3_15_60m       = flow_sketches.b3_15_60m + excluded.b3_15_60m,
                    b4_1_4h         = flow_sketches.b4_1_4h  + excluded.b4_1_4h,
                    b5_4_12h        = flow_sketches.b5_4_12h + excluded.b5_4_12h,
                    b6_gt12h        = flow_sketches.b6_gt12h + excluded.b6_gt12h",
                params![
                    lineage_hex,
                    k.binary_inode as i64,
                    comm_str,
                    dst_ip,
                    k.dst_port,
                    k.proto,
                    first_seen,
                    now,
                    max_dur_ms,
                    d_conn,
                    d_small,
                    d_tx as i64,
                    v.flags,
                    d_hist[0],
                    d_hist[1],
                    d_hist[2],
                    d_hist[3],
                    d_hist[4],
                    d_hist[5],
                    d_hist[6],
                ],
            )?;

            if d_conn > 0 {
                let asn_info = asn_db.lookup(ip_addr);
                if asn_info.asn != 0 {
                    tx.execute(
                        "INSERT INTO lineage_asn_history (
                            lineage_hash, binary_inode, asn,
                            first_seen_unix, last_seen_unix, total_conns
                        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                        ON CONFLICT(lineage_hash, binary_inode, asn) DO UPDATE SET
                            last_seen_unix = excluded.last_seen_unix,
                            total_conns    = lineage_asn_history.total_conns + excluded.total_conns",
                        params![
                            lineage_hex,
                            k.binary_inode as i64,
                            asn_info.asn as i64,
                            first_seen,
                            now,
                            d_conn as i64,
                        ],
                    )?;
                }
            }

            updated_rows += 1;
        }

        tx.commit()?;
        Ok(updated_rows)
    }

    pub fn get_asn_age_days(&self, lineage_hash: &str, binary_inode: i64, asn: u32) -> f64 {
        let now = Self::now_unix();
        let first_seen: Option<i64> = self
            .conn
            .query_row(
                "SELECT first_seen_unix FROM lineage_asn_history
                 WHERE lineage_hash = ?1 AND binary_inode = ?2 AND asn = ?3",
                params![lineage_hash, binary_inode, asn as i64],
                |row| row.get(0),
            )
            .optional()
            .unwrap_or(None);

        match first_seen {
            Some(ts) if now > ts => (now - ts) as f64 / 86_400.0,
            _ => 0.0,
        }
    }

    pub fn fetch_candidate_flows(&self) -> anyhow::Result<Vec<StoredFlowRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT
                lineage_hash, binary_inode, comm, dst_ip, dst_port, proto,
                first_seen_unix, last_seen_unix, max_conn_dur_ms,
                conn_count, small_pkt_count, tx_bytes, flags,
                b0_lt10s, b1_10_60s, b2_1_15m, b3_15_60m, b4_1_4h, b5_4_12h, b6_gt12h
             FROM flow_sketches
             WHERE conn_count >= 4 OR max_conn_dur_ms >= 1800000 OR flags != 0",
        )?;

        let rows = stmt.query_map([], |r| {
            Ok(StoredFlowRow {
                lineage_hash: r.get(0)?,
                binary_inode: r.get(1)?,
                comm: r.get(2)?,
                dst_ip: r.get(3)?,
                dst_port: r.get::<_, u16>(4)?,
                proto: r.get::<_, u8>(5)?,
                first_seen_unix: r.get(6)?,
                last_seen_unix: r.get(7)?,
                max_conn_dur_ms: r.get(8)?,
                conn_count: r.get(9)?,
                small_pkt_count: r.get(10)?,
                tx_bytes: r.get(11)?,
                flags: r.get::<_, u32>(12)?,
                hist: [
                    r.get(13)?,
                    r.get(14)?,
                    r.get(15)?,
                    r.get(16)?,
                    r.get(17)?,
                    r.get(18)?,
                    r.get(19)?,
                ],
            })
        })?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn prune_old_records(&self, sketch_days: i64, asn_days: i64) -> anyhow::Result<()> {
        let now = Self::now_unix();
        self.conn.execute(
            "DELETE FROM flow_sketches WHERE last_seen_unix < ?1",
            params![now - sketch_days * 86_400],
        )?;
        self.conn.execute(
            "DELETE FROM lineage_asn_history WHERE last_seen_unix < ?1",
            params![now - asn_days * 86_400],
        )?;
        Ok(())
    }
}