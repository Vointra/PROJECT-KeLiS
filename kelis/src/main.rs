mod asn;
mod scorer;
mod seeder;
mod storage;

use std::net::Ipv4Addr;
use std::time::Duration;

use asn::AsnDb;
use aya::{
    maps::{HashMap as BpfHashMap, RingBuf},
    programs::{BtfTracePoint, Lsm, TracePoint},
    Btf, Ebpf,
};
use kelis_common::{
    AlertEvent, FlowSketchKey, FlowSketchVal, ProcessInfo, FLAG_DUP2_SOCKET, FLAG_EXEC_TMP_SHM,
    FLAG_FD_DIVERGENCE, FLAG_IO_URING_NET, FLAG_MPROTECT_EXEC, FLAG_RAW_SOCKET,
};
use log::{info, warn};
use scorer::{ScoringEngine, ScoringWeights};
use seeder::{seed_running_processes, InodeResolver};
use storage::StorageEngine;
use tokio::signal;

fn proto_name(p: u8) -> &'static str {
    match p {
        6 => "TCP",
        17 => "UDP",
        255 => "RAW",
        _ => "OTHER",
    }
}

fn try_attach_tp(ebpf: &mut Ebpf, prog_name: &str, category: &str, event: &str) {
    if let Some(prog) = ebpf.program_mut(prog_name) {
        if let Ok(tp) = TryInto::<&mut TracePoint>::try_into(prog) {
            if tp.load().is_ok() {
                if let Err(e) = tp.attach(category, event) {
                    warn!("Tracepoint {}:{} tidak tersedia di kernel ini: {}", category, event, e);
                }
            }
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

    let db_path = "./data/kelis_lineage.db";
    let alerts_jsonl = "./data/kelis_alerts.jsonl";
    let asn_tsv = "./data/ip2asn-v4.tsv";

    let asn_db = AsnDb::load_or_default(Some(asn_tsv));
    let mut resolver = InodeResolver::new();
    let mut store = StorageEngine::open(db_path)?;
    store.prune_old_records(14, 30)?;

    let mut scorer = ScoringEngine::new(alerts_jsonl, ScoringWeights::default())?;

    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/kelis"
    )))?;

    let btf = Btf::from_sys_fs()?;

    // 1. Attach Process Lifecycle & Memory Hygiene Hooks terlebih dahulu
    let tp_fork: &mut BtfTracePoint = ebpf.program_mut("sched_process_fork").unwrap().try_into()?;
    tp_fork.load("sched_process_fork", &btf)?;
    tp_fork.attach()?;

    let lsm_bprm: &mut Lsm = ebpf.program_mut("bprm_check_security").unwrap().try_into()?;
    lsm_bprm.load("bprm_check_security", &btf)?;
    lsm_bprm.attach()?;

    let lsm_mprotect: &mut Lsm = ebpf.program_mut("file_mprotect").unwrap().try_into()?;
    lsm_mprotect.load("file_mprotect", &btf)?;
    lsm_mprotect.attach()?;

    try_attach_tp(&mut ebpf, "sched_process_exec", "sched", "sched_process_exec");
    try_attach_tp(&mut ebpf, "sched_process_exit", "sched", "sched_process_exit");

    // 2. Seed proses yang sudah berjalan dari /proc ke SEED_LINEAGE_MAP
    {
        let mut seed_map: BpfHashMap<_, u32, ProcessInfo> =
            BpfHashMap::try_from(ebpf.map_mut("SEED_LINEAGE_MAP").unwrap())?;
        let seeded = seed_running_processes(&mut seed_map, &mut resolver);
        info!("Startup /proc seeding selesai: {} proses aktif dipetakan dengan inode asli.", seeded);
    }

    // 3. Attach Syscall Evasion Hooks (dup2/dup3 & io_uring)
    try_attach_tp(&mut ebpf, "sys_enter_dup2", "syscalls", "sys_enter_dup2");
    try_attach_tp(&mut ebpf, "sys_enter_dup3", "syscalls", "sys_enter_dup3");
    try_attach_tp(
        &mut ebpf,
        "sys_enter_io_uring_enter",
        "syscalls",
        "sys_enter_io_uring_enter",
    );
    try_attach_tp(
        &mut ebpf,
        "sys_exit_io_uring_enter",
        "syscalls",
        "sys_exit_io_uring_enter",
    );

    // 4. Attach Socket Lifecycle & Attribution BPF-LSM Hooks (Observe-Only)
    let lsm_free: &mut Lsm = ebpf.program_mut("sk_free_security").unwrap().try_into()?;
    lsm_free.load("sk_free_security", &btf)?;
    lsm_free.attach()?;

    let lsm_conn: &mut Lsm = ebpf.program_mut("socket_connect").unwrap().try_into()?;
    lsm_conn.load("socket_connect", &btf)?;
    lsm_conn.attach()?;

    let lsm_send: &mut Lsm = ebpf.program_mut("socket_sendmsg").unwrap().try_into()?;
    lsm_send.load("socket_sendmsg", &btf)?;
    lsm_send.attach()?;

    let init_alerts = scorer.evaluate_flows(&store, &asn_db, &resolver)?;
    if init_alerts > 0 {
        info!("Evaluasi histori SQLite mendeteksi {} kandidat flow.", init_alerts);
    }

    info!("Kelis Tahap A aktif penuh (Full Evasion Hooks + /proc Seeding). Tekan Ctrl+C untuk berhenti...");

    let mut ring_buf = RingBuf::try_from(ebpf.take_map("ALERT_RINGBUF").unwrap())?;
    let sketch_map: BpfHashMap<_, FlowSketchKey, FlowSketchVal> =
        BpfHashMap::try_from(ebpf.take_map("FLOW_SKETCH_MAP").unwrap())?;
    
    let path_map: BpfHashMap<_, u64, kelis_common::PathEntry> =
        BpfHashMap::try_from(ebpf.take_map("INODE_PATH_MAP").unwrap())?;

    let mut alert_tick = tokio::time::interval(Duration::from_millis(200));
    let mut flush_tick = tokio::time::interval(Duration::from_secs(15));

    loop {
        tokio::select! {
            _ = signal::ctrl_c() => {
                let entries: Vec<_> = sketch_map.iter().flatten().collect();
                let synced = store.flush_sketches(&entries, &asn_db)?;
                resolver.sync_kernel_paths(&path_map);
                let _ = scorer.evaluate_flows(&store, &asn_db, &resolver)?;
                info!("Flush akhir ({} baris) selesai. Kelis berhenti.", synced);
                break;
            }
            _ = alert_tick.tick() => {
                while let Some(item) = ring_buf.next() {
                    if item.len() >= std::mem::size_of::<AlertEvent>() {
                        let ev = unsafe { *(item.as_ptr() as *const AlertEvent) };
                        let comm = String::from_utf8_lossy(&ev.comm)
                            .trim_end_matches('\0')
                            .to_string();
                        resolver.observe_pid(ev.pid, ev.binary_inode);
                        resolver.sync_kernel_paths(&path_map);

                        let _ = store.record_alert(&ev, &comm);
                        let _ = scorer.write_instant_alert(&ev, &comm, &asn_db, &resolver);

                        let ip = Ipv4Addr::from(ev.dst_ip_v4);
                        let mut tags = Vec::new();
                        if (ev.alert_flags & FLAG_FD_DIVERGENCE) != 0 {
                            tags.push("FD_DIVERGENCE");
                        }
                        if (ev.alert_flags & FLAG_IO_URING_NET) != 0 {
                            tags.push("IO_URING_NET");
                        }
                        if (ev.alert_flags & FLAG_DUP2_SOCKET) != 0 {
                            tags.push("DUP2_SOCKET");
                        }
                        if (ev.alert_flags & FLAG_EXEC_TMP_SHM) != 0 {
                            tags.push("EXEC_TMP_SHM");
                        }
                        if (ev.alert_flags & FLAG_MPROTECT_EXEC) != 0 {
                            tags.push("MPROTECT_EXEC");
                        }
                        if (ev.alert_flags & FLAG_RAW_SOCKET) != 0 {
                            tags.push("RAW_SOCKET");
                        }
                        warn!(
                            "[INSTANT ALERT {:?}] comm={} path={:?} pid={} creator_pid={} inode={} dst={}:{} ({})",
                            tags,
                            comm,
                            resolver.resolve(ev.binary_inode).unwrap_or_else(|| "?".to_string()),
                            ev.pid,
                            ev.creator_pid,
                            ev.binary_inode,
                            ip,
                            ev.dst_port,
                            proto_name(ev.proto)
                        );
                    }
                }
            }
            _ = flush_tick.tick() => {
                let entries: Vec<_> = sketch_map.iter().flatten().collect();
                let synced = store.flush_sketches(&entries, &asn_db)?;
                resolver.sync_kernel_paths(&path_map);
                let scored = scorer.evaluate_flows(&store, &asn_db, &resolver)?;
                info!(
                    "[WAL SYNC] {} flow di LRU, {} delta disimpan, {} score-alert baru",
                    entries.len(),
                    synced,
                    scored
                );
            }
        }
    }

    Ok(())
}