#![no_std]
#![no_main]

mod vmlinux;

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_task,
        bpf_get_current_uid_gid, bpf_ktime_get_ns, bpf_probe_read_kernel,
        bpf_probe_read_kernel_str_bytes,
    },
    macros::{btf_tracepoint, lsm, map, tracepoint},
    maps::{HashMap, LruHashMap, RingBuf},
    programs::{BtfTracePointContext, LsmContext, TracePointContext},
};
use kelis_common::{
    mix_canonical_hash, AlertEvent, FlowSketchKey, FlowSketchVal, LineageKey, PathEntry,
    ProcessInfo, SocketOwner, FLAG_DUP2_SOCKET, FLAG_EXEC_TMP_SHM, FLAG_FD_DIVERGENCE,
    FLAG_IO_URING_NET, FLAG_MPROTECT_EXEC, FLAG_RAW_SOCKET, FLAG_REPARENTED_INIT,
    INTERVAL_BUCKETS,
};
use vmlinux::{
    file, linux_binprm, sock, sockaddr, sockaddr_in, socket, task_struct, vm_area_struct,
};

const AF_INET: u16 = 2;
const SOCK_STREAM: i16 = 1;
const SOCK_DGRAM: i16 = 2;
const SOCK_RAW: i16 = 3;
const S_IFMT: u16 = 0xF000;
const S_IFSOCK: u16 = 0xC000;
const PROT_EXEC: u64 = 0x4;

#[map]
static PROCESS_LINEAGE_MAP: HashMap<LineageKey, ProcessInfo> =
    HashMap::with_max_entries(16_384, 0);

/// Diisi oleh userspace saat startup dari /proc, lalu dipromosikan ke PROCESS_LINEAGE_MAP
#[map]
static SEED_LINEAGE_MAP: HashMap<u32, ProcessInfo> = HashMap::with_max_entries(16_384, 0);

/// Melacak thread yang sedang mengeksekusi syscall io_uring_enter secara inline
#[map]
static IN_IO_URING_MAP: LruHashMap<u64, u8> = LruHashMap::with_max_entries(4_096, 0);

#[map]
static SOCKET_OWNER_MAP: LruHashMap<u64, SocketOwner> =
    LruHashMap::with_max_entries(32_768, 0);

#[map]
static FLOW_SKETCH_MAP: LruHashMap<FlowSketchKey, FlowSketchVal> =
    LruHashMap::with_max_entries(16_384, 0);

#[map]
static ALERT_RINGBUF: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[map]
static INODE_PATH_MAP: LruHashMap<u64, PathEntry> = LruHashMap::with_max_entries(8_192, 0);

#[inline(always)]
fn anchor_hash_from_comm(comm: &[u8; 16], pid: u32) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    h ^= pid as u64;
    h = h.wrapping_mul(0x100000001b3);
    let mut i = 0;
    while i < 16 {
        h ^= comm[i] as u64;
        h = h.wrapping_mul(0x100000001b3);
        i += 1;
    }
    h
}

#[inline(always)]
fn interval_to_bucket(delta_ns: u64) -> usize {
    let secs = delta_ns / 1_000_000_000;
    if secs < 10 {
        0
    } else if secs < 60 {
        1
    } else if secs < 900 {
        2
    } else if secs < 3_600 {
        3
    } else if secs < 14_400 {
        4
    } else if secs < 43_200 {
        5
    } else {
        6
    }
}

#[inline(always)]
fn emit_alert_fields(
    ts_ns: u64,
    pid: u32,
    creator_pid: u32,
    current_lineage_hash: u64,
    creator_lineage_hash: u64,
    binary_inode: u64,
    dst_ip_v4: u32,
    dst_port: u16,
    proto: u8,
    alert_flags: u32,
    comm: [u8; 16],
) {
    if let Some(mut entry) = ALERT_RINGBUF.reserve::<AlertEvent>(0) {
        entry.write(AlertEvent {
            ts_ns,
            pid,
            creator_pid,
            current_lineage_hash,
            creator_lineage_hash,
            binary_inode,
            dst_ip_v4,
            dst_port,
            proto,
            _pad: 0,
            alert_flags,
            _pad2: 0,
            comm,
        });
        entry.submit(0);
    }
}

/// Memeriksa apakah operasi soket saat ini dieksekusi melalui io_uring
/// (baik inline di dalam io_uring_enter, async worker io-wrk-*, maupun SQPOLL iou-sqp-*)
#[inline(always)]
fn is_current_io_uring_context() -> bool {
    let pid_tgid = bpf_get_current_pid_tgid();
    if unsafe { IN_IO_URING_MAP.get(&pid_tgid) }.is_some() {
        return true;
    }
    if let Ok(raw_comm) = bpf_get_current_comm() {
        if &raw_comm[0..7] == b"io-wrk-" || &raw_comm[0..7] == b"iou-sqp" {
            return true;
        }
    }
    false
}

#[inline(always)]
fn resolve_leader(task: *const task_struct) -> *const task_struct {
    if task.is_null() {
        return task;
    }
    if let Ok(leader) = unsafe { bpf_probe_read_kernel(&(*task).group_leader) } {
        if !leader.is_null() {
            return leader;
        }
    }
    task
}

#[inline(always)]
fn ensure_task_lineage(raw_task: *const task_struct) -> Result<(LineageKey, ProcessInfo), i64> {
    let task = resolve_leader(raw_task);
    if task.is_null() {
        return Err(-1);
    }
    let pid = unsafe { bpf_probe_read_kernel(&(*task).tgid)? as u32 };
    let start_time_ns = unsafe { bpf_probe_read_kernel(&(*task).start_time)? };
    let key = LineageKey {
        pid,
        _pad: 0,
        start_time_ns,
    };

    if let Some(existing) = unsafe { PROCESS_LINEAGE_MAP.get(&key) } {
        return Ok((key, *existing));
    }

    // Promosikan data seeding /proc jika proses sudah berjalan sebelum Kelis dimulai
    if let Some(seeded) = unsafe { SEED_LINEAGE_MAP.get(&pid) } {
        let info = *seeded;
        let _ = PROCESS_LINEAGE_MAP.insert(&key, &info, 0);
        let _ = SEED_LINEAGE_MAP.remove(&pid);
        return Ok((key, info));
    }

    let comm_i8 = unsafe { bpf_probe_read_kernel(&(*task).comm)? };
    let comm: [u8; 16] = unsafe { core::mem::transmute(comm_i8) };

    let mut ppid: u32 = 0;
    let mut parent_lineage_hash: u64 = 0;
    let mut lolbin_flags: u32 = 0;

    if let Ok(raw_parent) = unsafe { bpf_probe_read_kernel(&(*task).real_parent) } {
        let parent = resolve_leader(raw_parent);
        if !parent.is_null() {
            ppid = unsafe { bpf_probe_read_kernel(&(*parent).tgid).unwrap_or(0) as u32 };
            let p_start = unsafe { bpf_probe_read_kernel(&(*parent).start_time).unwrap_or(0) };
            let p_key = LineageKey {
                pid: ppid,
                _pad: 0,
                start_time_ns: p_start,
            };
            if let Some(p_info) = unsafe { PROCESS_LINEAGE_MAP.get(&p_key) } {
                parent_lineage_hash = p_info.lineage_hash;
            } else if let Some(p_seed) = unsafe { SEED_LINEAGE_MAP.get(&ppid) } {
                parent_lineage_hash = p_seed.lineage_hash;
            } else if ppid > 0 {
                let p_comm_i8 =
                    unsafe { bpf_probe_read_kernel(&(*parent).comm).unwrap_or([0; 16]) };
                let p_comm: [u8; 16] = unsafe { core::mem::transmute(p_comm_i8) };
                parent_lineage_hash = anchor_hash_from_comm(&p_comm, ppid);
            }
            if ppid == 1 && pid > 1 {
                lolbin_flags |= FLAG_REPARENTED_INIT;
            }
        }
    }

    let lineage_hash = if parent_lineage_hash != 0 {
        anchor_hash_from_comm(&comm, ppid) ^ parent_lineage_hash
    } else {
        anchor_hash_from_comm(&comm, pid)
    };

    let info = ProcessInfo {
        ppid,
        uid: bpf_get_current_uid_gid() as u32,
        dev_id: 0,
        lolbin_flags,
        lineage_hash,
        parent_lineage_hash,
        binary_inode: 0,
        comm,
    };

    let _ = PROCESS_LINEAGE_MAP.insert(&key, &info, 0);
    Ok((key, info))
}

#[btf_tracepoint(function = "sched_process_fork")]
pub fn sched_process_fork(ctx: BtfTracePointContext) -> i32 {
    let _ = try_sched_process_fork(ctx);
    0
}

fn try_sched_process_fork(ctx: BtfTracePointContext) -> Result<i32, i64> {
    let parent: *const task_struct = ctx.arg(0);
    let child: *const task_struct = ctx.arg(1);
    if parent.is_null() || child.is_null() {
        return Ok(0);
    }

    let p_tgid = unsafe { bpf_probe_read_kernel(&(*parent).tgid)? as u32 };
    let c_tgid = unsafe { bpf_probe_read_kernel(&(*child).tgid)? as u32 };
    if p_tgid == c_tgid {
        return Ok(0);
    }

    let (_, p_info) = ensure_task_lineage(parent)?;
    let c_leader = resolve_leader(child);
    let c_start = unsafe { bpf_probe_read_kernel(&(*c_leader).start_time)? };
    let c_key = LineageKey {
        pid: c_tgid,
        _pad: 0,
        start_time_ns: c_start,
    };

    let c_info = ProcessInfo {
        ppid: p_tgid,
        uid: p_info.uid,
        dev_id: p_info.dev_id,
        lolbin_flags: p_info.lolbin_flags,
        lineage_hash: p_info.lineage_hash,
        parent_lineage_hash: p_info.lineage_hash,
        binary_inode: p_info.binary_inode,
        comm: p_info.comm,
    };
    let _ = PROCESS_LINEAGE_MAP.insert(&c_key, &c_info, 0);
    Ok(0)
}

#[lsm(hook = "bprm_check_security")]
pub fn bprm_check_security(ctx: LsmContext) -> i32 {
    let _ = try_bprm_check(ctx);
    0
}

fn try_bprm_check(ctx: LsmContext) -> Result<i32, i64> {
    let bprm: *const linux_binprm = ctx.arg(0);
    if bprm.is_null() {
        return Ok(0);
    }

    let task = unsafe { bpf_get_current_task() as *const task_struct };
    let (key, mut info) = ensure_task_lineage(task)?;

    let mut binary_inode: u64 = 0;
    let mut dev_id: u32 = 0;
    if let Ok(file_ptr) = unsafe { bpf_probe_read_kernel(&(*bprm).file) } {
        if !file_ptr.is_null() {
            if let Ok(inode_ptr) = unsafe { bpf_probe_read_kernel(&(*file_ptr).f_inode) } {
                if !inode_ptr.is_null() {
                    binary_inode =
                        unsafe { bpf_probe_read_kernel(&(*inode_ptr).i_ino).unwrap_or(0) as u64 };
                    if let Ok(sb_ptr) = unsafe { bpf_probe_read_kernel(&(*inode_ptr).i_sb) } {
                        if !sb_ptr.is_null() {
                            dev_id = unsafe {
                                bpf_probe_read_kernel(&(*sb_ptr).s_dev).unwrap_or(0) as u32
                            };
                        }
                    }
                }
            }
        }
    }

    let mut path_buf = [0u8; 64];
    if let Ok(fname_ptr) = unsafe { bpf_probe_read_kernel(&(*bprm).filename) } {
        if !fname_ptr.is_null() {
            let _ =
                unsafe { bpf_probe_read_kernel_str_bytes(fname_ptr as *const u8, &mut path_buf) };
        }
    }
    if &path_buf[0..5] == b"/tmp/" || &path_buf[0..9] == b"/dev/shm/" {
        info.lolbin_flags |= FLAG_EXEC_TMP_SHM;
    }
    if binary_inode != 0 && path_buf[0] != 0 {
        let _ = INODE_PATH_MAP.insert(&binary_inode, &PathEntry { path: path_buf }, 0);
    }

    let base_parent = if info.parent_lineage_hash != 0 {
        info.parent_lineage_hash
    } else {
        info.lineage_hash
    };

    info.dev_id = dev_id;
    info.binary_inode = binary_inode;
    info.lineage_hash = mix_canonical_hash(base_parent, dev_id, binary_inode);
    info.uid = bpf_get_current_uid_gid() as u32;

    let _ = PROCESS_LINEAGE_MAP.insert(&key, &info, 0);
    Ok(0)
}

/// Deteksi pemetaan memori anonim executable (shellcode / reflective loader)
#[lsm(hook = "file_mprotect")]
pub fn file_mprotect(ctx: LsmContext) -> i32 {
    let _ = try_file_mprotect(ctx);
    0 // WAJIB 0: observe-only
}

fn try_file_mprotect(ctx: LsmContext) -> Result<i32, i64> {
    let vma: *const vm_area_struct = ctx.arg(0);
    let prot: u64 = ctx.arg(2);
    if vma.is_null() || (prot & PROT_EXEC) == 0 {
        return Ok(0);
    }

    // Hanya tandai VMA anonim (vm_file == NULL), bukan pemuatan library .so normal dari disk
    let vm_file = unsafe { bpf_probe_read_kernel(&(*vma).vm_file)? };
    if !vm_file.is_null() {
        return Ok(0);
    }

    let task = unsafe { bpf_get_current_task() as *const task_struct };
    let (key, _) = ensure_task_lineage(task)?;
    if let Some(info_ptr) = PROCESS_LINEAGE_MAP.get_ptr_mut(&key) {
        unsafe {
            (*info_ptr).lolbin_flags |= FLAG_MPROTECT_EXEC;
        }
    }
    Ok(0)
}

/// Pelacak konteks eksekusi inline io_uring_enter
#[tracepoint]
pub fn sys_enter_io_uring_enter(_ctx: TracePointContext) -> u32 {
    let pid_tgid = bpf_get_current_pid_tgid();
    let val: u8 = 1;
    let _ = IN_IO_URING_MAP.insert(&pid_tgid, &val, 0);
    0
}

#[tracepoint]
pub fn sys_exit_io_uring_enter(_ctx: TracePointContext) -> u32 {
    let pid_tgid = bpf_get_current_pid_tgid();
    let _ = IN_IO_URING_MAP.remove(&pid_tgid);
    0
}

/// Pemeriksa pengalihan soket AF_INET ke stdin/stdout/stderr (pola reverse shell dup2/dup3)
#[inline(always)]
fn handle_dup_syscall(ctx: &TracePointContext) -> Result<(), i64> {
    let oldfd = unsafe { ctx.read_at::<u64>(16)? } as u32;
    let newfd = unsafe { ctx.read_at::<u64>(24)? } as u32;
    if newfd > 2 || oldfd == newfd {
        return Ok(());
    }

    let raw_task = unsafe { bpf_get_current_task() as *const task_struct };
    if raw_task.is_null() {
        return Ok(());
    }

    // Telusuri task->files->fdt->fd[oldfd] untuk memastikan oldfd benar-benar soket AF_INET
    let files = unsafe { bpf_probe_read_kernel(&(*raw_task).files)? };
    if files.is_null() {
        return Ok(());
    }
    let fdt = unsafe { bpf_probe_read_kernel(&(*files).fdt)? };
    if fdt.is_null() {
        return Ok(());
    }
    let max_fds = unsafe { bpf_probe_read_kernel(&(*fdt).max_fds)? };
    if oldfd >= max_fds {
        return Ok(());
    }
    let fd_arr = unsafe { bpf_probe_read_kernel(&(*fdt).fd)? };
    if fd_arr.is_null() {
        return Ok(());
    }
    let file_ptr: *mut file = unsafe { bpf_probe_read_kernel(fd_arr.add(oldfd as usize))? };
    if file_ptr.is_null() {
        return Ok(());
    }
    let inode_ptr = unsafe { bpf_probe_read_kernel(&(*file_ptr).f_inode)? };
    if inode_ptr.is_null() {
        return Ok(());
    }
    let i_mode = unsafe { bpf_probe_read_kernel(&(*inode_ptr).i_mode)? };
    if (i_mode & S_IFMT) != S_IFSOCK {
        return Ok(());
    }

    let sock_ptr = unsafe { bpf_probe_read_kernel(&(*file_ptr).private_data)? } as *const socket;
    if sock_ptr.is_null() {
        return Ok(());
    }
    let sk = unsafe { bpf_probe_read_kernel(&(*sock_ptr).sk)? };
    if sk.is_null() {
        return Ok(());
    }
    let family = unsafe { bpf_probe_read_kernel(&(*sk).__sk_common.skc_family)? };
    if family != AF_INET {
        return Ok(()); // Abaikan soket AF_UNIX (mis. systemd-journald / IPC lokal)
    }

    let (lkey, mut pinfo) = ensure_task_lineage(raw_task)?;
    pinfo.lolbin_flags |= FLAG_DUP2_SOCKET;
    if let Some(info_ptr) = PROCESS_LINEAGE_MAP.get_ptr_mut(&lkey) {
        unsafe {
            (*info_ptr).lolbin_flags |= FLAG_DUP2_SOCKET;
        }
    }

    // Jika soket sudah terhubung (connect() sebelum dup2()), kirim alert instan dengan IP/Port tujuan
    let sk_ptr = sk as u64;
    let mut alert_target: Option<SocketOwner> = None;
    if let Some(owner_ptr) = SOCKET_OWNER_MAP.get_ptr_mut(&sk_ptr) {
        unsafe {
            if ((*owner_ptr).flags & FLAG_DUP2_SOCKET) == 0 {
                (*owner_ptr).flags |= FLAG_DUP2_SOCKET;
                alert_target = Some(*owner_ptr);
            }
        }
    }

    if let Some(owner) = alert_target {
        let now_ns = unsafe { bpf_ktime_get_ns() };
        emit_alert_fields(
            now_ns,
            lkey.pid,
            owner.creator_pid,
            pinfo.lineage_hash,
            owner.creator_lineage_hash,
            pinfo.binary_inode,
            owner.dst_ip_v4,
            owner.dst_port,
            owner.proto,
            pinfo.lolbin_flags | FLAG_DUP2_SOCKET,
            pinfo.comm,
        );

        let skey = FlowSketchKey {
            lineage_hash: owner.creator_lineage_hash,
            binary_inode: owner.creator_inode,
            dst_ip_v4: owner.dst_ip_v4,
            dst_port: owner.dst_port,
            proto: owner.proto,
            _pad: 0,
        };
        if let Some(val) = FLOW_SKETCH_MAP.get_ptr_mut(&skey) {
            unsafe {
                (*val).flags |= FLAG_DUP2_SOCKET;
            }
        }
    }

    Ok(())
}

#[tracepoint]
pub fn sys_enter_dup2(ctx: TracePointContext) -> u32 {
    let _ = handle_dup_syscall(&ctx);
    0
}

#[tracepoint]
pub fn sys_enter_dup3(ctx: TracePointContext) -> u32 {
    let _ = handle_dup_syscall(&ctx);
    0
}

#[tracepoint]
pub fn sched_process_exec(_ctx: TracePointContext) -> u32 {
    let raw_task = unsafe { bpf_get_current_task() as *const task_struct };
    let task = resolve_leader(raw_task);
    if !task.is_null() {
        let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
        if let Ok(start_time_ns) = unsafe { bpf_probe_read_kernel(&(*task).start_time) } {
            let key = LineageKey {
                pid,
                _pad: 0,
                start_time_ns,
            };
            if let Some(info) = PROCESS_LINEAGE_MAP.get_ptr_mut(&key) {
                if let Ok(comm) = bpf_get_current_comm() {
                    unsafe {
                        (*info).comm = comm;
                    }
                }
            }
        }
    }
    0
}

#[tracepoint]
pub fn sched_process_exit(_ctx: TracePointContext) -> u32 {
    let pid_tgid = bpf_get_current_pid_tgid();
    let tid = pid_tgid as u32;
    let tgid = (pid_tgid >> 32) as u32;
    let _ = IN_IO_URING_MAP.remove(&pid_tgid);

    if tid != tgid {
        return 0;
    }
    let _ = SEED_LINEAGE_MAP.remove(&tgid);

    let raw_task = unsafe { bpf_get_current_task() as *const task_struct };
    let task = resolve_leader(raw_task);
    if !task.is_null() {
        if let Ok(start_time_ns) = unsafe { bpf_probe_read_kernel(&(*task).start_time) } {
            let key = LineageKey {
                pid: tgid,
                _pad: 0,
                start_time_ns,
            };
            let _ = PROCESS_LINEAGE_MAP.remove(&key);
        }
    }
    0
}

#[lsm(hook = "sk_free_security")]
pub fn sk_free_security(ctx: LsmContext) -> i32 {
    let sk: *const sock = ctx.arg(0);
    if !sk.is_null() {
        let sk_ptr = sk as u64;
        let _ = SOCKET_OWNER_MAP.remove(&sk_ptr);
    }
    0
}

#[lsm(hook = "socket_connect")]
pub fn socket_connect(ctx: LsmContext) -> i32 {
    let _ = try_socket_connect(ctx);
    0
}

fn try_socket_connect(ctx: LsmContext) -> Result<i32, i64> {
    let sock_ptr: *const socket = ctx.arg(0);
    let addr_ptr: *const sockaddr = ctx.arg(1);
    if sock_ptr.is_null() || addr_ptr.is_null() {
        return Ok(0);
    }

    let sa_family = unsafe { bpf_probe_read_kernel(&(*addr_ptr).sa_family)? };
    if sa_family != AF_INET {
        return Ok(0);
    }

    let sock_type = unsafe { bpf_probe_read_kernel(&(*sock_ptr).type_)? };
    let proto: u8 = match sock_type {
        SOCK_STREAM => 6,
        SOCK_DGRAM => 17,
        SOCK_RAW => 255,
        _ => return Ok(0),
    };

    let addr_in = unsafe { bpf_probe_read_kernel(addr_ptr as *const sockaddr_in)? };
    let dst_ip_v4 = u32::from_be(addr_in.sin_addr.s_addr);
    let dst_port = u16::from_be(addr_in.sin_port);

    if dst_port == 0 && sock_type != SOCK_RAW {
        return Ok(0);
    }

    let sk_ptr = unsafe { bpf_probe_read_kernel(&(*sock_ptr).sk)? } as u64;
    if sk_ptr == 0 {
        return Ok(0);
    }

    let task = unsafe { bpf_get_current_task() as *const task_struct };
    let (lkey, mut pinfo) = ensure_task_lineage(task)?;
    if sock_type == SOCK_RAW {
        pinfo.lolbin_flags |= FLAG_RAW_SOCKET;
    }
    if is_current_io_uring_context() {
        pinfo.lolbin_flags |= FLAG_IO_URING_NET;
    }

    let now_ns = unsafe { bpf_ktime_get_ns() };
    
    if proto == 6 {
        if let Some(prev) = unsafe { SOCKET_OWNER_MAP.get(&sk_ptr) } {
            if prev.dst_ip_v4 == dst_ip_v4 && prev.dst_port == dst_port {
                return Ok(0); // Abaikan retry non-blocking / io-wq pada soket TCP yang sama
            }
        }
    }   

    let owner = SocketOwner {
        creator_pid: lkey.pid,
        flags: pinfo.lolbin_flags,
        creator_lineage_hash: pinfo.lineage_hash,
        creator_inode: pinfo.binary_inode,
        connect_ts_ns: now_ns,
        dst_ip_v4,
        dst_port,
        proto,
        _pad: 0,
    };
    let _ = SOCKET_OWNER_MAP.insert(&sk_ptr, &owner, 0);

    let instant_mask =
        FLAG_EXEC_TMP_SHM | FLAG_RAW_SOCKET | FLAG_IO_URING_NET | FLAG_DUP2_SOCKET;
    if (pinfo.lolbin_flags & instant_mask) != 0 {
        emit_alert_fields(
            now_ns,
            lkey.pid,
            lkey.pid,
            pinfo.lineage_hash,
            pinfo.lineage_hash,
            pinfo.binary_inode,
            dst_ip_v4,
            dst_port,
            proto,
            pinfo.lolbin_flags,
            pinfo.comm,
        );
    }

    let skey = FlowSketchKey {
        lineage_hash: pinfo.lineage_hash,
        binary_inode: pinfo.binary_inode,
        dst_ip_v4,
        dst_port,
        proto,
        _pad: 0,
    };

    if let Some(val) = FLOW_SKETCH_MAP.get_ptr_mut(&skey) {
        unsafe {
            let delta = now_ns.saturating_sub((*val).last_seen_ns);
            let b = interval_to_bucket(delta);
            if b < INTERVAL_BUCKETS {
                (*val).interval_hist[b] = (*val).interval_hist[b].saturating_add(1);
            }
            (*val).last_seen_ns = now_ns;
            (*val).conn_count = (*val).conn_count.saturating_add(1);
            (*val).flags |= pinfo.lolbin_flags;
            (*val).comm = pinfo.comm;
        }
    } else {
        let new_val = FlowSketchVal {
            first_seen_ns: now_ns,
            last_seen_ns: now_ns,
            max_conn_duration_ns: 0,
            conn_count: 1,
            small_payload_count: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            interval_hist: [0u32; INTERVAL_BUCKETS],
            flags: pinfo.lolbin_flags,
            comm: pinfo.comm,
        };
        let _ = FLOW_SKETCH_MAP.insert(&skey, &new_val, 0);
    }

    Ok(0)
}

#[lsm(hook = "socket_sendmsg")]
pub fn socket_sendmsg(ctx: LsmContext) -> i32 {
    let _ = try_socket_sendmsg(ctx);
    0
}

fn try_socket_sendmsg(ctx: LsmContext) -> Result<i32, i64> {
    let sock_ptr: *const socket = ctx.arg(0);
    let size: i32 = ctx.arg(2);
    if sock_ptr.is_null() || size <= 0 {
        return Ok(0);
    }

    let sk_ptr = unsafe { bpf_probe_read_kernel(&(*sock_ptr).sk)? } as u64;
    if sk_ptr == 0 {
        return Ok(0);
    }

    let task = unsafe { bpf_get_current_task() as *const task_struct };
    let (lkey, pinfo) = ensure_task_lineage(task)?;
    let now_ns = unsafe { bpf_ktime_get_ns() };
    let via_uring = is_current_io_uring_context();

    let mut owner_copy: Option<SocketOwner> = None;
    let mut alert_reason_flags: u32 = 0;

    if let Some(owner_ptr) = SOCKET_OWNER_MAP.get_ptr_mut(&sk_ptr) {
        unsafe {
            if lkey.pid != (*owner_ptr).creator_pid
                && pinfo.lineage_hash != (*owner_ptr).creator_lineage_hash
                && ((*owner_ptr).flags & FLAG_FD_DIVERGENCE) == 0
            {
                (*owner_ptr).flags |= FLAG_FD_DIVERGENCE;
                alert_reason_flags |= FLAG_FD_DIVERGENCE;
            }
            if via_uring && ((*owner_ptr).flags & FLAG_IO_URING_NET) == 0 {
                (*owner_ptr).flags |= FLAG_IO_URING_NET;
                alert_reason_flags |= FLAG_IO_URING_NET;
            }
            owner_copy = Some(*owner_ptr);
        }
    }

    let owner = match owner_copy {
        Some(o) => o,
        None => return Ok(0),
    };

    if alert_reason_flags != 0 {
        let sender_comm = bpf_get_current_comm().unwrap_or(pinfo.comm);
        emit_alert_fields(
            now_ns,
            lkey.pid,
            owner.creator_pid,
            pinfo.lineage_hash,
            owner.creator_lineage_hash,
            pinfo.binary_inode,
            owner.dst_ip_v4,
            owner.dst_port,
            owner.proto,
            alert_reason_flags | pinfo.lolbin_flags,
            sender_comm,
        );
    }

    let skey = FlowSketchKey {
        lineage_hash: owner.creator_lineage_hash,
        binary_inode: owner.creator_inode,
        dst_ip_v4: owner.dst_ip_v4,
        dst_port: owner.dst_port,
        proto: owner.proto,
        _pad: 0,
    };

    if let Some(val) = FLOW_SKETCH_MAP.get_ptr_mut(&skey) {
        unsafe {
            (*val).tx_bytes = (*val).tx_bytes.saturating_add(size as u64);
            if (200..=2500).contains(&size) {
                (*val).small_payload_count = (*val).small_payload_count.saturating_add(1);
            }
            let dur = now_ns.saturating_sub(owner.connect_ts_ns);
            if dur > (*val).max_conn_duration_ns {
                (*val).max_conn_duration_ns = dur;
            }
            (*val).flags |= alert_reason_flags | pinfo.lolbin_flags;
        }
    }

    Ok(0)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}