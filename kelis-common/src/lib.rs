#![no_std]

pub const FLAG_REPARENTED_INIT: u32 = 1 << 0;
pub const FLAG_EXEC_TMP_SHM: u32    = 1 << 1;
pub const FLAG_DUP2_SOCKET: u32     = 1 << 2;
pub const FLAG_MPROTECT_EXEC: u32   = 1 << 3;
pub const FLAG_IO_URING_NET: u32    = 1 << 4;
pub const FLAG_RAW_SOCKET: u32      = 1 << 5;
pub const FLAG_FD_DIVERGENCE: u32   = 1 << 6;

pub const INTERVAL_BUCKETS: usize = 7;

/// Hash kanonik FNV-1a berbasis identitas biner (dipakai identik di kernel & userspace seeder)
#[inline(always)]
pub fn mix_canonical_hash(parent_hash: u64, dev_id: u32, inode: u64) -> u64 {
    let mut h: u64 = if parent_hash == 0 {
        0xcbf29ce484222325
    } else {
        parent_hash
    };
    h ^= dev_id as u64;
    h = h.wrapping_mul(0x100000001b3);
    h ^= inode;
    h = h.wrapping_mul(0x100000001b3);
    h
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct LineageKey {
    pub pid: u32,
    pub _pad: u32,
    pub start_time_ns: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct ProcessInfo {
    pub ppid: u32,
    pub uid: u32,
    pub dev_id: u32,
    pub lolbin_flags: u32,
    pub lineage_hash: u64,
    pub parent_lineage_hash: u64,
    pub binary_inode: u64,
    pub comm: [u8; 16],
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct SocketOwner {
    pub creator_pid: u32,
    pub flags: u32,
    pub creator_lineage_hash: u64,
    pub creator_inode: u64,
    pub connect_ts_ns: u64,
    pub dst_ip_v4: u32,
    pub dst_port: u16,
    pub proto: u8,
    pub _pad: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct FlowSketchKey {
    pub lineage_hash: u64,
    pub binary_inode: u64,
    pub dst_ip_v4: u32,
    pub dst_port: u16,
    pub proto: u8,
    pub _pad: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct FlowSketchVal {
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
    pub max_conn_duration_ns: u64,
    pub conn_count: u32,
    pub small_payload_count: u32,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub interval_hist: [u32; INTERVAL_BUCKETS],
    pub flags: u32,
    pub comm: [u8; 16],
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct AlertEvent {
    pub ts_ns: u64,
    pub pid: u32,
    pub creator_pid: u32,
    pub current_lineage_hash: u64,
    pub creator_lineage_hash: u64,
    pub binary_inode: u64,
    pub dst_ip_v4: u32,
    pub dst_port: u16,
    pub proto: u8,
    pub _pad: u8,
    pub alert_flags: u32,
    pub _pad2: u32,
    pub comm: [u8; 16],
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct PathEntry {
    pub path: [u8; 64],
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for LineageKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for ProcessInfo {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for SocketOwner {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for FlowSketchKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for FlowSketchVal {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for AlertEvent {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for PathEntry {}