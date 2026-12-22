use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;

use aya::maps::{HashMap as BpfHashMap, MapData};
use kelis_common::{
    mix_canonical_hash, ProcessInfo, FLAG_EXEC_TMP_SHM, FLAG_REPARENTED_INIT,
};

struct RawProcEntry {
    ppid: u32,
    uid: u32,
    dev_id: u32,
    inode: u64,
    comm: [u8; 16],
    exe_path: Option<String>,
}

/// Konversi dev_t glibc userspace ke format kdev_t kernel Linux: (major << 20) | minor
fn userspace_dev_to_kernel_sdev(st_dev: u64) -> u32 {
    let major = ((st_dev >> 8) & 0xfff) | ((st_dev >> 32) & !0xfff);
    let minor = (st_dev & 0xff) | ((st_dev >> 12) & !0xff);
    ((major as u32) << 20) | ((minor as u32) & 0xfffff)
}

fn parse_proc_stat(stat_content: &str) -> Option<([u8; 16], u32)> {
    let lpar = stat_content.find('(')?;
    let rpar = stat_content.rfind(')')?;
    if rpar <= lpar {
        return None;
    }
    let comm_str = &stat_content[lpar + 1..rpar];
    let mut comm = [0u8; 16];
    let bytes = comm_str.as_bytes();
    let copy_len = bytes.len().min(15);
    comm[..copy_len].copy_from_slice(&bytes[..copy_len]);

    let rest = stat_content.get(rpar + 2..)?;
    let mut parts = rest.split_whitespace();
    let _state = parts.next()?;
    let ppid: u32 = parts.next()?.parse().ok()?;
    Some((comm, ppid))
}

fn compute_lineage_recursive(
    pid: u32,
    procs: &HashMap<u32, RawProcEntry>,
    memo: &mut HashMap<u32, u64>,
    depth: usize,
) -> u64 {
    if let Some(&h) = memo.get(&pid) {
        return h;
    }
    let Some(entry) = procs.get(&pid) else {
        return 0;
    };
    let parent_hash = if entry.ppid == 0 || entry.ppid == pid || depth > 24 {
        0
    } else {
        compute_lineage_recursive(entry.ppid, procs, memo, depth + 1)
    };
    let h = mix_canonical_hash(parent_hash, entry.dev_id, entry.inode);
    memo.insert(pid, h);
    h
}

pub struct InodeResolver {
    inode_to_path: HashMap<u64, String>,
}

impl InodeResolver {
    pub fn new() -> Self {
        let mut resolver = Self {
            inode_to_path: HashMap::new(),
        };
        // Indeks awal biner sistem umum agar proses cepat mati (LOLBins < 1ms) tetap terpetakan
        for dir in ["/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin"] {
            if let Ok(entries) = fs::read_dir(dir) {
                for e in entries.flatten() {
                    let path = e.path();
                    if let Ok(meta) = fs::metadata(&path) {
                        if meta.is_file() {
                            resolver
                                .inode_to_path
                                .entry(meta.ino())
                                .or_insert_with(|| path.to_string_lossy().to_string());
                        }
                    }
                }
            }
        }
        resolver
    }

    pub fn observe_pid(&mut self, pid: u32, inode: u64) {
        if inode == 0 || self.inode_to_path.contains_key(&inode) {
            return;
        }
        let exe_link = format!("/proc/{}/exe", pid);
        if let Ok(target) = fs::read_link(&exe_link) {
            let clean = target
                .to_string_lossy()
                .trim_end_matches(" (deleted)")
                .to_string();
            self.inode_to_path.insert(inode, clean);
        }
    }

    pub fn resolve(&self, inode: u64) -> Option<String> {
        if inode == 0 {
            None
        } else {
            self.inode_to_path.get(&inode).cloned()
        }
    }

    pub fn sync_kernel_paths<T: std::borrow::Borrow<MapData>>(
        &mut self,
        kmap: &BpfHashMap<T, u64, kelis_common::PathEntry>,
    ) {
        for (ino, entry) in kmap.iter().flatten() {
            if ino != 0 && !self.inode_to_path.contains_key(&ino) {
                let raw = &entry.path;
                let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                let s = String::from_utf8_lossy(&raw[..end]).to_string();
                if !s.is_empty() {
                    self.inode_to_path.insert(ino, s);
                }
            }
        }
    }
}

/// Memindai /proc saat startup dan mengisi SEED_LINEAGE_MAP di kernel
pub fn seed_running_processes<T: std::borrow::BorrowMut<MapData>>(
    seed_map: &mut BpfHashMap<T, u32, ProcessInfo>,
    resolver: &mut InodeResolver,
) -> usize {
    let mut procs: HashMap<u32, RawProcEntry> = HashMap::new();

    let Ok(dir_iter) = fs::read_dir("/proc") else {
        return 0;
    };

    for entry in dir_iter.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };

        let stat_path = format!("/proc/{}/stat", pid);
        let Ok(stat_str) = fs::read_to_string(&stat_path) else {
            continue;
        };
        let Some((comm, ppid)) = parse_proc_stat(&stat_str) else {
            continue;
        };

        let uid = fs::metadata(entry.path()).map(|m| m.uid()).unwrap_or(0);
        let exe_link = format!("/proc/{}/exe", pid);
        let (dev_id, inode, exe_path) = match fs::metadata(&exe_link) {
            Ok(meta) => {
                let path_opt = fs::read_link(&exe_link).ok().map(|p| {
                    p.to_string_lossy()
                        .trim_end_matches(" (deleted)")
                        .to_string()
                });
                (
                    userspace_dev_to_kernel_sdev(meta.dev()),
                    meta.ino(),
                    path_opt,
                )
            }
            Err(_) => (0, 0, None), // Kernel worker threads tidak memiliki /proc/<pid>/exe
        };

        if inode == 0 {
            continue;
        }

        if let Some(ref p) = exe_path {
            resolver
                .inode_to_path
                .entry(inode)
                .or_insert_with(|| p.clone());
        }

        procs.insert(
            pid,
            RawProcEntry {
                ppid,
                uid,
                dev_id,
                inode,
                comm,
                exe_path,
            },
        );
    }

    let mut memo: HashMap<u32, u64> = HashMap::new();
    let pids: Vec<u32> = procs.keys().copied().collect();
    let mut seeded_count = 0usize;

    for pid in pids {
        let lineage_hash = compute_lineage_recursive(pid, &procs, &mut memo, 0);
        let entry = &procs[&pid];
        let parent_lineage_hash = if entry.ppid > 0 {
            memo.get(&entry.ppid).copied().unwrap_or(0)
        } else {
            0
        };

        let mut flags = 0u32;
        if entry.ppid == 1 && pid > 1 {
            flags |= FLAG_REPARENTED_INIT;
        }
        if let Some(ref p) = entry.exe_path {
            if p.starts_with("/tmp/") || p.starts_with("/dev/shm/") {
                flags |= FLAG_EXEC_TMP_SHM;
            }
        }

        let info = ProcessInfo {
            ppid: entry.ppid,
            uid: entry.uid,
            dev_id: entry.dev_id,
            lolbin_flags: flags,
            lineage_hash,
            parent_lineage_hash,
            binary_inode: entry.inode,
            comm: entry.comm,
        };

        if seed_map.insert(pid, info, 0).is_ok() {
            seeded_count += 1;
        }
    }

    seeded_count
}