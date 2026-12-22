# KeLiS (Kernel Linux Scan)

**KeLiS** adalah sensor *runtime security* berbasis **Rust + Aya eBPF (`BPF-LSM`)** untuk deteksi *slow C2 beaconing*, *socket attribution divergence*, dan penyalahgunaan *Living-off-the-Land Binaries* (LOLBins) pada Linux.

> **Strict Observe-Only:** Seluruh hook `BPF-LSM` pada KeLiS mengembalikan `0` (*allow*) sehingga aman dijalankan untuk riset dan pemantauan tanpa memblokir trafik jaringan host.

## Fitur Utama

* **In-Kernel Canonical Process-to-Socket Lineage:** Merakit silsilah proses di kernel (`PROCESS_LINEAGE_MAP`) berbasis *parent-inode hashing* (tahan pemalsuan `comm`), dilengkapi *startup `/proc` seeding*, kanonikalisasi *multi-thread* (`group_leader`), pembersihan *SLAB pointer reuse* (`lsm/sk_free_security`), dan atribusi path anti-TOCTOU (`INODE_PATH_MAP`).
* **Real-Time Evasion & Divergence Detection (`ALERT_RINGBUF`):** Mendeteksi *FD handover* lintas silsilah (`SCM_RIGHTS`), koneksi TCP/payload tanpa *syscall* `connect`/`send` melalui `io_uring`, pengalihan soket `AF_INET` ke `stdio` (`dup2`/`dup3`), alokasi memori anonim `PROT_EXEC` (`lsm/file_mprotect`), eksekusi dari `/tmp` atau `/dev/shm`, serta `SOCK_RAW`.
* **Event-Less Multi-Scale Sketching & Two-Layer Persistence:** Meringkas statistik trafik (7 *bucket* histogram interval logaritmik `<10s` hingga `>12h`, jumlah *small payload* `200–2500B`, durasi koneksi, dan volume TX) langsung di `FLOW_SKETCH_MAP` (`LRU_HASH`), lalu menyinkronkan *delta* ke **SQLite WAL** (retensi 14 hari *sketch*, 30 hari histori ASN).
* **Lineage-Keyed Multi-Factor Scoring & JSONL Output:** Menghitung skor komposit (`S_beacon`, `S_div`, `S_lolbin`, dan peluruhan kebaruan ASN 30 hari `1 / (1 + age_days)`) serta mengekspor peringatan terstruktur ke `./data/kelis_alerts.jsonl`.

---

## Prerequisites & Kernel Setup

### 1. Kernel Linux (BTF & BPF-LSM Aktif)
Pastikan kernel minimal **5.7+** (teruji pada Linux Mint / Ubuntu kernel 6.x) dengan BTF dan modul LSM `bpf` aktif:

```shell
uname -r
ls -lh /sys/kernel/btf/vmlinux
cat /sys/kernel/security/lsm
```

Jika kata **`bpf`** belum muncul di `/sys/kernel/security/lsm`:
1. Buat *snapshot* sistem terlebih dahulu (mis. **Timeshift**) dan cadangkan GRUB: `sudo cp /etc/default/grub /etc/default/grub.bak`.
2. Edit `/etc/default/grub`, salin seluruh daftar LSM bawaan Anda, lalu tambahkan `,bpf` di akhir baris `GRUB_CMDLINE_LINUX` (**jangan** hanya menulis `lsm=bpf` karena akan mematikan AppArmor):
   ```text
   GRUB_CMDLINE_LINUX="lsm=lockdown,capability,landlock,yama,apparmor,bpf"
   ```
3. Jalankan `sudo update-grub && sudo reboot`, lalu verifikasi kembali `cat /sys/kernel/security/lsm`.

### 2. Dependensi Sistem & Toolchain Rust/Aya

```shell
# 1. Paket sistem (Debian/Ubuntu/Mint)
sudo apt update && sudo apt install -y \
  build-essential pkg-config git curl clang llvm \
  libelf-dev zlib1g-dev libsqlite3-dev \
  linux-tools-common linux-tools-$(uname -r)

# 2. Rust stable + nightly (wajib rust-src untuk target eBPF)
rustup toolchain install stable
rustup toolchain install nightly --component rust-src

# 3. Pasang prebuilt bpf-linker & bindgen-cli (menghindari konflik -lLLVM sistem)
curl -L --proto '=https' --tlsv1.2 -sSf \
  [https://raw.githubusercontent.com/cargo-bins/cargo-binstall/main/install-from-binstall-release.sh](https://raw.githubusercontent.com/cargo-bins/cargo-binstall/main/install-from-binstall-release.sh) | bash
cargo binstall bpf-linker bindgen-cli

# 4. Pasang aya-tool (generator vmlinux.rs dari BTF kernel)
cargo install --git [https://github.com/aya-rs/aya](https://github.com/aya-rs/aya) -- aya-tool
```

Verifikasi kesiapan kernel & *toolchain*:

```shell
rustc --version && which bpf-linker aya-tool bindgen
sudo bpftool feature probe kernel | grep -E "program_type (lsm|tracepoint|kprobe)"
```

---

## Build & Run

### 1. Generate `vmlinux.rs` Sesuai Kernel Lokal
Jalankan perintah ini di *root* repositori setiap kali berpindah mesin atau versi kernel:

```shell
aya-tool generate \
  task_struct socket sock sock_common sockaddr sockaddr_in \
  linux_binprm file inode super_block files_struct fdtable vm_area_struct \
  > kelis-ebpf/src/vmlinux.rs

sed -i '1i #![allow(non_upper_case_globals, non_camel_case_types, non_snake_case, dead_code, unsafe_op_in_unsafe_fn)]' \
  kelis-ebpf/src/vmlinux.rs
```

### 2. (Opsional) Database IP-to-ASN Offline
KeLiS membawa blok CIDR *cloud* populer dan pemetaan lab (`127.0.0.2 -> AS64512`). Untuk pemetaan ASN global secara *offline*, letakkan berkas `ip2asn-v4.tsv` (format `iptoasn.com`) di `./data/ip2asn-v4.tsv`.

### 3. Kompilasi & Jalankan
Cargo build script (`aya-build`) akan otomatis mengompilasi *bytecode* `kelis-ebpf` dan menyematkannya ke biner *userspace*:

```shell
# Build (gunakan --release untuk benchmark / long-run)
cargo build --release

# Jalankan sensor (memerlukan root untuk memuat BPF-LSM)
sudo RUST_LOG=info ./target/release/kelis
```

Tekan `Ctrl+C` untuk menghentikan sensor secara bersih (*graceful flush* ke `./data/kelis_lineage.db`).

---

## Verification & Simulators

Saat KeLiS berjalan di Terminal 1, jalankan simulator jinak lokal (`127.0.0.1` / `127.0.0.2`) dari Terminal 2:

```shell
# 1. Uji Attribution Divergence (SCM_RIGHTS FD handover)
python3 experiments/simulators/fd_handover_test.py

# 2. Uji Evasion (DUP2_SOCKET, IO_URING_NET tanpa syscall connect/send, MPROTECT_EXEC + beacon)
python3 experiments/simulators/stage_a_evasion_test.py

# 3. Uji Slow / Jittered Beacon ke 127.0.0.2 (AS64512)
python3 experiments/simulators/slow_beacon_sim.py --count 5 --interval 3 --jitter 0.35
```

Periksa hasil deteksi:

```shell
cat data/kelis_alerts.jsonl
```

---

## Troubleshooting

| Pesan Error / Warning | Solusi |
| :--- | :--- |
| `rust-lld: error: unable to find library -lLLVM` saat `cargo install bpf-linker` | Gunakan biner siap pakai via `cargo binstall bpf-linker`. |
| `Error: bindgen failed (os error 2)` saat menjalankan `aya-tool` | Pasang `cargo binstall bindgen-cli` lalu pastikan `which bindgen` terbaca. |
| `warning: unused dependency kelis-ebpf` di `kelis/Cargo.toml` | **Abaikan dan jangan dihapus** — dibutuhkan `build.rs` untuk menyematkan bytecode eBPF. |
| `warning: kelis@0.1.0: Compiling ...` saat `cargo build` | Perilaku normal `aya-build` agar log kompilasi eBPF tampil di terminal. |

---

## Cross-compiling on macOS

Cross compilation should work on both Intel and Apple Silicon Macs (requires `rustup target add ${ARCH}-unknown-linux-musl`, `brew install llvm`, and `cargo install --no-default-features bpf-linker`):

```shell
cargo build --package kelis --release \
  --target=${ARCH}-unknown-linux-musl \
  --config=target.${ARCH}-unknown-linux-musl.linker=\"rust-lld\"
```

The cross-compiled program `target/${ARCH}-unknown-linux-musl/release/kelis` can be copied to a Linux server or VM (with `BPF-LSM` enabled) and run there.

---

## License

With the exception of eBPF code, kelis is distributed under the terms
of either the [MIT license] or the [Apache License] (version 2.0), at your
option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this crate by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.

### eBPF

All eBPF code is distributed under either the terms of the
[GNU General Public License, Version 2] or the [MIT license], at your
option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you, as defined in the GPL-2 license, shall be
dual licensed as above, without any additional terms or conditions.

[Apache license]: LICENSE-APACHE
[MIT license]: LICENSE-MIT
[GNU General Public License, Version 2]: LICENSE-GPL2