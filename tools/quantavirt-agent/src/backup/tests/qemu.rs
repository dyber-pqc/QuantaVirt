// Real-QEMU tests (Linux, QV_QEMU_TESTS=1). Need qemu-system-x86_64,
// qemu-img and qemu-io on PATH; no guest OS and no KVM: the "VM" is a
// `-machine none` QEMU with the disk attached, and guest writes are made
// with the HMP `qemu-io` command through QMP.

use super::*;
use std::process::Command;

const MIB: u64 = 1 << 20;
const DISK_SIZE: u64 = 4 * MIB;

fn enabled() -> bool {
    if std::env::var("QV_QEMU_TESTS").as_deref() == Ok("1") {
        true
    } else {
        eprintln!("skipped: set QV_QEMU_TESTS=1 to run the real-QEMU backup tests");
        false
    }
}

fn run(cmd: &str, args: &[&str]) -> String {
    let out = Command::new(cmd).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{} {:?}: {}",
        cmd,
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn new_disk(dir: &Path) -> PathBuf {
    let disk = dir.join("disk0.qcow2");
    run(
        "qemu-img",
        &["create", "-q", "-f", "qcow2", &path_str(&disk), "4M"],
    );
    disk
}

/// Write through the block layer of an offline image (persistent bitmaps
/// are loaded and record the write, like a guest would).
fn offline_write(disk: &Path, pattern: u8, offset: u64) {
    let cmd = format!("write -P {} {} 64k", pattern, offset);
    run("qemu-io", &["-f", "qcow2", "-c", &cmd, &path_str(disk)]);
}

fn image_bitmaps(disk: &Path) -> Vec<String> {
    let info: Value = serde_json::from_str(&run(
        "qemu-img",
        &["info", "-U", "--output=json", &path_str(disk)],
    ))
    .unwrap();
    info.pointer("/format-specific/data/bitmaps")
        .and_then(|b| b.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|b| b["name"].as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn raw_image(dir: &Path, disk: &Path) -> Vec<u8> {
    let raw = dir.join("reference.raw");
    run(
        "qemu-img",
        &[
            "convert",
            "-U",
            "-f",
            "qcow2",
            "-O",
            "raw",
            &path_str(disk),
            &path_str(&raw),
        ],
    );
    let data = std::fs::read(&raw).unwrap();
    let _ = std::fs::remove_file(&raw);
    data
}

fn target(dir: &Path, disk: &Path, qmp: Option<PathBuf>) -> DiskTarget {
    DiskTarget {
        vm_id: "qemu-it".into(),
        path: disk.to_path_buf(),
        format: ImageFormat::Qcow2,
        vm_dir: dir.to_path_buf(),
        running_qmp: qmp,
        qemu_binary: "qemu-system-x86_64".into(),
        qemu_img: "qemu-img".into(),
        // Exercise the helper under the same seccomp sandbox as production.
        sandbox: cfg!(target_os = "linux"),
        encryption: None,
    }
}

async fn read_all(cp: &Checkpoint, offset: u64, length: u64) -> Vec<u8> {
    let (tx, mut rx) = mpsc::channel(STREAM_DEPTH);
    let producer = async move { cp.copy_out(offset, length, &tx).await };
    let consumer = async {
        let mut out = Vec::new();
        while let Some(chunk) = rx.recv().await {
            out.extend_from_slice(&chunk.unwrap());
        }
        out
    };
    let (r, out) = tokio::join!(producer, consumer);
    r.map_err(|e| e.message).unwrap();
    out
}

fn dirty_blocks(map: &DirtyMap) -> Vec<u64> {
    (0..map.total_blocks).filter(|b| map.is_dirty(*b)).collect()
}

fn block_of(offset: u64) -> u64 {
    offset / BLOCK_SIZE as u64
}

fn assert_no_leftovers(dir: &Path) {
    for f in [
        FLEECE_FILE,
        FLEECE_KEY_FILE,
        NBD_SOCKET,
        HELPER_QMP,
        HELPER_PID,
    ] {
        assert!(!dir.join(f).exists(), "{} left behind", f);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn stopped_vm_checkpoints_rotate_and_match_qemu_img() {
    if !enabled() {
        return;
    }
    let dir = temp_dir("qemu-stopped");
    let disk = new_disk(&dir);
    offline_write(&disk, 0xaa, 0);
    let t = target(&dir, &disk, None);

    // 1. No bitmap yet: a fresh chain, every block dirty.
    let (cp, rep) = Checkpoint::open(&t, true)
        .await
        .map_err(|e| e.message)
        .unwrap();
    let rep = rep.unwrap();
    let g1 = rep.baseline.generation();
    assert!(matches!(rep.baseline, Baseline::Untracked { .. }));
    assert_eq!(cp.size, DISK_SIZE);
    assert_eq!(rep.map.dirty_count(), DISK_SIZE / BLOCK_SIZE as u64);
    let data = read_all(&cp, 0, cp.size).await;
    cp.close().await;
    assert_no_leftovers(&dir);
    assert_eq!(
        data,
        raw_image(&dir, &disk),
        "checkpoint read == qemu-img convert"
    );
    assert!(data[..65536].iter().all(|b| *b == 0xaa));
    assert_eq!(image_bitmaps(&disk), vec![cbt::bitmap_name(g1 + 1)]);

    // 2. A write while the VM is down is tracked by the persistent bitmap.
    offline_write(&disk, 0xbb, MIB);
    let (cp, rep) = Checkpoint::open(&t, true)
        .await
        .map_err(|e| e.message)
        .unwrap();
    let rep = rep.unwrap();
    assert_eq!(
        rep.baseline,
        Baseline::Tracked {
            name: cbt::bitmap_name(g1 + 1),
            generation: g1 + 1
        }
    );
    assert_eq!(dirty_blocks(&rep.map), vec![block_of(MIB)]);
    // Ranged read of the changed block.
    let block = read_all(&cp, MIB, 65536).await;
    assert!(block.iter().all(|b| *b == 0xbb));
    cp.close().await;
    assert_no_leftovers(&dir);
    assert_eq!(image_bitmaps(&disk), vec![cbt::bitmap_name(g1 + 2)]);

    // 3. Nothing written since: an empty incremental.
    let (cp, rep) = Checkpoint::open(&t, true)
        .await
        .map_err(|e| e.message)
        .unwrap();
    let rep = rep.unwrap();
    assert_eq!(rep.baseline.generation(), g1 + 2);
    assert_eq!(rep.map.dirty_count(), 0);
    cp.close().await;

    // 4. Rollback marker: the chain restarts above everything seen.
    cbt::mark_invalid(&dir).unwrap();
    let (cp, rep) = Checkpoint::open(&t, true)
        .await
        .map_err(|e| e.message)
        .unwrap();
    let rep = rep.unwrap();
    assert!(matches!(rep.baseline, Baseline::Untracked { generation } if generation > g1 + 3));
    assert!(!cbt::invalid_marker(&dir).exists());
    cp.close().await;
    assert_eq!(image_bitmaps(&disk).len(), 1);

    // 5. Plain read (no rotation) leaves the bitmaps alone.
    let before = image_bitmaps(&disk);
    let (cp, rep) = Checkpoint::open(&t, false)
        .await
        .map_err(|e| e.message)
        .unwrap();
    assert!(rep.is_none());
    assert_eq!(read_all(&cp, 0, cp.size).await, raw_image(&dir, &disk));
    cp.close().await;
    assert_eq!(image_bitmaps(&disk), before);
    assert_no_leftovers(&dir);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `-machine none` QEMU with the disk as drive0, standing in for a VM.
struct FakeVm {
    child: std::process::Child,
    qmp: PathBuf,
}

impl FakeVm {
    async fn start(dir: &Path, disk: &Path) -> Self {
        Self::start_with(dir, disk, None).await
    }

    /// With `passphrase`, the disk is a qcow2 with LUKS encryption.
    async fn start_with(dir: &Path, disk: &Path, passphrase: Option<&str>) -> Self {
        let qmp = dir.join("qmp.sock");
        let mut cmd = Command::new("qemu-system-x86_64");
        cmd.args(["-machine", "none", "-nodefaults", "-display", "none"]);
        let mut drive = format!(
            "file={},format=qcow2,if=none,id=drive0",
            qemu_opt_escape(&path_str(disk))
        );
        if let Some(p) = passphrase {
            cmd.arg("-object")
                .arg(format!("secret,id=disk-key,data={p}"));
            drive.push_str(",encrypt.format=luks,encrypt.key-secret=disk-key");
        }
        let child = cmd
            .arg("-drive")
            .arg(drive)
            .arg("-qmp")
            .arg(format!("unix:{},server=on,wait=off", path_str(&qmp)))
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if connect_socket(&qmp).await.is_ok() {
                return Self { child, qmp };
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("QEMU did not open its monitor");
    }

    async fn qmp(&self, cmd: &str, args: Option<Value>) -> Value {
        let mut q = qmp_connect(&self.qmp).await.map_err(|e| e.message).unwrap();
        q.execute(cmd, args).await.unwrap()
    }

    /// A guest write.
    async fn write(&self, pattern: u8, offset: u64) {
        let line = format!("qemu-io drive0 \"write -P {} {} 64k\"", pattern, offset);
        let out = self
            .qmp(
                "human-monitor-command",
                Some(json!({ "command-line": line })),
            )
            .await;
        assert!(!out.as_str().unwrap_or("").contains("error"), "{out}");
    }

    async fn stop(mut self) {
        let _ = self.qmp("quit", None).await;
        let _ = self.child.wait();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn running_vm_checkpoint_is_point_in_time_and_cleans_up() {
    if !enabled() {
        return;
    }
    let dir = temp_dir("qemu-running");
    let disk = new_disk(&dir);
    offline_write(&disk, 0xaa, 0);
    let vm = FakeVm::start(&dir, &disk).await;
    let t = target(&dir, &disk, Some(vm.qmp.clone()));

    // VM start: the agent enables tracking.
    ensure_on(&t, &vm.qmp).await.map_err(|e| e.message).unwrap();
    // Idempotent.
    ensure_on(&t, &vm.qmp).await.map_err(|e| e.message).unwrap();
    vm.write(0xbb, 2 * MIB).await;

    let (cp, rep) = Checkpoint::open(&t, true)
        .await
        .map_err(|e| e.message)
        .unwrap();
    let rep = rep.unwrap();
    let g = rep.baseline.generation();
    assert!(matches!(rep.baseline, Baseline::Tracked { .. }));
    assert_eq!(dirty_blocks(&rep.map), vec![block_of(2 * MIB)]);

    // The guest keeps writing after the checkpoint...
    vm.write(0xcc, 2 * MIB).await;
    vm.write(0xdd, 3 * MIB).await;
    // ...but the read returns the disk as it was at the checkpoint.
    let data = read_all(&cp, 0, cp.size).await;
    assert!(data[..65536].iter().all(|b| *b == 0xaa));
    let at = |o: u64| &data[o as usize..(o + 65536) as usize];
    assert!(
        at(2 * MIB).iter().all(|b| *b == 0xbb),
        "copy-before-write kept the old data"
    );
    assert!(at(3 * MIB).iter().all(|b| *b == 0));
    cp.close().await;
    assert_no_leftovers(&dir);

    // Nothing of the checkpoint is left in QEMU.
    let nodes = vm.qmp("query-named-block-nodes", None).await;
    assert!(!nodes.to_string().contains(FLEECE_NODE), "{nodes}");
    assert_eq!(vm.qmp("query-block-jobs", None).await, json!([]));
    let blocks = vm.qmp("query-block", None).await;
    let node = find_disk_node_in(&blocks, &disk).unwrap();
    let (_, bitmaps) = node_state_in(&nodes, &node).unwrap();
    let names: Vec<&str> = bitmaps.iter().map(|b| b.name.as_str()).collect();
    assert_eq!(names, vec![cbt::bitmap_name(g + 1).as_str()]);

    // The writes made during the read are in the next generation.
    let (cp, rep) = Checkpoint::open(&t, true)
        .await
        .map_err(|e| e.message)
        .unwrap();
    let rep = rep.unwrap();
    assert_eq!(rep.baseline.generation(), g + 1);
    assert_eq!(
        dirty_blocks(&rep.map),
        vec![block_of(2 * MIB), block_of(3 * MIB)]
    );
    let data = read_all(&cp, 0, cp.size).await;
    assert!(data[2 * MIB as usize..][..65536].iter().all(|b| *b == 0xcc));
    assert!(data[3 * MIB as usize..][..65536].iter().all(|b| *b == 0xdd));
    cp.close().await;

    // A leftover from a dead agent (fleecing node + job) is cleared by the
    // next checkpoint instead of making it fail.
    run(
        "qemu-img",
        &[
            "create",
            "-q",
            "-f",
            "qcow2",
            &path_str(&dir.join(FLEECE_FILE)),
            "4M",
        ],
    );
    vm.qmp(
        "blockdev-add",
        Some(json!({
            "driver": "qcow2", "node-name": FLEECE_NODE,
            "file": { "driver": "file", "filename": path_str(&dir.join(FLEECE_FILE)) },
            "backing": node
        })),
    )
    .await;
    vm.qmp(
        "blockdev-backup",
        Some(
            json!({ "job-id": FLEECE_JOB, "device": node, "target": FLEECE_NODE, "sync": "none" }),
        ),
    )
    .await;
    let (cp, _) = Checkpoint::open(&t, false)
        .await
        .map_err(|e| e.message)
        .unwrap();
    cp.close().await;
    assert_eq!(vm.qmp("query-block-jobs", None).await, json!([]));
    assert_no_leftovers(&dir);

    vm.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Whether `data` holds `run` consecutive bytes equal to `byte`.
fn has_run(data: &[u8], byte: u8, run: usize) -> bool {
    let mut n = 0;
    for b in data {
        n = if *b == byte { n + 1 } else { 0 };
        if n >= run {
            return true;
        }
    }
    false
}

async fn qom_objects(vm: &FakeVm) -> Vec<String> {
    vm.qmp("qom-list", Some(json!({ "path": "/objects" })))
        .await
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o["name"].as_str().map(String::from))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn encrypted_disk_fleeces_into_an_encrypted_overlay() {
    if !enabled() {
        return;
    }
    let dir = temp_dir("qemu-encrypted");
    let disk = dir.join("disk0.qcow2");
    let pass = "cXVhbnRhdmlydC10ZXN0LXBhc3NwaHJhc2U";
    run(
        "qemu-img",
        &[
            "create",
            "-q",
            "--object",
            &format!("secret,id=disk-key,data={pass}"),
            "-f",
            "qcow2",
            "-o",
            "encrypt.format=luks,encrypt.key-secret=disk-key,encrypt.iter-time=10",
            &path_str(&disk),
            "4M",
        ],
    );
    let vm = FakeVm::start_with(&dir, &disk, Some(pass)).await;
    let t = target(&dir, &disk, Some(vm.qmp.clone()));
    vm.write(0xaa, MIB).await;
    // The drive is found by its image path although QEMU reports its file
    // as a json: spec (encrypt.* options).
    let blocks = vm.qmp("query-block", None).await;
    eprintln!("query-block: {blocks}");
    assert!(find_disk_node_in(&blocks, &disk).is_some(), "{blocks}");

    let (cp, _) = Checkpoint::open(&t, false)
        .await
        .map_err(|e| e.message)
        .unwrap();
    // The overlay is a LUKS-encrypted qcow2; its key is only in QEMU.
    let overlay = dir.join(FLEECE_FILE);
    let info: Value = serde_json::from_str(&run(
        "qemu-img",
        &["info", "-U", "--output=json", &path_str(&overlay)],
    ))
    .unwrap();
    assert_eq!(info["encrypted"], json!(true), "{info}");
    assert_eq!(
        info.pointer("/format-specific/data/encrypt/format"),
        Some(&json!("luks")),
        "{info}"
    );
    assert!(
        !dir.join(FLEECE_KEY_FILE).exists(),
        "overlay key left on disk"
    );
    assert!(qom_objects(&vm).await.iter().any(|o| o == FLEECE_SECRET));

    // The guest overwrites the block: QEMU copies the old (plaintext) data
    // into the overlay first. It must not be readable there.
    vm.write(0xbb, MIB).await;
    let data = read_all(&cp, 0, cp.size).await;
    assert!(
        data[MIB as usize..][..65536].iter().all(|b| *b == 0xaa),
        "the read is still point-in-time"
    );
    let raw = std::fs::read(&overlay).unwrap();
    assert!(
        !has_run(&raw, 0xaa, 4096),
        "the overlay holds the guest's old data in clear"
    );
    cp.close().await;
    assert_no_leftovers(&dir);
    assert!(!qom_objects(&vm).await.iter().any(|o| o == FLEECE_SECRET));

    // Control: the same write into an unencrypted disk's overlay is plain.
    // (Shows the check above would catch a plaintext overlay.)
    vm.stop().await;
    let plain = new_disk(&dir);
    offline_write(&plain, 0xaa, MIB);
    let vm = FakeVm::start(&dir, &plain).await;
    let t = target(&dir, &plain, Some(vm.qmp.clone()));
    let (cp, _) = Checkpoint::open(&t, false)
        .await
        .map_err(|e| e.message)
        .unwrap();
    vm.write(0xbb, MIB).await;
    assert!(has_run(&std::fs::read(&overlay).unwrap(), 0xaa, 4096));
    cp.close().await;
    vm.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn http_bitmap_then_read_serve_one_checkpoint() {
    if !enabled() {
        return;
    }
    let dir = temp_dir("qemu-http");
    let disk = new_disk(&dir);
    offline_write(&disk, 0x5a, 0);
    let state = test_state(&dir);
    register(&state, "vmh", Some(path_str(&disk)));

    let resp = get(&state, "/api/v1/vms/vmh/cbt/bitmap", true).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let first: CbtBitmapResponse = serde_json::from_value(body_json(resp).await).unwrap();
    assert!(!first.tracked);
    assert_eq!(first.total_blocks, DISK_SIZE / BLOCK_SIZE as u64);
    assert_eq!(first.dirty_blocks, first.total_blocks);

    // The checkpoint holds the image: the bitmap GET leaves it open for
    // the read, which streams it and releases it.
    let resp = get(&state, "/api/v1/vms/vmh/disks/disk0/read", true).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()[GENERATION_HEADER].to_str().unwrap(),
        first.generation.to_string()
    );
    assert_eq!(
        resp.headers()[header::CONTENT_LENGTH].to_str().unwrap(),
        DISK_SIZE.to_string()
    );
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    // The read task releases the checkpoint just after the last chunk.
    for _ in 0..100 {
        if !dir.join("vmh").join(HELPER_PID).exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(body.as_ref(), raw_image(&dir, &disk).as_slice());

    // Next backup: an incremental of exactly what changed.
    offline_write(&disk, 0x77, 2 * MIB);
    let resp = get(&state, "/api/v1/vms/vmh/disks/disk0/cbt/bitmap", true).await;
    let second: CbtBitmapResponse = serde_json::from_value(body_json(resp).await).unwrap();
    assert!(second.tracked);
    assert_eq!(second.generation, first.generation + 1);
    assert_eq!(second.dirty_blocks, 1);
    // Ranged read from the pending checkpoint keeps it pending.
    let resp = get(
        &state,
        "/api/v1/vms/vmh/disks/disk0/read?offset=2097152&length=65536",
        true,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(body.iter().all(|b| *b == 0x77));
    // A bad range is refused without losing the checkpoint.
    let resp = get(
        &state,
        "/api/v1/vms/vmh/disks/disk0/read?offset=4194304&length=1",
        true,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    // Whole read: same checkpoint (generation header), then released.
    let mut resp = get(&state, "/api/v1/vms/vmh/disks/disk0/read", true).await;
    for _ in 0..50 {
        if resp.status() != StatusCode::CONFLICT {
            break;
        }
        // The ranged read task is still putting the checkpoint back.
        tokio::time::sleep(Duration::from_millis(100)).await;
        resp = get(&state, "/api/v1/vms/vmh/disks/disk0/read", true).await;
    }
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()[GENERATION_HEADER].to_str().unwrap(),
        second.generation.to_string()
    );
    let _ = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
}

/// A disk image of `len` bytes: `byte` in a few 64 KiB runs, zeroes elsewhere.
fn restore_image(len: usize, byte: u8) -> Vec<u8> {
    let mut d = vec![0u8; len];
    for at in [0, 3 * 65536, len - 65536] {
        d[at..at + 65536].fill(byte);
    }
    d
}

#[tokio::test(flavor = "multi_thread")]
async fn restore_replaces_a_stopped_disk_only_when_the_image_is_whole() {
    if !enabled() {
        return;
    }
    let dir = temp_dir("qemu-restore");
    let disk = new_disk(&dir);
    offline_write(&disk, 0xaa, 0);
    let before = raw_image(&dir, &disk);
    let t = target(&dir, &disk, None);
    let part = restore::part_path(&disk);
    // Another size than the current disk (a backup from before a resize),
    // and three write chunks, the middle one all zeroes.
    let image = restore_image(3 * restore::WRITE_CHUNK, 0x5c);
    let len = image.len() as u64;

    // A wrong checksum and a short body are refused; the disk is untouched.
    let err = restore::write_and_swap(&t, &part, len, &[0; 32], Body::from(image.clone()))
        .await
        .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{}", err.message);
    assert!(err.message.contains("SHA-256"), "{}", err.message);
    let short = image[..image.len() - 512].to_vec();
    let err = restore::write_and_swap(&t, &part, len, &sha256(&image), Body::from(short))
        .await
        .unwrap_err();
    assert!(err.message.contains("ended after"), "{}", err.message);
    let mut long = image.clone();
    long.extend_from_slice(&[0; 512]);
    let err = restore::write_and_swap(&t, &part, len, &sha256(&image), Body::from(long))
        .await
        .unwrap_err();
    assert!(err.message.contains("longer"), "{}", err.message);
    assert_eq!(
        raw_image(&dir, &disk),
        before,
        "failed restores left the disk alone"
    );
    assert!(!part.exists(), "a failed restore left its image behind");
    assert!(!cbt::invalid_marker(&dir).exists());
    assert_no_leftovers(&dir);

    // The whole image: it replaces the disk, sparse, and CBT restarts.
    let written =
        restore::write_and_swap(&t, &part, len, &sha256(&image), Body::from(image.clone()))
            .await
            .map_err(|e| e.message)
            .unwrap();
    assert!(written < len, "all-zero chunks were skipped");
    assert_eq!(raw_image(&dir, &disk), image);
    assert!(!part.exists());
    assert!(
        cbt::invalid_marker(&dir).exists(),
        "the next backup is a full one"
    );
    assert_no_leftovers(&dir);

    // A backup read of the restored disk returns the image.
    let (cp, rep) = Checkpoint::open(&t, true)
        .await
        .map_err(|e| e.message)
        .unwrap();
    assert!(matches!(rep.unwrap().baseline, Baseline::Untracked { .. }));
    assert_eq!(read_all(&cp, 0, cp.size).await, image);
    cp.close().await;
    assert_no_leftovers(&dir);
}

/// QEMU has QuantaVirt's `secret_mlkem` (the pinned QuantaVirt QEMU build).
fn has_secret_mlkem() -> bool {
    Command::new("qemu-system-x86_64")
        .args(["-object", "help"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("secret_mlkem"))
        .unwrap_or(false)
}

#[tokio::test(flavor = "multi_thread")]
async fn encrypted_disk_restores_encrypted_and_reads_back_while_stopped() {
    if !enabled() {
        return;
    }
    if !has_secret_mlkem() {
        assert!(
            std::env::var("QV_REQUIRE_SECRET_MLKEM").as_deref() != Ok("1"),
            "QV_REQUIRE_SECRET_MLKEM=1 but this QEMU has no secret_mlkem"
        );
        eprintln!("skipped: this QEMU has no secret_mlkem (needs QuantaVirt QEMU)");
        return;
    }
    use quantavirt_secret_wrap::HostKey;
    let dir = temp_dir("qemu-restore-encrypted");
    let host_key = HostKey::generate();
    let seed = host_key.seed().to_vec();
    let context = "qemu-it";
    let wrapped = dir.join(crate::vm_launcher::WRAPPED_KEY_FILE);
    std::fs::write(
        &wrapped,
        quantavirt_secret_wrap::wrap(&host_key.public_key(), context, b"restore-test-passphrase")
            .unwrap(),
    )
    .unwrap();
    // The VM never ran: there is no disk yet.
    let disk = dir.join("disk0.qcow2");
    let mut t = target(&dir, &disk, None);
    t.encryption = Some(Ok(crate::vm_launcher::DiskKeySource::for_test(
        wrapped.clone(),
        context,
        host_key,
    )));
    let image = restore_image(DISK_SIZE as usize, 0x5c);
    let len = image.len() as u64;
    restore::write_and_swap(
        &t,
        &restore::part_path(&disk),
        len,
        &sha256(&image),
        Body::from(image.clone()),
    )
    .await
    .map_err(|e| e.message)
    .unwrap();

    // LUKS inside qcow2, and the data is not in the file in the clear.
    let info: Value = serde_json::from_str(&run(
        "qemu-img",
        &["info", "-U", "--output=json", &path_str(&disk)],
    ))
    .unwrap();
    assert_eq!(
        info.pointer("/format-specific/data/encrypt/format"),
        Some(&json!("luks")),
        "{info}"
    );
    assert!(!has_run(&std::fs::read(&disk).unwrap(), 0x5c, 4096));
    assert_no_leftovers(&dir);

    // A stopped encrypted VM's disk is read through a helper that holds
    // the VM's key: the backup sees the restored data.
    let (cp, _) = Checkpoint::open(&t, true)
        .await
        .map_err(|e| e.message)
        .unwrap();
    assert_eq!(cp.size, len);
    assert_eq!(read_all(&cp, 0, cp.size).await, image);
    cp.close().await;
    assert_no_leftovers(&dir);

    // The passphrase is bound to the VM: under another id it does not open.
    let mut other = target(&dir, &disk, None);
    other.encryption = Some(Ok(crate::vm_launcher::DiskKeySource::for_test(
        wrapped,
        "another-vm",
        HostKey::from_seed(&seed).unwrap(),
    )));
    assert!(Checkpoint::open(&other, true).await.is_err());
    assert_no_leftovers(&dir);
}
