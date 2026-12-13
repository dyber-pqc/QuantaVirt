// Tests of the disk read / CBT endpoints.
//
// Everything above the `qemu` module runs everywhere. The `qemu` module
// drives a real QEMU (qemu-system-x86_64 + qemu-img + qemu-io, no guest OS,
// no KVM) and only runs when QV_QEMU_TESTS=1 is set, on Linux:
//
//   QV_QEMU_TESTS=1 cargo test -p quantavirt-agent backup::tests::qemu -- --nocapture

use super::*;
use crate::config::Config;
use crate::controller::{RegisterVmRequest, VmController};
use axum::body::Body;
use axum::http::Request;
use tower::Service;

const TOKEN: &str = "test-token";

/// Agent state whose VM directories live under `dir`.
pub(super) fn test_state(dir: &Path) -> Arc<AgentState> {
    Arc::new(AgentState {
        config: Config::default_config(),
        node_name: "test".into(),
        self_address: "https://localhost:8400".into(),
        pqc_capable: false,
        started_at: Instant::now(),
        vm_controller: VmController::new_with_dir(dir.to_path_buf()),
        guest_bridge: Arc::new(crate::guest::bridge::GuestBridge::new()),
        token: Some(TOKEN.into()),
        migration_identity: None,
        backups: BackupManager::new(),
        cluster: crate::cluster::Cluster::new(None, dir.join("lease")),
    })
}

pub(super) fn register(state: &AgentState, id: &str, disk_path: Option<String>) {
    let req: RegisterVmRequest = serde_json::from_value(json!({
        "id": id,
        "name": id,
        "disk_path": disk_path,
    }))
    .unwrap();
    state.vm_controller.register_vm(&req).unwrap();
}

pub(super) async fn get(state: &Arc<AgentState>, uri: &str, auth: bool) -> Response {
    let mut req = Request::builder().uri(uri);
    if auth {
        req = req.header("authorization", format!("Bearer {}", TOKEN));
    }
    let mut router = crate::api::router(state.clone());
    std::future::poll_fn(|cx| Service::<Request<Body>>::poll_ready(&mut router, cx))
        .await
        .unwrap();
    router.call(req.body(Body::empty()).unwrap()).await.unwrap()
}

pub(super) async fn body_json(resp: Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn temp_dir(tag: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!(
        "qv-bk-{}-{}-{}",
        tag,
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn disk_names_that_could_escape_are_rejected() {
    for ok in ["disk0", "data-1", "vol_2", "A"] {
        assert!(validate_disk_name(ok).is_ok(), "{ok}");
    }
    for bad in [
        "",
        ".",
        "..",
        "../disk0",
        "../../etc/shadow",
        "/etc/passwd",
        "a/b",
        "a\\b",
        "disk0.qcow2",
        "disk0\0",
        "disk 0",
        "%2e%2e",
        &"x".repeat(MAX_DISK_NAME + 1),
    ] {
        assert!(validate_disk_name(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn disk_names_resolve_to_the_configured_disk_only() {
    let p = Path::new("/var/lib/quantavirt/vms/vm1/disk0.qcow2");
    assert!(disk_name_matches("disk0", p));
    let p = Path::new("/srv/images/web-root.qcow2");
    assert!(disk_name_matches("disk0", p));
    assert!(disk_name_matches("web-root", p));
    assert!(!disk_name_matches("disk1", p));
    assert!(!disk_name_matches("images", p));
}

#[test]
fn ranges_must_stay_inside_the_disk() {
    assert_eq!(parse_range(None, None, 100), Ok((0, 100)));
    assert_eq!(parse_range(Some(10), None, 100), Ok((10, 90)));
    assert_eq!(parse_range(Some(10), Some(5), 100), Ok((10, 5)));
    assert_eq!(parse_range(None, Some(100), 100), Ok((0, 100)));
    assert_eq!(parse_range(Some(100), None, 100), Ok((100, 0)));
    assert!(parse_range(Some(101), None, 100).is_err());
    assert!(parse_range(Some(50), Some(51), 100).is_err());
    assert!(parse_range(Some(u64::MAX), Some(2), u64::MAX).is_err());
}

#[test]
fn disk_node_is_found_by_file_then_by_the_only_fixed_drive() {
    let blocks = json!([
        { "device": "ide1-cd0", "removable": true,
          "inserted": { "file": "/iso/install.iso", "node-name": "#block100" } },
        { "device": "virtio0", "removable": false,
          "inserted": { "file": "/vms/a/disk0.qcow2", "node-name": "#block245" } },
        { "device": "floppy0", "removable": true }
    ]);
    assert_eq!(
        find_disk_node_in(&blocks, Path::new("/vms/a/disk0.qcow2")).as_deref(),
        Some("#block245")
    );
    // Path spelled differently: the only non-removable drive.
    assert_eq!(
        find_disk_node_in(&blocks, Path::new("/other/disk0.qcow2")).as_deref(),
        Some("#block245")
    );
    let two = json!([
        { "removable": false, "inserted": { "file": "/a", "node-name": "n1" } },
        { "removable": false, "inserted": { "file": "/b", "node-name": "n2" } }
    ]);
    assert_eq!(find_disk_node_in(&two, Path::new("/c")), None, "ambiguous");
    // An encrypted drive's file is a json: spec around the image path.
    let enc = json!([
        { "removable": true, "inserted": { "file": "/iso", "node-name": "cd" } },
        { "removable": false, "inserted": { "file": "/a", "node-name": "n1" } },
        { "removable": false, "inserted": {
            "file": "json:{\"encrypt.key-secret\": \"qv-disk0-key\", \"encrypt.format\": \"luks\", \"driver\": \"qcow2\", \"file\": {\"driver\": \"file\", \"filename\": \"/vms/e/disk0.qcow2\"}}",
            "node-name": "enc" } }
    ]);
    assert_eq!(
        find_disk_node_in(&enc, Path::new("/vms/e/disk0.qcow2")).as_deref(),
        Some("enc")
    );
    assert_eq!(
        find_disk_node_in(&enc, Path::new("/vms/e/other.qcow2")),
        None
    );
    assert_eq!(find_disk_node_in(&json!({}), Path::new("/a")), None);
}

#[test]
fn node_state_reads_size_and_bitmaps() {
    let nodes = json!([
        { "node-name": "#block012", "drv": "file", "image": { "virtual-size": 1 } },
        { "node-name": "#block245", "drv": "qcow2",
          "image": { "virtual-size": 4194304 },
          "dirty-bitmaps": [
            { "name": "qv-cbt-9", "count": 65536, "granularity": 65536,
              "recording": true, "busy": false, "persistent": true }
          ] },
        { "node-name": "plain", "image": { "virtual-size": 512 } }
    ]);
    let (size, bitmaps) = node_state_in(&nodes, "#block245").unwrap();
    assert_eq!(size, 4194304);
    assert_eq!(bitmaps.len(), 1);
    assert_eq!(bitmaps[0].name, "qv-cbt-9");
    assert!(bitmaps[0].recording && bitmaps[0].persistent && !bitmaps[0].inconsistent);
    let (size, bitmaps) = node_state_in(&nodes, "plain").unwrap();
    assert_eq!((size, bitmaps.len()), (512, 0));
    assert!(node_state_in(&nodes, "missing").is_none());
}

#[test]
fn node_encryption_is_read_from_the_node_or_its_image() {
    let nodes = json!([
        { "node-name": "enc", "encrypted": true, "image": { "virtual-size": 1 } },
        { "node-name": "enc-image", "encrypted": false,
          "image": { "virtual-size": 1, "encrypted": true } },
        { "node-name": "plain", "encrypted": false, "image": { "virtual-size": 1 } }
    ]);
    assert!(node_encrypted_in(&nodes, "enc"));
    assert!(node_encrypted_in(&nodes, "enc-image"));
    assert!(!node_encrypted_in(&nodes, "plain"));
    assert!(!node_encrypted_in(&nodes, "missing"));
}

#[test]
fn fleece_overlay_is_encrypted_only_with_a_key() {
    let file = Path::new("/vms/a/backup-fleece.qcow2");
    assert_eq!(
        fleece_create_args(file, 4096, None),
        [
            "create",
            "-q",
            "-f",
            "qcow2",
            "/vms/a/backup-fleece.qcow2",
            "4096"
        ]
    );
    let args = fleece_create_args(file, 4096, Some(Path::new("/vms/a,b/backup-fleece.key")));
    assert_eq!(
        args,
        [
            "create",
            "-q",
            "--object",
            "secret,id=qv-bk-fleece-key,file=/vms/a,,b/backup-fleece.key,format=raw",
            "-f",
            "qcow2",
            "-o",
            "encrypt.format=luks,encrypt.key-secret=qv-bk-fleece-key,encrypt.iter-time=10",
            "/vms/a/backup-fleece.qcow2",
            "4096"
        ]
    );
    let k = fleece_key().unwrap();
    assert_eq!(k.len(), 44);
    assert_ne!(*k, *fleece_key().unwrap());
}

#[test]
fn checkpoint_transaction_rotates_and_fleeces_atomically() {
    let a = checkpoint_actions(
        "#block245",
        Some("qv-cbt-9"),
        Some("qv-cbt-10"),
        Some(FLEECE_NODE),
    );
    let types: Vec<&str> = a.iter().map(|x| x["type"].as_str().unwrap()).collect();
    assert_eq!(
        types,
        [
            "block-dirty-bitmap-disable",
            "block-dirty-bitmap-add",
            "blockdev-backup"
        ]
    );
    assert_eq!(
        a[0]["data"],
        json!({ "node": "#block245", "name": "qv-cbt-9" })
    );
    assert_eq!(a[1]["data"]["persistent"], true);
    assert_eq!(a[1]["data"]["granularity"], BLOCK_SIZE);
    assert_eq!(a[2]["data"]["sync"], "none");
    assert_eq!(a[2]["data"]["target"], FLEECE_NODE);
    // Stopped VM, fresh chain: only the new bitmap.
    let a = checkpoint_actions(HELPER_NODE, None, Some("qv-cbt-5"), None);
    assert_eq!(a.len(), 1);
    // Ad-hoc read of a stopped VM: nothing to do atomically.
    assert!(checkpoint_actions(HELPER_NODE, None, None, None).is_empty());
}

#[tokio::test]
async fn endpoints_require_the_agent_token() {
    let dir = temp_dir("auth");
    let state = test_state(&dir);
    for uri in [
        "/api/v1/vms/vm1/cbt/bitmap",
        "/api/v1/vms/vm1/disks",
        "/api/v1/vms/vm1/disks/disk0/read",
        "/api/v1/vms/vm1/disks/disk0/cbt/bitmap",
    ] {
        assert_eq!(
            get(&state, uri, false).await.status(),
            StatusCode::UNAUTHORIZED,
            "{uri}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn requests_are_validated_before_touching_qemu() {
    let dir = temp_dir("validate");
    let state = test_state(&dir);
    let disk = dir.join("img").join("root.qcow2");
    std::fs::create_dir_all(disk.parent().unwrap()).unwrap();
    std::fs::write(&disk, b"not really qcow2").unwrap();
    register(&state, "vm1", Some(path_str(&disk)));
    register(&state, "diskless", None);
    let raw = dir.join("img").join("data.img");
    std::fs::write(&raw, vec![0u8; 4096]).unwrap();
    register(&state, "rawvm", Some(path_str(&raw)));

    let cases = [
        // Traversal in the disk name (percent-decoded by the router).
        (
            "/api/v1/vms/vm1/disks/..%2F..%2Fetc%2Fshadow/read",
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/v1/vms/vm1/disks/..%2Froot/cbt/bitmap",
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/v1/vms/vm1/disks/disk0.qcow2/read",
            StatusCode::BAD_REQUEST,
        ),
        ("/api/v1/vms/vm1/disks/disk1/read", StatusCode::NOT_FOUND),
        ("/api/v1/vms/nope/disks/disk0/read", StatusCode::NOT_FOUND),
        ("/api/v1/vms/nope/cbt/bitmap", StatusCode::NOT_FOUND),
        (
            "/api/v1/vms/diskless/disks/disk0/read",
            StatusCode::NOT_FOUND,
        ),
        ("/api/v1/vms/diskless/disks", StatusCode::OK),
        // CBT needs qcow2.
        ("/api/v1/vms/rawvm/cbt/bitmap", StatusCode::CONFLICT),
    ];
    for (uri, want) in cases {
        let resp = get(&state, uri, true).await;
        assert_eq!(resp.status(), want, "{uri}");
        if want != StatusCode::OK {
            let v = body_json(resp).await;
            assert!(
                v["error"].as_str().is_some_and(|e| !e.is_empty()),
                "{uri}: {v}"
            );
        }
    }

    let v = body_json(get(&state, "/api/v1/vms/vm1/disks", true).await).await;
    assert_eq!(v[0]["name"], "disk0");
    assert_eq!(v[0]["format"], "qcow2");
    assert_eq!(v[0]["cbt"], true);
    let v = body_json(get(&state, "/api/v1/vms/diskless/disks", true).await).await;
    assert_eq!(v, json!([]));
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(not(unix))]
#[tokio::test]
async fn non_unix_hosts_answer_not_implemented() {
    let dir = temp_dir("nounix");
    let state = test_state(&dir);
    let disk = dir.join("root.qcow2");
    std::fs::write(&disk, b"x").unwrap();
    register(&state, "vm1", Some(path_str(&disk)));
    let resp = get(&state, "/api/v1/vms/vm1/disks/disk0/read", true).await;
    assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
mod qemu;
