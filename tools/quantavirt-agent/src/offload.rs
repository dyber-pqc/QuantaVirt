// ===========================================================================
// QuantaVirt Host Agent — Blocking calls from async code
// File: tools/quantavirt-agent/src/offload.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// VmController and VmManager block: they talk QMP to a QEMU that may take
// seconds to answer (or never does), wait for processes, copy disks, and
// hold the VM table's lock while a VM starts. Called on a runtime thread, one
// such call can stop the whole agent, not just its own request: tokio lets a
// single thread wait for all I/O, and a task that was about to run on the
// blocked thread stays there. A migration makes it a deadlock, since QEMU only
// answers once the agent has carried its stream away.
//
// So async code calls them through blocking().

use tokio::runtime::{Handle, RuntimeFlavor};

/// Run `f`, which may block, without holding up the async runtime.
pub fn blocking<R>(f: impl FnOnce() -> R) -> R {
    match Handle::try_current() {
        Ok(h) if h.runtime_flavor() == RuntimeFlavor::MultiThread => tokio::task::block_in_place(f),
        // No runtime, or a test's single-threaded one, which cannot hand its
        // other tasks to another thread.
        _ => f(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    /// One runtime thread, and a call that blocks it: other tasks run on.
    #[test]
    fn other_tasks_run_while_a_call_blocks() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let ticks = Arc::new(AtomicU32::new(0));
        let t = ticks.clone();
        let seen = rt.block_on(async move {
            let counter = t.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    counter.fetch_add(1, Ordering::Relaxed);
                }
            });
            tokio::spawn(async move {
                blocking(|| {
                    let before = t.load(Ordering::Relaxed);
                    std::thread::sleep(Duration::from_millis(500));
                    t.load(Ordering::Relaxed) - before
                })
            })
            .await
            .unwrap()
        });
        assert!(seen >= 5, "{seen} ticks in 500 ms");
    }

    #[test]
    fn works_without_a_runtime() {
        assert_eq!(blocking(|| 7), 7);
    }

    #[tokio::test]
    async fn works_on_a_single_threaded_runtime() {
        assert_eq!(blocking(|| 7), 7);
    }
}
