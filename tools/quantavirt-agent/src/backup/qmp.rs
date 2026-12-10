// ===========================================================================
// QuantaVirt Host Agent — Async QMP client (backup control plane)
// File: tools/quantavirt-agent/src/backup/qmp.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// A QEMU `-qmp unix:...,server` monitor serves one client at a time, so the
// backup code opens a connection per batch of commands and closes it again
// instead of holding the monitor for the length of a disk read (which would
// block VM stop and migration status queries).

use serde_json::Value;
use std::fmt;
use std::time::Duration;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf, WriteHalf,
};

/// Default time allowed for one QMP reply.
pub const QMP_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq)]
pub enum QmpError {
    /// Transport failure (connect, EOF, timeout, malformed JSON).
    Io(String),
    /// QEMU refused the command.
    Command { class: String, desc: String },
}

impl fmt::Display for QmpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QmpError::Io(e) => write!(f, "QMP: {}", e),
            QmpError::Command { class, desc } => write!(f, "QMP error ({}): {}", class, desc),
        }
    }
}

impl std::error::Error for QmpError {}

pub struct Qmp<S> {
    reader: BufReader<ReadHalf<S>>,
    writer: WriteHalf<S>,
    timeout: Duration,
}

impl<S: AsyncRead + AsyncWrite> Qmp<S> {
    /// Read the greeting and enter command mode.
    pub async fn handshake(stream: S, timeout: Duration) -> Result<Self, QmpError> {
        let (r, w) = tokio::io::split(stream);
        let mut q = Self {
            reader: BufReader::new(r),
            writer: w,
            timeout,
        };
        let greeting = q.read_message().await?;
        if greeting.get("QMP").is_none() {
            return Err(QmpError::Io(format!("unexpected greeting {}", greeting)));
        }
        q.execute("qmp_capabilities", None).await?;
        Ok(q)
    }

    /// Run one command; returns its `return` value.
    pub async fn execute(
        &mut self,
        command: &str,
        arguments: Option<Value>,
    ) -> Result<Value, QmpError> {
        let mut msg = serde_json::json!({ "execute": command });
        if let Some(a) = arguments {
            msg["arguments"] = a;
        }
        let mut line = serde_json::to_vec(&msg).map_err(|e| QmpError::Io(e.to_string()))?;
        line.push(b'\n');
        let write = async {
            self.writer.write_all(&line).await?;
            self.writer.flush().await
        };
        tokio::time::timeout(self.timeout, write)
            .await
            .map_err(|_| QmpError::Io(format!("timed out sending {}", command)))?
            .map_err(|e| QmpError::Io(format!("sending {}: {}", command, e)))?;
        loop {
            let reply = self.read_message().await?;
            if reply.get("event").is_some() {
                continue;
            }
            if let Some(ret) = reply.get("return") {
                return Ok(ret.clone());
            }
            if let Some(err) = reply.get("error") {
                let s = |k: &str| {
                    err.get(k)
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string()
                };
                return Err(QmpError::Command {
                    class: s("class"),
                    desc: s("desc"),
                });
            }
            return Err(QmpError::Io(format!(
                "unexpected reply to {}: {}",
                command, reply
            )));
        }
    }

    async fn read_message(&mut self) -> Result<Value, QmpError> {
        let mut line = String::new();
        let n = tokio::time::timeout(self.timeout, self.reader.read_line(&mut line))
            .await
            .map_err(|_| QmpError::Io("timed out waiting for QEMU".into()))?
            .map_err(|e| QmpError::Io(format!("read: {}", e)))?;
        if n == 0 {
            return Err(QmpError::Io("QEMU closed the monitor connection".into()));
        }
        serde_json::from_str(line.trim())
            .map_err(|e| QmpError::Io(format!("bad JSON from QEMU ({}): {}", e, line.trim())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    /// Fake QEMU: replies to each command line with the next canned reply,
    /// recording the commands it received.
    async fn fake_qemu(server: tokio::io::DuplexStream, replies: Vec<&'static str>) -> Vec<Value> {
        let (r, mut w) = tokio::io::split(server);
        let mut r = BufReader::new(r);
        w.write_all(b"{\"QMP\": {\"version\": {}, \"capabilities\": []}}\n")
            .await
            .unwrap();
        let mut seen = Vec::new();
        for reply in replies {
            let mut line = String::new();
            if r.read_line(&mut line).await.unwrap() == 0 {
                break;
            }
            seen.push(serde_json::from_str(line.trim()).unwrap());
            w.write_all(reply.as_bytes()).await.unwrap();
            w.write_all(b"\n").await.unwrap();
        }
        seen
    }

    #[tokio::test]
    async fn executes_commands_and_skips_events() {
        let (client, server) = tokio::io::duplex(4096);
        let srv = tokio::spawn(fake_qemu(
            server,
            vec![
                r#"{"return": {}}"#,
                // An event arrives before the reply.
                "{\"event\": \"JOB_STATUS_CHANGE\", \"data\": {}}\n{\"return\": [{\"device\": \"virtio0\"}]}",
                r#"{"error": {"class": "GenericError", "desc": "Bitmap 'x' not found"}}"#,
            ],
        ));
        let mut q = Qmp::handshake(client, QMP_TIMEOUT).await.unwrap();
        let blocks = q.execute("query-block", None).await.unwrap();
        assert_eq!(blocks[0]["device"], "virtio0");
        let err = q
            .execute(
                "block-dirty-bitmap-remove",
                Some(serde_json::json!({"node": "n", "name": "x"})),
            )
            .await
            .unwrap_err();
        assert_eq!(
            err,
            QmpError::Command {
                class: "GenericError".into(),
                desc: "Bitmap 'x' not found".into()
            }
        );
        drop(q);
        let seen = srv.await.unwrap();
        assert_eq!(seen[0]["execute"], "qmp_capabilities");
        assert_eq!(seen[1]["execute"], "query-block");
        assert!(seen[1].get("arguments").is_none());
        assert_eq!(seen[2]["arguments"]["name"], "x");
    }

    #[tokio::test]
    async fn closed_monitor_and_bad_greeting_are_errors() {
        let (client, server) = tokio::io::duplex(1024);
        drop(server);
        assert!(matches!(
            Qmp::handshake(client, QMP_TIMEOUT).await,
            Err(QmpError::Io(_))
        ));

        let (client, mut server) = tokio::io::duplex(1024);
        server.write_all(b"{\"hello\": 1}\n").await.unwrap();
        assert!(matches!(
            Qmp::handshake(client, QMP_TIMEOUT).await,
            Err(QmpError::Io(_))
        ));
    }

    #[tokio::test]
    async fn silent_qemu_times_out() {
        let (client, _server) = tokio::io::duplex(1024);
        let r = Qmp::handshake(client, Duration::from_millis(50))
            .await
            .err();
        assert!(
            matches!(r, Some(QmpError::Io(ref e)) if e.contains("timed out")),
            "{r:?}"
        );
    }
}
