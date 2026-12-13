//! Live migration through QuantaCenter: start, list, follow, cancel.
//!
//! Migrations run agent to agent over the hybrid post-quantum TLS tunnel
//! (X25519MLKEM768); QuantaCenter queues them under its concurrency limits
//! and reports QEMU's progress.

use anyhow::Result;
use clap::Subcommand;
use colored::Colorize;
use reqwest::Method;
use serde_json::{json, Value};

use super::{center_call, center_url, CliContext, OutputFormat};

#[derive(Subcommand)]
pub enum MigrateCommands {
    /// Live-migrate a running VM to another host
    Start {
        /// VM id
        vm: String,
        /// Destination host id
        #[arg(long = "to")]
        to: String,
        /// Bandwidth cap in Mbit/s (default: [migration] max_bandwidth_mbps)
        #[arg(long)]
        max_bandwidth_mbps: Option<u64>,
        /// Largest pause allowed at switch-over, in ms
        #[arg(long)]
        downtime_limit_ms: Option<u64>,
        /// Do not throttle the guest's vCPUs when it dirties memory faster
        /// than it can be copied
        #[arg(long)]
        no_auto_converge: bool,
        /// Wait for the migration to finish, showing progress
        #[arg(long)]
        wait: bool,
    },
    /// List migrations
    List,
    /// Show a migration and its progress
    Status {
        /// Migration id
        id: String,
        /// Follow it until it finishes
        #[arg(long)]
        wait: bool,
    },
    /// Cancel a queued or running migration (the VM keeps running on the
    /// source)
    Cancel {
        /// Migration id
        id: String,
    },
}

pub async fn handle(cmd: MigrateCommands, ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    match cmd {
        MigrateCommands::Start {
            vm,
            to,
            max_bandwidth_mbps,
            downtime_limit_ms,
            no_auto_converge,
            wait,
        } => {
            let mut body = json!({ "vm_id": vm, "dst_host_id": to });
            if let Some(bw) = max_bandwidth_mbps {
                body["max_bandwidth_mbps"] = json!(bw);
            }
            if let Some(dl) = downtime_limit_ms {
                body["downtime_limit_ms"] = json!(dl);
            }
            if no_auto_converge {
                body["auto_converge"] = json!(false);
            }
            let rec = center_call(
                Method::POST,
                &format!("{base}/api/v1/migrations/trigger"),
                Some(body),
            )
            .await?;
            print_record(ctx, &rec)?;
            if wait {
                if let Some(id) = rec.get("id").and_then(Value::as_str) {
                    follow(ctx, &base, id).await?;
                }
            }
            Ok(())
        }
        MigrateCommands::List => {
            let list = center_call(Method::GET, &format!("{base}/api/v1/migrations"), None).await?;
            match ctx.format {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&list)?),
                OutputFormat::Table => {
                    let items = list.as_array().cloned().unwrap_or_default();
                    if items.is_empty() {
                        println!("No migrations.");
                    }
                    for m in items {
                        println!("{}", summary_line(&m));
                    }
                }
            }
            Ok(())
        }
        MigrateCommands::Status { id, wait } => {
            if wait {
                return follow(ctx, &base, &id).await;
            }
            let rec =
                center_call(Method::GET, &format!("{base}/api/v1/migrations/{id}"), None).await?;
            print_record(ctx, &rec)
        }
        MigrateCommands::Cancel { id } => {
            let rec = center_call(
                Method::POST,
                &format!("{base}/api/v1/migrations/{id}/cancel"),
                None,
            )
            .await?;
            print_record(ctx, &rec)
        }
    }
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("-")
}

/// One line: id, VM, hosts, state, progress.
pub fn summary_line(m: &Value) -> String {
    let state = s(m, "state");
    let colored = match state {
        "completed" => state.green().to_string(),
        "failed" | "cancelled" => state.red().to_string(),
        _ => state.yellow().to_string(),
    };
    format!(
        "{}  vm={}  {} -> {}  {}{}{}",
        s(m, "id"),
        s(m, "vm_id"),
        s(m, "src_host"),
        s(m, "dst_host"),
        colored,
        m.get("progress")
            .map(|p| format!("  {}", progress_text(p)))
            .unwrap_or_default(),
        m.get("error")
            .and_then(Value::as_str)
            .map(|e| format!("  error: {e}"))
            .unwrap_or_default()
    )
}

/// QEMU `query-migrate` as a short text: copied/total, rate, throttle.
pub fn progress_text(p: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(st) = p.get("status").and_then(Value::as_str) {
        parts.push(st.to_string());
    }
    if let Some(ram) = p.get("ram") {
        let mib = |k: &str| {
            ram.get(k)
                .and_then(Value::as_u64)
                .map(|b| b / (1024 * 1024))
        };
        if let (Some(done), Some(total)) = (mib("transferred"), mib("total")) {
            parts.push(format!("{done}/{total} MiB"));
        }
        if let Some(rem) = mib("remaining") {
            parts.push(format!("{rem} MiB left"));
        }
        if let Some(mbps) = ram.get("mbps").and_then(Value::as_f64) {
            parts.push(format!("{mbps:.0} Mbit/s"));
        }
        if let Some(d) = ram.get("dirty-sync-count").and_then(Value::as_u64) {
            parts.push(format!("pass {d}"));
        }
    }
    if let Some(t) = p.get("cpu-throttle-percentage").and_then(Value::as_u64) {
        parts.push(format!("throttle {t}%"));
    }
    if let Some(d) = p.get("downtime").and_then(Value::as_u64) {
        parts.push(format!("downtime {d} ms"));
    }
    parts.join(", ")
}

fn print_record(ctx: &CliContext, rec: &Value) -> Result<()> {
    match ctx.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(rec)?),
        OutputFormat::Table => println!("{}", summary_line(rec)),
    }
    Ok(())
}

async fn follow(ctx: &CliContext, base: &str, id: &str) -> Result<()> {
    let url = format!("{base}/api/v1/migrations/{id}");
    let mut last = String::new();
    loop {
        let rec = center_call(Method::GET, &url, None).await?;
        let line = summary_line(&rec);
        if line != last {
            if matches!(ctx.format, OutputFormat::Table) {
                println!("{line}");
            }
            last = line;
        }
        match s(&rec, "state") {
            "completed" => {
                if matches!(ctx.format, OutputFormat::Json) {
                    println!("{}", serde_json::to_string_pretty(&rec)?);
                }
                return Ok(());
            }
            "failed" | "cancelled" => {
                if matches!(ctx.format, OutputFormat::Json) {
                    println!("{}", serde_json::to_string_pretty(&rec)?);
                }
                anyhow::bail!("migration {id} {}: {}", s(&rec, "state"), s(&rec, "error"));
            }
            _ => tokio::time::sleep(std::time::Duration::from_secs(1)).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_text_from_query_migrate() {
        let p = json!({
            "status": "active",
            "ram": {"transferred": 512u64 << 20, "total": 1024u64 << 20,
                    "remaining": 300u64 << 20, "mbps": 812.4, "dirty-sync-count": 3},
            "cpu-throttle-percentage": 20,
        });
        assert_eq!(
            progress_text(&p),
            "active, 512/1024 MiB, 300 MiB left, 812 Mbit/s, pass 3, throttle 20%"
        );
        assert_eq!(progress_text(&json!({})), "");
    }

    #[test]
    fn summary_line_shows_error() {
        let m = json!({"id": "m1", "vm_id": "v", "src_host": "a", "dst_host": "b",
                       "state": "failed", "error": "boom"});
        let line = summary_line(&m);
        assert!(line.contains("m1") && line.contains("a -> b") && line.contains("error: boom"));
    }
}
