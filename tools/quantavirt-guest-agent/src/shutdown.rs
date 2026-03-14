// ===========================================================================
// QuantaVirt Guest Agent — Shutdown Handler
// File: tools/quantavirt-guest-agent/src/shutdown.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use anyhow::Result;

/// Shutdown mode requested by the host.
#[derive(Debug, Clone, PartialEq)]
pub enum ShutdownMode {
    Graceful,
    Force,
    Reboot,
}

impl ShutdownMode {
    pub fn from_str(s: &str) -> Self {
        match s {
            "force" => Self::Force,
            "reboot" => Self::Reboot,
            _ => Self::Graceful,
        }
    }
}

/// Execute a shutdown command on the guest OS.
pub fn execute_shutdown(mode: ShutdownMode) -> Result<()> {
    tracing::info!("Shutdown requested: {:?}", mode);

    #[cfg(target_os = "linux")]
    {
        let cmd = match mode {
            ShutdownMode::Graceful => ("shutdown", vec!["-h", "now"]),
            ShutdownMode::Force => ("shutdown", vec!["-h", "-f", "now"]),
            ShutdownMode::Reboot => ("reboot", vec![]),
        };

        tracing::info!("Executing: {} {}", cmd.0, cmd.1.join(" "));

        // Try systemctl first, fall back to /sbin/shutdown
        let result = std::process::Command::new("systemctl")
            .arg(match mode {
                ShutdownMode::Reboot => "reboot",
                _ => "poweroff",
            })
            .status();

        match result {
            Ok(status) if status.success() => {
                tracing::info!("Shutdown initiated via systemctl");
                Ok(())
            }
            _ => {
                // Fallback
                let status = std::process::Command::new(cmd.0)
                    .args(&cmd.1)
                    .status()?;
                if status.success() {
                    tracing::info!("Shutdown initiated via {}", cmd.0);
                    Ok(())
                } else {
                    anyhow::bail!("Shutdown command failed with status: {}", status);
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        let args = match mode {
            ShutdownMode::Graceful => vec!["/s", "/t", "0"],
            ShutdownMode::Force => vec!["/s", "/f", "/t", "0"],
            ShutdownMode::Reboot => vec!["/r", "/t", "0"],
        };

        let status = std::process::Command::new("shutdown")
            .args(&args)
            .status()?;
        if status.success() {
            tracing::info!("Shutdown initiated via shutdown.exe");
            Ok(())
        } else {
            anyhow::bail!("Shutdown command failed with status: {}", status);
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        anyhow::bail!("Shutdown not supported on this platform");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shutdown_mode_parse() {
        assert_eq!(ShutdownMode::from_str("graceful"), ShutdownMode::Graceful);
        assert_eq!(ShutdownMode::from_str("force"), ShutdownMode::Force);
        assert_eq!(ShutdownMode::from_str("reboot"), ShutdownMode::Reboot);
        assert_eq!(ShutdownMode::from_str("unknown"), ShutdownMode::Graceful);
    }
}
