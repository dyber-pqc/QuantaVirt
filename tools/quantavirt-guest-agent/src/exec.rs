// ===========================================================================
// QuantaVirt Guest Agent — Command Execution
// File: tools/quantavirt-guest-agent/src/exec.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use anyhow::Result;

/// Maximum output capture size (1 MB).
pub const MAX_OUTPUT_SIZE: usize = 1024 * 1024;

/// Result of executing a command in the guest.
#[derive(Debug, Clone)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Execute a command in the guest OS with optional timeout.
pub fn execute_command(
    command: &str,
    args: &[String],
    timeout_secs: Option<u64>,
) -> Result<ExecResult> {
    tracing::info!("Executing: {} {}", command, args.join(" "));

    let mut cmd = std::process::Command::new(command);
    cmd.args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let child = cmd.spawn()?;

    // Wait for completion with optional timeout
    let output = if let Some(timeout) = timeout_secs {
        wait_with_timeout(child, timeout)?
    } else {
        child.wait_with_output()?
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    // Truncate output if too large
    let stdout = if stdout.len() > MAX_OUTPUT_SIZE {
        format!("{}... [truncated]", &stdout[..MAX_OUTPUT_SIZE])
    } else {
        stdout.to_string()
    };

    let stderr = if stderr.len() > MAX_OUTPUT_SIZE {
        format!("{}... [truncated]", &stderr[..MAX_OUTPUT_SIZE])
    } else {
        stderr.to_string()
    };

    let exit_code = output.status.code().unwrap_or(-1);
    tracing::info!("Command exited with code {}", exit_code);

    Ok(ExecResult {
        exit_code,
        stdout,
        stderr,
    })
}

fn wait_with_timeout(
    mut child: std::process::Child,
    timeout_secs: u64,
) -> Result<std::process::Output> {
    let start = std::time::Instant::now();
    let timeout = std::time::Duration::from_secs(timeout_secs);

    loop {
        match child.try_wait()? {
            Some(_status) => {
                return child.wait_with_output().map_err(Into::into);
            }
            None => {
                if start.elapsed() >= timeout {
                    tracing::warn!("Command timed out after {}s, killing", timeout_secs);
                    let _ = child.kill();
                    return child.wait_with_output().map_err(Into::into);
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_execute_echo() {
        #[cfg(target_os = "linux")]
        {
            let result = execute_command("echo", &["hello".into()], None).unwrap();
            assert_eq!(result.exit_code, 0);
            assert!(result.stdout.contains("hello"));
        }
    }

    #[test]
    fn test_execute_nonexistent() {
        let result = execute_command("nonexistent_command_xyz_12345", &[], None);
        assert!(result.is_err());
    }
}
