// ===========================================================================
// QuantaVirt Guest Agent — File Transfer
// File: tools/quantavirt-guest-agent/src/file_transfer.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use anyhow::Result;

/// Maximum file size for transfer (256 MB).
pub const MAX_FILE_SIZE: u64 = 256 * 1024 * 1024;

/// Write data to a file in the guest filesystem.
pub fn write_file(path: &str, data: &[u8]) -> Result<u64> {
    tracing::info!("Writing {} bytes to {}", data.len(), path);

    if data.len() as u64 > MAX_FILE_SIZE {
        anyhow::bail!(
            "File too large ({} bytes, max {})",
            data.len(),
            MAX_FILE_SIZE
        );
    }

    std::fs::write(path, data)?;
    Ok(data.len() as u64)
}

/// Read a file from the guest filesystem.
pub fn read_file(path: &str) -> Result<Vec<u8>> {
    tracing::info!("Reading file: {}", path);

    let metadata = std::fs::metadata(path)?;
    if metadata.len() > MAX_FILE_SIZE {
        anyhow::bail!(
            "File too large ({} bytes, max {})",
            metadata.len(),
            MAX_FILE_SIZE
        );
    }

    let data = std::fs::read(path)?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_write_and_read_file() {
        let dir = std::env::temp_dir();
        let path = dir.join("quantavirt_test_transfer.txt");
        let path_str = path.to_str().unwrap();

        let data = b"Hello from QuantaVirt guest agent!";
        let written = write_file(path_str, data).unwrap();
        assert_eq!(written, data.len() as u64);

        let read_data = read_file(path_str).unwrap();
        assert_eq!(read_data, data);

        // Cleanup
        let _ = std::fs::remove_file(&path);
    }
}
