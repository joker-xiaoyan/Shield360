//! 文件哈希计算引擎
//!
//! 高性能文件哈希计算，支持内存映射

use anyhow::Result;
use memmap2::Mmap;
use sha2::{Sha256, Digest};
use std::fs::File;
use std::path::Path;
use tracing::debug;

/// 文件哈希结果
#[derive(Debug, Clone)]
pub struct FileHashes {
    pub sha256: String,
    pub md5: String,
    pub file_size: u64,
}

/// 计算文件的 SHA256 和 MD5 哈希
///
/// 使用内存映射 (mmap) 实现零拷贝高性能哈希计算
pub fn compute_file_hashes(path: &Path) -> Result<FileHashes> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    let file_size = metadata.len();

    if file_size == 0 {
        return Ok(FileHashes {
            sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
            md5: "d41d8cd98f00b204e9800998ecf8427e".into(),
            file_size: 0,
        });
    }

    if file_size < 1024 * 1024 {
        let data = std::fs::read(path)?;
        return Ok(compute_hashes_from_bytes(&data, file_size));
    }

    let mmap = unsafe { Mmap::map(&file)? };
    debug!("计算文件哈希: {} ({} bytes)", path.display(), file_size);
    Ok(compute_hashes_from_bytes(&mmap, file_size))
}

/// 从字节数据计算哈希
pub fn compute_hashes_from_bytes(data: &[u8], file_size: u64) -> FileHashes {
    let sha256 = {
        let mut hasher = Sha256::new();
        sha2::Digest::update(&mut hasher, data);
        hex::encode(sha2::Digest::finalize(hasher))
    };

    let md5 = {
        let mut hasher = md5::Md5::new();
        md5::Digest::update(&mut hasher, data);
        hex::encode(md5::Digest::finalize(hasher))
    };

    FileHashes {
        sha256,
        md5,
        file_size,
    }
}

/// 仅计算 SHA256
pub fn compute_sha256(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    sha2::Digest::update(&mut hasher, data);
    hex::encode(sha2::Digest::finalize(hasher))
}

/// 仅计算 MD5
pub fn compute_md5(data: &[u8]) -> String {
    let mut hasher = md5::Md5::new();
    md5::Digest::update(&mut hasher, data);
    hex::encode(md5::Digest::finalize(hasher))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_hash() {
        let hashes = compute_hashes_from_bytes(&[], 0);
        assert_eq!(
            hashes.sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
