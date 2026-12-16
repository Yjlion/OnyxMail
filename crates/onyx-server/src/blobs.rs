//! Content-addressed storage for encrypted message blobs.

use std::path::PathBuf;

use crate::util::sha256_hex;

#[derive(Clone)]
pub struct BlobStore {
    root: PathBuf,
}

impl BlobStore {
    pub fn new(root: PathBuf) -> std::io::Result<Self> {
        std::fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    fn path(&self, hash: &str) -> PathBuf {
        self.root.join(&hash[..2]).join(hash)
    }

    /// Store `data` and return its sha256 hex digest.
    pub async fn put(&self, data: &[u8]) -> std::io::Result<String> {
        let hash = sha256_hex(data);
        let path = self.path(&hash);
        if tokio::fs::try_exists(&path).await.unwrap_or(false) {
            return Ok(hash);
        }
        tokio::fs::create_dir_all(path.parent().unwrap()).await?;
        let tmp = path.with_extension(format!("tmp{}", rand::random::<u32>()));
        tokio::fs::write(&tmp, data).await?;
        // fsync for durability on power loss (Raspberry Pi SD cards!)
        let f = tokio::fs::File::open(&tmp).await?;
        f.sync_all().await?;
        tokio::fs::rename(&tmp, &path).await?;
        Ok(hash)
    }

    pub async fn get(&self, hash: &str) -> std::io::Result<Vec<u8>> {
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "bad blob id",
            ));
        }
        tokio::fs::read(self.path(hash)).await
    }

    pub async fn delete(&self, hash: &str) {
        let _ = tokio::fs::remove_file(self.path(hash)).await;
    }
}
