use std::path::{Path, PathBuf};

use crate::{error::ChainError, store::WalletState};

pub trait Persist: Send + Sync {
  fn save(&self, state: &WalletState) -> Result<(), ChainError>;
}

pub struct FilePersist {
  path: PathBuf,
}

impl FilePersist {
  pub fn new(path: impl AsRef<Path>) -> Self {
    FilePersist { path: path.as_ref().to_path_buf() }
  }

  pub fn load(path: impl AsRef<Path>) -> Result<Option<WalletState>, ChainError> {
    match std::fs::read(path.as_ref()) {
      Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|e| ChainError::Persist(e.to_string())),
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
      Err(e) => Err(ChainError::Persist(e.to_string())),
    }
  }
}

impl Persist for FilePersist {
  fn save(&self, state: &WalletState) -> Result<(), ChainError> {
    let tmp = self.path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(state).map_err(|e| ChainError::Persist(e.to_string()))?;
    std::fs::write(&tmp, bytes).map_err(|e| ChainError::Persist(e.to_string()))?;
    std::fs::rename(&tmp, &self.path).map_err(|e| ChainError::Persist(e.to_string()))
  }
}
