#[derive(Debug, thiserror::Error)]
pub enum ChainError {
  #[error("daemon: {0}")]
  Daemon(String),
  #[error("insufficient unlocked pool outputs: need {need}, have {have}")]
  InsufficientInputs { need: usize, have: usize },
  #[error("input {0} is not reserved under this token")]
  NotReserved(String),
  #[error("input {0} is already spent")]
  AlreadySpent(String),
  #[error("transaction build failed: {0}")]
  Build(String),
  #[error("tx_extra would be {0} bytes, above the relay cap of {1}")]
  ExtraTooLarge(usize, usize),
  #[error("invalid key material: {0}")]
  Key(String),
  #[error("persistence: {0}")]
  Persist(String),
  #[error("{0}")]
  Other(String),
}

impl From<monero_wallet::interface::InterfaceError> for ChainError {
  fn from(e: monero_wallet::interface::InterfaceError) -> Self {
    ChainError::Daemon(e.to_string())
  }
}
impl From<monero_wallet::interface::TransactionsError> for ChainError {
  fn from(e: monero_wallet::interface::TransactionsError) -> Self {
    ChainError::Daemon(e.to_string())
  }
}
impl From<monero_wallet::interface::FeeError> for ChainError {
  fn from(e: monero_wallet::interface::FeeError) -> Self {
    ChainError::Daemon(e.to_string())
  }
}
impl From<monero_wallet::interface::PublishTransactionError> for ChainError {
  fn from(e: monero_wallet::interface::PublishTransactionError) -> Self {
    ChainError::Daemon(e.to_string())
  }
}
impl From<monero_wallet::send::SendError> for ChainError {
  fn from(e: monero_wallet::send::SendError) -> Self {
    ChainError::Build(e.to_string())
  }
}
impl From<monero_wallet::ScanError> for ChainError {
  fn from(e: monero_wallet::ScanError) -> Self {
    ChainError::Daemon(format!("scan: {e}"))
  }
}
