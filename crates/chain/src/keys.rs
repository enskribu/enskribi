use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, EdwardsPoint, Scalar as DScalar};
use monero_wallet::{
  address::{AddressType, MoneroAddress, Network, SubaddressIndex},
  ed25519::{Point, Scalar},
  primitives::keccak256,
  ViewPair,
};
use zeroize::Zeroizing;

use crate::error::ChainError;

pub fn parse_network(s: &str) -> Result<Network, ChainError> {
  match s.to_ascii_lowercase().as_str() {
    "mainnet" => Ok(Network::Mainnet),
    "stagenet" => Ok(Network::Stagenet),
    "testnet" => Ok(Network::Testnet),
    other => Err(ChainError::Key(format!("unknown network '{other}'"))),
  }
}

/// Rejects an address on another network.
pub fn parse_address(s: &str, network: Network) -> Result<MoneroAddress, ChainError> {
  MoneroAddress::from_str(network, s.trim())
    .map_err(|e| ChainError::Key(format!("address is not valid for {}: {e}", network_name(network))))
}

pub fn network_name(n: Network) -> &'static str {
  match n {
    Network::Mainnet => "mainnet",
    Network::Stagenet => "stagenet",
    Network::Testnet => "testnet",
  }
}

#[derive(Clone)]
pub struct WalletKeys {
  spend: Zeroizing<Scalar>,
  view: Zeroizing<Scalar>,
  network: Network,
}

impl core::fmt::Debug for WalletKeys {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("WalletKeys").field("address", &self.address().to_string()).finish_non_exhaustive()
  }
}

fn scalar_from_hex(hex_str: &str, what: &str) -> Result<Zeroizing<Scalar>, ChainError> {
  let bytes = hex::decode(hex_str.trim()).map_err(|_| ChainError::Key(format!("{what}: not hex")))?;
  let bytes: [u8; 32] = bytes.try_into().map_err(|_| ChainError::Key(format!("{what}: need 32 bytes")))?;
  let s: Option<DScalar> = DScalar::from_canonical_bytes(bytes).into();
  let s = s.ok_or_else(|| ChainError::Key(format!("{what}: not a canonical scalar")))?;
  Ok(Zeroizing::new(Scalar::from(s)))
}

impl WalletKeys {
  /// With no `view_hex`, the view key is `keccak256(spend) mod l`.
  pub fn from_hex(spend_hex: &str, view_hex: Option<&str>, network: Network) -> Result<Self, ChainError> {
    let spend = scalar_from_hex(spend_hex, "spend key")?;
    let view = match view_hex {
      Some(v) => scalar_from_hex(v, "view key")?,
      None => {
        let bytes = Zeroizing::new(<[u8; 32]>::from(*spend));
        Zeroizing::new(Scalar::from(DScalar::from_bytes_mod_order(keccak256(bytes.as_slice()))))
      }
    };
    Ok(WalletKeys { spend, view, network })
  }

  pub fn generate(network: Network) -> Self {
    use rand_core::OsRng;
    let spend = Zeroizing::new(Scalar::random(&mut OsRng));
    let bytes = Zeroizing::new(<[u8; 32]>::from(*spend));
    let view = Zeroizing::new(Scalar::from(DScalar::from_bytes_mod_order(keccak256(bytes.as_slice()))));
    WalletKeys { spend, view, network }
  }

  pub fn network(&self) -> Network {
    self.network
  }

  pub fn spend_hex(&self) -> Zeroizing<String> {
    Zeroizing::new(hex::encode(<[u8; 32]>::from(*self.spend)))
  }

  pub fn view_hex(&self) -> Zeroizing<String> {
    Zeroizing::new(hex::encode(<[u8; 32]>::from(*self.view)))
  }

  pub fn spend(&self) -> &Zeroizing<Scalar> {
    &self.spend
  }

  pub(crate) fn spend_dalek(&self) -> Zeroizing<DScalar> {
    Zeroizing::new(Scalar::into(*self.spend))
  }

  pub fn spend_pub(&self) -> Point {
    let s: DScalar = Scalar::into(*self.spend);
    Point::from(&s * ED25519_BASEPOINT_TABLE)
  }

  pub fn view_pair(&self) -> ViewPair {
    ViewPair::new(self.spend_pub(), self.view.clone())
      .expect("spend key derived from a scalar is torsion-free")
  }

  pub fn address(&self) -> MoneroAddress {
    self.view_pair().legacy_address(self.network)
  }

  pub fn subaddress(&self, account: u32, index: u32) -> Option<MoneroAddress> {
    let idx = SubaddressIndex::new(account, index)?;
    Some(self.view_pair().subaddress(self.network, idx))
  }

  pub fn address_type_is_standard(addr: &MoneroAddress) -> bool {
    matches!(addr.kind(), AddressType::Legacy)
  }

  pub fn point_of(s: &DScalar) -> EdwardsPoint {
    s * ED25519_BASEPOINT_TABLE
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn derives_view_and_round_trips_hex() {
    let k = WalletKeys::generate(Network::Stagenet);
    let k2 = WalletKeys::from_hex(&k.spend_hex(), None, Network::Stagenet).unwrap();
    assert_eq!(k.view_hex().as_str(), k2.view_hex().as_str());
    assert_eq!(k.address().to_string(), k2.address().to_string());
    let k3 = WalletKeys::from_hex(&k.spend_hex(), Some(&k.view_hex()), Network::Stagenet).unwrap();
    assert_eq!(k.address().to_string(), k3.address().to_string());
    assert!(WalletKeys::address_type_is_standard(&k.address()));
    assert!(!WalletKeys::address_type_is_standard(&k.subaddress(1, 0).unwrap()));
    assert!(k.address().to_string().starts_with('5'));
  }
}
