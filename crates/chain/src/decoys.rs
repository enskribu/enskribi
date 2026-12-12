// monero-oxide fetches the whole RingCT output distribution (~17 MB) per input. Fetch it once as JSON and extend it as the tip advances.

use core::{
  future::Future,
  ops::{Bound, RangeBounds},
};
use std::sync::Mutex;

use monero_daemon_rpc::{HttpTransport, MoneroDaemon};
use monero_wallet::{
  ed25519::Point,
  interface::{
    EvaluateUnlocked, InterfaceError, ProvidesBlockchainMeta, ProvidesDecoys, ProvidesUnvalidatedDecoys,
    TransactionsError,
  },
};

/// Blocks refetched behind the cached tip, in case of a reorg.
const REORG_OVERLAP: usize = 20;

struct Cached {
  start: usize,
  to: usize,
  /// Cumulative RingCT output count per block, from `start`.
  values: Vec<u64>,
}

pub struct DecoyCache<T: HttpTransport> {
  daemon: MoneroDaemon<T>,
  cache: Mutex<Option<Cached>>,
}

impl<T: HttpTransport + Send + Sync + 'static> DecoyCache<T> {
  pub fn new(daemon: MoneroDaemon<T>) -> Self {
    DecoyCache { daemon, cache: Mutex::new(None) }
  }

  pub fn clear(&self) {
    *self.cache.lock().expect("poisoned") = None;
  }

  /// Returns the actual start height: the node clamps `from` up to the first RingCT block.
  async fn fetch(&self, from: usize, to: usize) -> Result<(usize, Vec<u64>), InterfaceError> {
    let params = format!(
      r#"{{ "amounts": [0], "from_height": {from}, "to_height": {to}, "cumulative": true, "binary": false }}"#
    );
    let res = self
      .daemon
      .json_rpc_call(
        "get_output_distribution",
        Some(params),
        to.saturating_sub(from).saturating_add(2).saturating_mul(12),
      )
      .await?;
    let v: serde_json::Value = serde_json::from_str(&res)
      .map_err(|_| InterfaceError::InvalidInterface("output distribution wasn't JSON".into()))?;
    let d = &v["distributions"][0];
    let start = d["start_height"]
      .as_u64()
      .ok_or_else(|| InterfaceError::InvalidInterface("distribution without start_height".into()))?
      as usize;
    let values = d["distribution"]
      .as_array()
      .ok_or_else(|| InterfaceError::InvalidInterface("distribution without values".into()))?
      .iter()
      .map(|x| {
        x.as_u64().ok_or_else(|| InterfaceError::InvalidInterface("non-integer distribution entry".into()))
      })
      .collect::<Result<Vec<u64>, _>>()?;
    if start < from || start > to {
      return Err(InterfaceError::InvalidInterface(format!(
        "requested distribution from {from} to {to}, node started at {start}"
      )));
    }
    if values.len() != to - start + 1 {
      return Err(InterfaceError::InvalidInterface(format!(
        "distribution has {} entries for blocks {start}..={to}",
        values.len()
      )));
    }
    Ok((start, values))
  }

  async fn distribution_to(&self, to: usize) -> Result<Vec<u64>, InterfaceError> {
    let snapshot = {
      let g = self.cache.lock().expect("poisoned");
      g.as_ref().map(|c| (c.start, c.to))
    };
    match snapshot {
      Some((start, cached_to)) if cached_to >= to => {
        let g = self.cache.lock().expect("poisoned");
        let c = g.as_ref().expect("checked");
        let keep = to.saturating_sub(start).saturating_add(usize::from(to >= start)).min(c.values.len());
        Ok(c.values[..keep].to_vec())
      }
      Some((start, cached_to)) => {
        let from = cached_to.saturating_sub(REORG_OVERLAP).max(start);
        let (got_start, tail) = self.fetch(from, to).await?;
        let mut g = self.cache.lock().expect("poisoned");
        let c = g.as_mut().expect("checked");
        c.values.truncate(got_start - start);
        c.values.extend(tail);
        c.to = to;
        Ok(c.values.clone())
      }
      None => {
        let (start, values) = self.fetch(0, to).await?;
        *self.cache.lock().expect("poisoned") = Some(Cached { start, to, values: values.clone() });
        Ok(values)
      }
    }
  }
}

impl<T: HttpTransport + Send + Sync + 'static> ProvidesBlockchainMeta for DecoyCache<T> {
  fn latest_block_number(&self) -> impl Send + Future<Output = Result<usize, InterfaceError>> {
    self.daemon.latest_block_number()
  }
}

impl<T: HttpTransport + Send + Sync + 'static> ProvidesUnvalidatedDecoys for DecoyCache<T> {
  fn ringct_output_distribution(
    &self,
    range: impl Send + RangeBounds<usize>,
  ) -> impl Send + Future<Output = Result<Vec<u64>, InterfaceError>> {
    async move {
      let from = match range.start_bound() {
        Bound::Unbounded => 0,
        Bound::Included(f) => *f,
        Bound::Excluded(f) => f.saturating_add(1),
      };
      let to = match range.end_bound() {
        Bound::Included(t) => *t,
        Bound::Excluded(t) => t.saturating_sub(1),
        Bound::Unbounded => self.daemon.latest_block_number().await?,
      };
      if from != 0 {
        // not the shape decoy selection uses
        return ProvidesDecoys::ringct_output_distribution(&self.daemon, from..=to).await;
      }
      self.distribution_to(to).await
    }
  }

  fn unlocked_ringct_outputs(
    &self,
    indexes: &[u64],
    evaluate_unlocked: EvaluateUnlocked,
  ) -> impl Send + Future<Output = Result<Vec<Option<[Point; 2]>>, TransactionsError>> {
    ProvidesDecoys::unlocked_ringct_outputs(&self.daemon, indexes, evaluate_unlocked)
  }
}
