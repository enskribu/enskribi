use std::{io::Write, sync::Arc};

use anyhow::{anyhow, bail, Context};
use chain::{
  chunk::measure_chunk_weight, ChainBackend, Daemon, FeeSpec, FeeTier, FilePersist, Wallet, WalletConfig,
  WalletKeys, WalletState,
};
use clap::{Parser, Subcommand};
use protocol::{
  codec::{Handle, Key},
  frame::{assemble_chunk, RECORD_LEN},
  header::Compression,
  walker::{Step, Walker},
  writer::{blob, prepare},
};

#[derive(Parser, Debug, Clone)]
#[command(name = "enskribi", about = "Zero-knowledge storage on Monero: dev/operator CLI")]
struct Args {
  #[arg(long, env = "ENSKRIBI_DAEMON", default_value = "http://127.0.0.1:38081")]
  daemon: String,
  #[arg(long, env = "ENSKRIBI_NETWORK", default_value = "stagenet")]
  network: String,
  /// Daemon request timeout in seconds.
  #[arg(long, env = "ENSKRIBI_DAEMON_TIMEOUT", default_value_t = 120)]
  daemon_timeout: u64,
  #[arg(long, env = "ENSKRIBI_SPEND_KEY", hide_env_values = true)]
  spend_key: Option<String>,
  #[arg(long, env = "ENSKRIBI_VIEW_KEY", hide_env_values = true)]
  view_key: Option<String>,
  #[arg(long, env = "ENSKRIBI_WALLET_STATE", default_value = "enskribi-state.json")]
  wallet_state: String,
  #[arg(long, env = "ENSKRIBI_BIRTH_HEIGHT")]
  birth_height: Option<u64>,
  /// Override the size of pool outputs `split` creates, in piconero.
  #[arg(long, env = "ENSKRIBI_SPLIT_DENOMINATION")]
  split_denomination: Option<u64>,
  /// Override the smallest output spent as a chunk input, in piconero.
  #[arg(long, env = "ENSKRIBI_MIN_POOL_AMOUNT")]
  min_pool_amount: Option<u64>,
  #[command(subcommand)]
  cmd: Cmd,
}

#[derive(Subcommand, Debug, Clone)]
enum Cmd {
  /// Generate a fresh wallet (prints keys and address; nothing is stored).
  Keygen,
  /// Wallet balance, pool size, locked/unlocked outputs.
  Info,
  /// Build the pre-split output pool. One split level per invocation.
  Split {
    #[arg(long)]
    target: usize,
    /// Override the pool output size for this split, in piconero.
    #[arg(long)]
    denomination: Option<u64>,
    #[arg(long, default_value_t = 1)]
    tier: u8,
  },
  /// Publish a message. Prints key and handle.
  Put {
    #[arg(long, conflicts_with = "text")]
    file: Option<String>,
    #[arg(long)]
    text: Option<String>,
    #[arg(long)]
    no_compress: bool,
    /// Print chunk count and fee only.
    #[arg(long)]
    dry_run: bool,
    #[arg(long, default_value_t = 1)]
    tier: u8,
  },
  /// Read a message.
  Get {
    #[arg(long)]
    key: String,
    #[arg(long)]
    handle: String,
    /// Output path (stdout if omitted).
    #[arg(long)]
    out: Option<String>,
    /// Maximum decompressed size in bytes.
    #[arg(long, default_value_t = 64 * 1024 * 1024)]
    max_bytes: usize,
  },
  /// Encode a raw txid as a handle string.
  EncodeHandle {
    #[arg(long)]
    txid: String,
  },
  /// Print the raw 32-byte hex behind a key or handle string.
  Decode {
    #[arg(long, conflicts_with = "handle")]
    key: Option<String>,
    #[arg(long)]
    handle: Option<String>,
  },
  /// Measure the weight of a chunk transaction with a real signed build.
  Weight {
    #[arg(long, default_value_t = 2)]
    tier: u8,
  },
}

async fn connect(args: &Args) -> anyhow::Result<Daemon<chain::SimpleRequestTransport>> {
  Daemon::connect_with_timeout(&args.daemon, std::time::Duration::from_secs(args.daemon_timeout))
    .await
    .context("connecting to daemon")
}

fn tier(t: u8) -> anyhow::Result<FeeTier> {
  FeeTier::from_u8(t).ok_or_else(|| anyhow!("tier must be 1..=4"))
}

async fn open_wallet(args: &Args) -> anyhow::Result<Arc<Wallet<chain::SimpleRequestTransport>>> {
  if let (Some(m), Some(d)) = (args.min_pool_amount, args.split_denomination) {
    if m > d {
      bail!(
        "--min-pool-amount must not exceed --split-denomination, or split output would never be spendable"
      );
    }
  }
  let network = chain::parse_network(&args.network)?;
  let spend =
    args.spend_key.clone().ok_or_else(|| anyhow!("--spend-key (or ENSKRIBI_SPEND_KEY) is required"))?;
  let keys = WalletKeys::from_hex(&spend, args.view_key.as_deref(), network)?;
  let daemon = connect(args).await?;
  let state = match FilePersist::load(&args.wallet_state)? {
    Some(s) => s,
    None => {
      let birth = match args.birth_height {
        Some(b) => b,
        None => daemon.tip().await?,
      };
      eprintln!("new wallet state at {} (scanning from height {birth})", args.wallet_state);
      WalletState::new(chain::keys::network_name(network), birth)
    }
  };
  let wallet = Wallet::new(
    keys,
    daemon,
    WalletConfig {
      split_denomination: args.split_denomination,
      min_pool_amount: args.min_pool_amount,
      ..WalletConfig::default()
    },
    state,
    Some(Box::new(FilePersist::new(&args.wallet_state))),
  )?;
  Ok(Arc::new(wallet))
}

fn xmr(p: u64) -> String {
  format!("{}.{:012}", p / 1_000_000_000_000, p % 1_000_000_000_000)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
  tracing_subscriber::fmt()
    .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
    .with_writer(std::io::stderr)
    .init();
  let args = Args::parse();

  match &args.cmd {
    Cmd::Keygen => {
      let network = chain::parse_network(&args.network)?;
      let k = WalletKeys::generate(network);
      println!("network:  {}", args.network);
      println!("address:  {}", k.address());
      println!("spend:    {}", k.spend_hex().as_str());
      println!("view:     {}", k.view_hex().as_str());
      println!("(export ENSKRIBI_SPEND_KEY=... ; fund the address; then `enskribi split`)");
    }
    Cmd::Info => {
      let w = open_wallet(&args).await?;
      let rep = w.scan().await?;
      let tip = w.tip().await?;
      let b = w.balance(tip);
      println!("address:          {}", w.keys().address());
      println!("tip:              {tip} (scanned {}..={})", rep.from, rep.to);
      println!("unlocked:         {} XMR", xmr(b.unlocked));
      println!("locked:           {} XMR", xmr(b.locked));
      println!("reserved:         {} XMR", xmr(b.reserved));
      println!("pool available:   {}", b.pool_available);
      println!("pool locked:      {}", b.pool_locked);
      println!("pool reserved:    {}", b.pool_reserved);
      println!("outputs total:    {}", b.outputs_total);
      let p = w.pool_params();
      println!(
        "pool floor:       {} XMR (one chunk fee at tier 2, {} piconero/byte x {} B, + nominal)",
        xmr(p.floor),
        p.fee_rate,
        p.weight
      );
      println!("split size:       {} XMR", xmr(p.denomination));
      let tokens = w.reservation_tokens();
      if !tokens.is_empty() {
        println!("reservations:     {}", tokens.join(", "));
      }
    }
    Cmd::Split { target, denomination, tier: t } => {
      let mut args = args.clone();
      if let Some(d) = denomination {
        args.split_denomination = Some(*d);
      }
      let w = open_wallet(&args).await?;
      w.scan().await?;
      let tip = w.tip().await?;
      let b = w.balance(tip);
      let have = b.pool_available + b.pool_locked + b.pool_reserved;
      if have >= *target {
        println!("pool already has {have} outputs (target {target}); nothing to do");
        return Ok(());
      }
      let rates = w.fee_rates().await?;
      let fee = FeeSpec { per_byte: rates.tier(tier(*t)?), quantization_mask: rates.quantization_mask };
      let p = w.pool_params();
      println!(
        "pool target {target}: outputs of {} XMR each (floor {} XMR = one chunk fee at tier 2 + nominal)",
        xmr(p.denomination),
        xmr(p.floor)
      );
      let mut created = 0;
      while have + created < *target {
        let want = (*target - have - created).min(chain::pool::MAX_SPLIT_OUTPUTS);
        let (signed, n, _change) = match w.build_split_tx(want, fee).await {
          Ok(x) => x,
          Err(chain::ChainError::InsufficientInputs { .. }) => {
            println!("no more unlocked outputs large enough to split; wait 10 blocks and run again");
            break;
          }
          Err(e) => return Err(e.into()),
        };
        w.broadcast(&signed.bytes).await?;
        println!("split tx {} → {n} outputs, fee {} XMR", hex::encode(signed.txid), xmr(signed.fee));
        created += n;
      }
      println!("created {created} pool outputs this level; they unlock in 10 blocks");
    }
    Cmd::Decode { key, handle } => match (key, handle) {
      (Some(k), _) => println!("{}", hex::encode(Key::decode(k).map_err(|e| anyhow!("key: {e}"))?.0)),
      (_, Some(h)) => {
        println!("{}", hex::encode(Handle::decode(h).map_err(|e| anyhow!("handle: {e}"))?.0))
      }
      _ => bail!("--key or --handle is required"),
    },
    Cmd::EncodeHandle { txid } => {
      let bytes = hex::decode(txid).context("txid must be hex")?;
      let txid: [u8; 32] = bytes.try_into().map_err(|_| anyhow!("txid must be 32 bytes"))?;
      println!("{}", Handle(txid).encode());
    }
    Cmd::Weight { tier: t } => {
      let daemon = connect(&args).await?;
      let rates = daemon.fee_rates().await?;
      let fr = rates.fee_rate(tier(*t)?).ok_or_else(|| anyhow!("zero fee rate"))?;
      let m = measure_chunk_weight(protocol::frame::DATA_LEN, fr)?;
      println!("weight:      {}", m.weight);
      println!("extra_len:   {}", m.extra_len);
      println!("serialized:  {}", m.serialized_len);
      println!("fee@tier{t}:  {} piconero ({} XMR)", m.fee, xmr(m.fee));
      println!("rates:       {:?} mask {}", rates.per_byte, rates.quantization_mask);
    }
    Cmd::Put { file, text, no_compress, dry_run, tier: t } => {
      let bytes = match (file, text) {
        (Some(f), _) => std::fs::read(f).with_context(|| format!("reading {f}"))?,
        (None, Some(t)) => t.as_bytes().to_vec(),
        (None, None) => bail!("--file or --text is required"),
      };
      let compression = if *no_compress { Compression::None } else { Compression::DeflateRaw };
      let prepared = prepare(&bytes, compression)?;
      let n = prepared.chunk_count();
      let daemon = connect(&args).await?;
      let rates = daemon.fee_rates().await?;
      let ft = tier(*t)?;
      let fr = rates.fee_rate(ft).ok_or_else(|| anyhow!("zero fee rate"))?;
      let m = measure_chunk_weight(protocol::frame::DATA_LEN, fr)?;
      let per_tx = rates.fee_for_weight(ft, m.weight as u64);
      eprintln!(
        "{} bytes → {} bytes stream → {n} chunk(s); ~{} XMR in fees at tier {t}",
        bytes.len(),
        prepared.stream.len(),
        xmr(per_tx * n as u64)
      );
      if *dry_run {
        println!("chunks: {n}");
        println!("fee_estimate_piconero: {}", per_tx * n as u64);
        return Ok(());
      }
      let w = open_wallet(&args).await?;
      w.scan().await?;
      let token = {
        use rand_core::{OsRng, RngCore};
        let mut b = [0u8; 8];
        OsRng.fill_bytes(&mut b);
        format!("cli:{}", hex::encode(b))
      };
      let inputs = match w.reserve_inputs(n * chain::INPUTS_PER_CHUNK_TX, &token).await {
        Ok(i) => i,
        Err(chain::ChainError::InsufficientInputs { need, have }) => {
          let tip = w.tip().await?;
          let b = w.balance(tip);
          let p = w.pool_params();
          bail!(
            "not enough separate outputs: {n} chunk(s) need {need} unlocked outputs of at least {} XMR each \
             ({} per chunk, all spent by transactions that are held unbroadcast together, so none can reuse \
             another's change), and the wallet has {have}.\n\
             Unlocked balance is {} XMR, which is plenty; it is just in too few pieces. Split it:\n\
             \n    enskribi split --target {}\n\n\
             then wait 10 blocks (about 20 minutes) for the new outputs to unlock.",
            xmr(p.floor),
            chain::INPUTS_PER_CHUNK_TX,
            xmr(b.unlocked),
            (need.max(8)).next_multiple_of(4)
          )
        }
        Err(e) => return Err(e.into()),
      };
      let fee = FeeSpec { per_byte: rates.tier(ft), quantization_mask: rates.quantization_mask };
      let key = Key::generate();
      let upload = blob(&key, &prepared);
      let mut next = [0u8; 32];
      let mut held = Vec::with_capacity(n);
      // tail-first: each record gets the next txid XORed into its pad
      for (k, i) in (0..n).rev().enumerate() {
        let record: [u8; RECORD_LEN] =
          upload[i * RECORD_LEN..(i + 1) * RECORD_LEN].try_into().expect("record");
        let data = assemble_chunk(&record, &next);
        let first = k * chain::INPUTS_PER_CHUNK_TX;
        let ids: Vec<String> =
          inputs[first..first + chain::INPUTS_PER_CHUNK_TX].iter().map(|i| i.id.clone()).collect();
        let signed = match w.build_chunk_tx(&token, &ids, &data, fee).await {
          Ok(s) => s,
          Err(e) => {
            w.release(&token)?;
            return Err(e.into());
          }
        };
        eprintln!(
          "chunk {i}: built {} (extra {} B, fee {} XMR)",
          hex::encode(signed.txid),
          signed.extra_len,
          xmr(signed.fee)
        );
        next = signed.txid;
        held.push(signed);
      }
      let handle = Handle(next);
      for s in &held {
        w.broadcast(&s.bytes).await.with_context(|| format!("broadcasting {}", hex::encode(s.txid)))?;
        eprintln!("broadcast {}", hex::encode(s.txid));
      }
      println!("key:    {}", key.encode());
      println!("handle: {}", handle.encode());
      println!("link:   https://<host>/#k={}&h={}", key.encode(), handle.encode());
    }
    Cmd::Get { key, handle, out, max_bytes } => {
      let key = Key::decode(key).map_err(|e| anyhow!("key: {e}"))?;
      let handle = Handle::decode(handle).map_err(|e| anyhow!("handle: {e}"))?;
      let daemon = connect(&args).await?;
      let mut walker = Walker::new(key, &handle, *max_bytes);
      let plain = loop {
        let txid = walker.next_txid();
        let (bytes, status) = daemon
          .transaction_info(txid)
          .await?
          .ok_or_else(|| anyhow!("transaction {} not found (not yet relayed?)", hex::encode(txid)))?;
        eprintln!("chunk {}: {} ({:?})", walker.chunk_index(), hex::encode(txid), status);
        match walker.feed_tx(&bytes)? {
          Step::Continue { .. } => continue,
          Step::Done(p) => break p,
        }
      };
      match out {
        Some(path) => {
          std::fs::write(path, &plain)?;
          eprintln!("wrote {} bytes to {path}", plain.len());
        }
        None => {
          std::io::stdout().write_all(&plain)?;
        }
      }
    }
  }
  Ok(())
}
