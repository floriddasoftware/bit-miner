use std::{
    error::Error,
    sync::Arc,
    time::Duration,
};

use bitcoin::{
    Block,
    BlockHash,
    Transaction,
    Txid,
};

use bitcoincore_rpc::{
    json::GetBlockTemplateResult,
    Auth,
    Client,
    RpcApi,
};

use serde_json::json;

use tokio::{
    sync::watch,
    task::JoinHandle,
};

pub type BitcoinClientResult<T> =
    Result<T, Box<dyn Error + Send + Sync>>;

/// Identity of one independently running EventBlock miner.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BitcoinClientIdentity {
    pub substrate: String,
    pub activation: u64,
    pub network: String,
    pub flow: String,
}

impl BitcoinClientIdentity {
    pub fn new(
        substrate: impl Into<String>,
        activation: u64,
        network: impl Into<String>,
        flow: impl Into<String>,
    ) -> Self {
        Self {
            substrate: substrate.into(),
            activation,
            network: network.into(),
            flow: flow.into(),
        }
    }
}

/// Actual Bitcoin chain tip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinTip {
    pub height: u64,
    pub hash: BlockHash,
}

/// Latest mining state for one EventBlock miner.
#[derive(Clone, Debug)]
pub struct BitcoinMiningState {
    pub tip: BitcoinTip,
    pub candidate_height: u64,
    pub revision: u64,
    pub template: Arc<GetBlockTemplateResult>,
}

impl BitcoinMiningState {
    fn from_template(
        template: GetBlockTemplateResult,
        revision: u64,
    ) -> Self {
        let tip = BitcoinTip {
            height: template.height.saturating_sub(1),
            hash: template.previous_block_hash,
        };

        Self {
            tip,
            candidate_height: template.height,
            revision,
            template: Arc::new(template),
        }
    }
}

/// Independent Bitcoin Core RPC client.
///
/// Every instance receives its own RPC endpoint and credentials,
/// owns its own connection, and maintains its own template updater.
pub struct BitcoinCoreClient {
    identity: BitcoinClientIdentity,
    rpc: Arc<Client>,
    state: watch::Receiver<BitcoinMiningState>,
    updater: JoinHandle<()>,
}

impl BitcoinCoreClient {
    /// Connect to an independently configured Bitcoin Core node.
    ///
    /// Each EventBlock miner supplies its own:
    /// - RPC URL
    /// - RPC username
    /// - RPC password
    pub async fn connect(
        identity: BitcoinClientIdentity,
        rpc_url: impl Into<String>,
        rpc_user: impl Into<String>,
        rpc_password: impl Into<String>,
    ) -> BitcoinClientResult<Self> {
        let rpc_url = rpc_url.into();
        let rpc_user = rpc_user.into();
        let rpc_password = rpc_password.into();

        if rpc_url.trim().is_empty()
            || rpc_user.trim().is_empty()
            || rpc_password.is_empty()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Bitcoin Core RPC URL, username, and password are required",
            )
            .into());
        }

        let rpc = Arc::new(Client::new(
            &rpc_url,
            Auth::UserPass(rpc_user, rpc_password),
        )?);

        // Obtain the initial template before starting the updater.
        let initial_rpc = Arc::clone(&rpc);

        let initial_template =
            tokio::task::spawn_blocking(move || {
                request_template(&initial_rpc, None)
            })
            .await??;

        let initial_state =
            BitcoinMiningState::from_template(
                initial_template,
                0,
            );

        let (state_tx, state_rx) =
            watch::channel(initial_state);

        let updater_rpc = Arc::clone(&rpc);

        let updater = tokio::spawn(async move {
            update_templates(updater_rpc, state_tx).await;
        });

        Ok(Self {
            identity,
            rpc,
            state: state_rx,
            updater,
        })
    }

    /// Identity of this EventBlock miner.
    #[inline(always)]
    pub fn identity(&self) -> &BitcoinClientIdentity {
        &self.identity
    }

    /// Current mining state.
    #[inline(always)]
    pub fn current_state(&self) -> BitcoinMiningState {
        self.state.borrow().clone()
    }

    /// Subscribe to template and chain-tip updates.
    #[inline(always)]
    pub fn subscribe(
        &self,
    ) -> watch::Receiver<BitcoinMiningState> {
        self.state.clone()
    }

    /// Wait for the next template update.
    pub async fn next_template(
        &mut self,
    ) -> BitcoinClientResult<BitcoinMiningState> {
        self.state.changed().await?;
        Ok(self.current_state())
    }

    /// Current actual Bitcoin parent block hash.
    #[inline(always)]
    pub fn previous_blockhash(&self) -> BlockHash {
        self.state.borrow().tip.hash
    }

    /// Current actual Bitcoin parent block height.
    #[inline(always)]
    pub fn tip_height(&self) -> u64 {
        self.state.borrow().tip.height
    }

    /// Current actual Bitcoin tip.
    #[inline(always)]
    pub fn tip(&self) -> BitcoinTip {
        self.state.borrow().tip.clone()
    }

    /// Current candidate block height.
    #[inline(always)]
    pub fn candidate_height(&self) -> u64 {
        self.state.borrow().candidate_height
    }

    /// Retrieve the current complete mining template.
    #[inline(always)]
    pub fn mining_template(
        &self,
    ) -> Arc<GetBlockTemplateResult> {
        Arc::clone(&self.state.borrow().template)
    }

    /// Submit a signed Bitcoin transaction to this node.
    pub fn submit_transaction(
        &self,
        transaction: &Transaction,
    ) -> bitcoincore_rpc::Result<Txid> {
        self.rpc.send_raw_transaction(transaction)
    }

    /// Submit a raw serialized transaction.
    pub fn submit_transaction_hex(
        &self,
        raw_transaction: &str,
    ) -> BitcoinClientResult<Txid> {
        let bytes = hex::decode(raw_transaction)?;

        let transaction: Transaction =
            bitcoin::consensus::deserialize(&bytes)?;

        Ok(self.submit_transaction(&transaction)?)
    }

    /// Submit a complete mined Bitcoin block.
    pub fn submit_block(
        &self,
        block: &Block,
    ) -> bitcoincore_rpc::Result<()> {
        self.rpc.submit_block(block)
    }

    /// Submit a complete serialized Bitcoin block.
    pub fn submit_block_hex(
        &self,
        raw_block: &str,
    ) -> bitcoincore_rpc::Result<()> {
        self.rpc.submit_block_hex(raw_block)
    }

    /// Retrieve the current node chain tip directly.
    pub fn refresh_tip(
        &self,
    ) -> bitcoincore_rpc::Result<BitcoinTip> {
        let hash = self.rpc.get_best_block_hash()?;
        let height = self.rpc.get_block_count()?;

        Ok(BitcoinTip { height, hash })
    }
}

impl Drop for BitcoinCoreClient {
    fn drop(&mut self) {
        self.updater.abort();
    }
}

/// Request a Bitcoin Core mining template.
fn request_template(
    rpc: &Client,
    longpoll_id: Option<&str>,
) -> bitcoincore_rpc::Result<GetBlockTemplateResult> {
    let mut request = json!({
        "rules": ["segwit"],
        "capabilities": ["longpoll"]
    });

    if let Some(longpoll_id) = longpoll_id {
        request["longpollid"] = json!(longpoll_id);
    }

    rpc.call(
        "getblocktemplate",
        &[request],
    )
}

/// Continuously receive new mining templates.
async fn update_templates(
    rpc: Arc<Client>,
    state_tx: watch::Sender<BitcoinMiningState>,
) {
    loop {
        let current = state_tx.borrow().clone();
        let longpoll_id = current.template.longpollid.clone();

        let request_rpc = Arc::clone(&rpc);

        let result =
            tokio::task::spawn_blocking(move || {
                request_template(
                    &request_rpc,
                    Some(&longpoll_id),
                )
            })
            .await;

        let template = match result {
            Ok(Ok(template)) => template,

            Ok(Err(error)) => {
                eprintln!(
                    "bitcoin_core_template_error={error}"
                );

                tokio::time::sleep(
                    Duration::from_secs(2),
                )
                .await;

                continue;
            }

            Err(error) => {
                eprintln!(
                    "bitcoin_core_template_task_error={error}"
                );

                tokio::time::sleep(
                    Duration::from_secs(2),
                )
                .await;

                continue;
            }
        };

        let revision =
            current.revision.saturating_add(1);

        let next =
            BitcoinMiningState::from_template(
                template,
                revision,
            );

        let tip_changed = next.tip != current.tip;

        let candidate_changed =
            next.candidate_height != current.candidate_height;

        let template_id =
            next.template.longpollid.clone();

        // Publish template and parent tip atomically.
        state_tx.send_replace(next.clone());

        if tip_changed || candidate_changed {
            println!(
                "bitcoin_core_tip_updated height={} hash={} candidate_height={} revision={}",
                next.tip.height,
                next.tip.hash,
                next.candidate_height,
                next.revision,
            );
        } else {
            println!(
                "bitcoin_core_template_updated height={} revision={} longpollid={}",
                next.candidate_height,
                next.revision,
                template_id,
            );
        }
    }
}
