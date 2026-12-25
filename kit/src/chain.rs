//! The vault on Starknet: views, history and transactions.
use anyhow::{anyhow, bail, ensure, Context, Result};
use num_bigint::BigUint;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use starknet_rust::accounts::{
    Account, AccountError, ConnectedAccount, ExecutionEncoding, SingleOwnerAccount,
};
use starknet_rust::core::types::contract::{CompiledClass, SierraClass};
use starknet_rust::core::types::{
    AddressFilter, BlockId, BlockTag, BroadcastedTransaction, Call, ContractClass, EventFilter,
    ExecutionResult, FeeEstimate, Felt, FunctionCall, InvokeTransaction,
    MaybePreConfirmedBlockWithTxHashes, ReceiptBlock, StarknetError, Transaction,
    TransactionReceipt,
};
use starknet_rust::core::utils::{get_contract_address, get_selector_from_name};
use starknet_rust::macros::felt;
use starknet_rust::providers::jsonrpc::{
    HttpTransport, HttpTransportError, JsonRpcClient, JsonRpcMethod, JsonRpcResponse,
    JsonRpcTransport,
};
use starknet_rust::providers::{Provider, ProviderError, ProviderRequestData, Url};
use starknet_rust::signers::{LocalWallet, Signer, SigningKey};
use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::{Builder, Runtime};
use vault_model::field::{big, Fr};
use vault_model::jubjub::Point;
use vault_model::leaving::Public;

use crate::felts::{fr, Args, Reader};
use crate::protocol::{Custody, Event, Profile, Status};

/// Limits a transaction to a tenth more than its estimate.
macro_rules! bounded {
    ($transaction:expr, $fee:expr) => {{
        let (fee, more) = ($fee, |n: u64| n + n / 10);
        $transaction
            .l2_gas(more(fee.l2_gas_consumed))
            .l2_gas_price(fee.l2_gas_price * 2)
            .l1_data_gas(more(fee.l1_data_gas_consumed))
            .l1_data_gas_price(fee.l1_data_gas_price * 2)
            .l1_gas(more(fee.l1_gas_consumed))
            .l1_gas_price(fee.l1_gas_price * 2)
            .tip(0)
    }};
}

/// What an estimate may use. Networks allow a transaction less, and a
/// declaration more than other transactions.
const WIDEST: FeeEstimate = FeeEstimate {
    l1_gas_consumed: 0,
    l1_gas_price: 0,
    l2_gas_consumed: 20_000_000_000,
    l2_gas_price: 0,
    l1_data_gas_consumed: 0,
    l1_data_gas_price: 0,
    overall_fee: 0,
};
/// The network charges older account classes more, and a full close would then
/// not fit in a transaction.
const OLDEST_CLASS: (u64, u64) = (1, 7);
/// The network's public contract for deployments.
const DEPLOYER: Felt = felt!("0x02ceed65a4bd731034c01113685c831b01c15d7d432f71afb1cf1634b53a2125");
/// The token that pays for transactions.
pub const STRK: Felt = felt!("0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d");
/// Every deployment has the same salt, so its address follows from its contents.
const SALT: Felt = Felt::ONE;
const LATEST: BlockId = BlockId::Tag(BlockTag::Latest);

/// Asks again when a server does not answer properly or has had too many
/// requests. A transaction that arrives twice still happens once, because both
/// have the same nonce.
struct Patient(HttpTransport);

/// Pauses in seconds before asking again.
const PAUSES: [u64; 7] = [1, 2, 4, 8, 16, 32, 60];

/// Servers have different codes for this. A copy of a network passes on what the
/// server of the original said, as part of an error of its own.
fn busy<R>(answer: &JsonRpcResponse<R>) -> bool {
    match answer {
        JsonRpcResponse::Success { .. } => false,
        JsonRpcResponse::Error { error, .. } => {
            let all = format!("{error:?}").to_lowercase();
            all.contains("rate limit") || all.contains("too many requests")
        }
    }
}

#[async_trait::async_trait]
impl JsonRpcTransport for Patient {
    type Error = HttpTransportError;

    async fn send_request<P, R>(
        &self,
        method: JsonRpcMethod,
        params: P,
    ) -> Result<JsonRpcResponse<R>, Self::Error>
    where
        P: Serialize + Send + Sync,
        R: DeserializeOwned + Send,
    {
        for pause in PAUSES {
            match self.0.send_request(method, &params).await {
                Ok(answer) if !busy(&answer) => return Ok(answer),
                _ => tokio::time::sleep(Duration::from_secs(pause)).await,
            }
        }
        self.0.send_request(method, &params).await
    }
    async fn send_requests<R>(
        &self,
        requests: R,
    ) -> Result<Vec<JsonRpcResponse<serde_json::Value>>, Self::Error>
    where
        R: AsRef<[ProviderRequestData]> + Send + Sync,
    {
        self.0.send_requests(requests).await
    }
}

/// An account and the key that signs for it.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Key {
    pub address: Felt,
    pub key: Felt,
}

impl Key {
    pub fn public(&self) -> Felt {
        let key = SigningKey::from_secret_scalar(self.key);
        key.verifying_key().scalar()
    }
}

/// One event of the vault, in the order of the chain.
#[derive(Clone, Debug)]
pub struct Happened {
    pub time: u64,
    pub tx: Felt,
    pub event: Event,
}

/// A transaction that succeeded.
#[derive(Clone, Copy, Debug)]
pub struct Receipt {
    pub tx: Felt,
    pub gas: Gas,
}

#[derive(Clone, Copy, Debug)]
pub struct Gas {
    pub l2: u64,
    pub l1_data: u64,
}

/// The network or a contract said no, with its reason.
#[derive(Debug)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "refused: {}", self.0)
    }
}
impl std::error::Error for Refused {}

pub struct Chain {
    rpc: JsonRpcClient<Patient>,
    runtime: Runtime,
    id: Felt,
    pub vault: Felt,
    /// The block of the vault's deployment.
    first: u64,
    times: RefCell<HashMap<u64, u64>>,
}

pub fn call(to: Felt, name: &str, args: Args) -> Call {
    Call {
        to,
        selector: selector(name),
        calldata: args.0,
    }
}

/// The hash of a built class.
pub fn class_hash(sierra: &[u8]) -> Result<Felt> {
    let class: SierraClass = serde_json::from_slice(sierra)?;
    Ok(class.class_hash()?)
}

/// Where `Chain::deploy` puts a class with these arguments.
pub fn address(class: Felt, args: &Args) -> Felt {
    get_contract_address(SALT, class, &args.0, Felt::ZERO)
}

/// The call that deploys a declared class at its `address`.
pub fn deployment(class: Felt, args: &Args) -> Call {
    let request = Args::new().felt(class).felt(SALT).felt(false);
    call(DEPLOYER, "deploy_contract", request.felts(&args.0))
}

pub fn selector(name: &str) -> Felt {
    get_selector_from_name(name).expect("ASCII name")
}

impl Chain {
    pub fn new(url: &str, vault: Felt, first: u64) -> Result<Self> {
        let rpc = JsonRpcClient::new(Patient(HttpTransport::new(Url::parse(url)?)));
        let runtime = Builder::new_current_thread().enable_all().build()?;
        let id = runtime.block_on(rpc.chain_id()).context("no network")?;
        Ok(Self {
            rpc,
            runtime,
            id,
            vault,
            first,
            times: RefCell::default(),
        })
    }
    fn wait<T, E: Into<anyhow::Error>>(&self, f: impl Future<Output = Result<T, E>>) -> Result<T> {
        self.runtime.block_on(f).map_err(Into::into)
    }
    pub fn id(&self) -> Fr {
        fr(self.id)
    }

    /// The day on which the vault was deployed.
    pub fn first_day(&self, length: u64) -> Result<u64> {
        Ok(self.time_of(self.first)? / length)
    }

    pub fn time_of(&self, block: u64) -> Result<u64> {
        self.time(BlockId::Number(block))
    }
    /// The time of the latest block.
    pub fn now(&self) -> Result<u64> {
        self.time(LATEST)
    }
    pub fn height(&self) -> Result<u64> {
        self.wait(self.rpc.block_number())
    }
    fn time(&self, block: BlockId) -> Result<u64> {
        Ok(match self.wait(self.rpc.get_block_with_tx_hashes(block))? {
            MaybePreConfirmedBlockWithTxHashes::Block(b) => b.timestamp,
            MaybePreConfirmedBlockWithTxHashes::PreConfirmedBlock(b) => b.timestamp,
        })
    }

    /// What one unit of L1, L1 data and L2 gas costs, in the smallest unit of STRK.
    pub fn prices(&self) -> Result<[Felt; 3]> {
        let block = self.wait(self.rpc.get_block_with_tx_hashes(LATEST))?;
        let MaybePreConfirmedBlockWithTxHashes::Block(b) = block else {
            bail!("the latest block is not confirmed");
        };
        Ok([b.l1_gas_price, b.l1_data_gas_price, b.l2_gas_price].map(|p| p.price_in_fri))
    }

    /// The class at an address in a block, if there is one.
    fn class_in(&self, block: BlockId, contract: Felt) -> Result<Option<Felt>> {
        let found = self
            .runtime
            .block_on(self.rpc.get_class_hash_at(block, contract));
        match found {
            Err(ProviderError::StarknetError(StarknetError::ContractNotFound)) => Ok(None),
            found => Ok(Some(found?)),
        }
    }
    pub fn class_at(&self, contract: Felt) -> Result<Option<Felt>> {
        self.class_in(LATEST, contract)
    }
    /// The first block that has the contract.
    pub fn born(&self, contract: Felt) -> Result<u64> {
        let (mut without, mut with) = (0, self.height()?);
        while without + 1 < with {
            let middle = without + (with - without) / 2;
            match self.class_in(BlockId::Number(middle), contract)? {
                Some(_) => with = middle,
                None => without = middle,
            }
        }
        Ok(with)
    }

    pub fn read(&self, contract: Felt, name: &str, args: Args) -> Result<Reader> {
        let request = FunctionCall {
            contract_address: contract,
            entry_point_selector: selector(name),
            calldata: args.0,
        };
        let answer = self.wait(self.rpc.call(request, LATEST));
        Ok(Reader::new(answer.map_err(readable)?))
    }
    pub fn view(&self, name: &str, args: Args) -> Result<Reader> {
        self.read(self.vault, name, args)
    }
    pub fn status(&self) -> Result<Status> {
        Status::read(&mut self.view("status", Args::new())?)
    }
    pub fn custody(&self) -> Result<Custody> {
        Custody::read(&mut self.view("custody", Args::new())?)
    }
    pub fn profile(&self) -> Result<Profile> {
        Profile::read(&mut self.view("profile", Args::new())?)
    }
    /// What every proof for this vault starts from.
    pub fn public(&self) -> Result<Public> {
        let Profile {
            settings,
            ctx,
            token,
        } = self.profile()?;
        let public = Public::new(settings, self.id(), fr(self.vault), fr(token));
        ensure!(public.ctx == ctx, "the vault has another context");
        Ok(public)
    }
    /// The keys with which the operators promise a slot.
    pub fn promise_keys(&self) -> Result<Vec<Point>> {
        let seat = |slot: u64| {
            let mut seat = self.view("seat", Args::new().felt(0u64).felt(slot))?;
            let _address = seat.address()?;
            seat.point()
        };
        (0..3).map(seat).collect()
    }
    pub fn is_spent(&self, marker: Fr) -> Result<bool> {
        self.view("is_spent", Args::new().wide(marker))?.flag()
    }
    pub fn deposit_state(&self, number: u64) -> Result<u64> {
        let mut record = self.view("deposit_record", Args::new().felt(number))?;
        let _ = (record.address()?, record.number()?, record.number()?);
        let _target = record.fr()?;
        record.number()
    }
    pub fn balance(&self, token: Felt, account: Felt) -> Result<u64> {
        let args = Args::new().felt(account);
        self.read(token, "balance_of", args)?.wide()
    }
    /// The STRK of an account in thousandths, rounded down.
    pub fn strk(&self, account: Felt) -> Result<u64> {
        let args = Args::new().felt(account);
        let units = big(self.read(STRK, "balance_of", args)?.fr()?);
        Ok((units / BigUint::from(10u64.pow(15))).try_into()?)
    }

    /// Everything that ever happened to the vault.
    pub fn history(&self) -> Result<Vec<Happened>> {
        let filter = EventFilter {
            from_block: Some(BlockId::Number(self.first)),
            to_block: Some(LATEST),
            address: Some(AddressFilter::Single(self.vault)),
            keys: None,
        };
        let (mut out, mut token) = (vec![], None);
        loop {
            let page = self.wait(self.rpc.get_events(filter.clone(), token, 1000))?;
            for e in page.events {
                let block = e.block_number.context("an event without a block")?;
                let known = self.times.borrow().get(&block).copied();
                let time = known.map_or_else(|| self.time_of(block), Ok)?;
                self.times.borrow_mut().insert(block, time);
                if let Some(event) = Event::read(e.keys, e.data)? {
                    let tx = e.transaction_hash;
                    out.push(Happened { time, tx, event });
                }
            }
            token = page.continuation_token;
            if token.is_none() {
                return Ok(out);
            }
        }
    }

    /// The arguments of each call of the vault's `name` that a transaction made.
    pub fn arguments(&self, tx: Felt, name: &str) -> Result<Vec<Reader>> {
        let tx = self.wait(self.rpc.get_transaction_by_hash(tx, None))?;
        let Transaction::Invoke(InvokeTransaction::V3(tx)) = tx else {
            bail!("not a transaction of an account");
        };
        let mut data = Reader::new(tx.calldata);
        let mut out = vec![];
        for _ in 0..data.number()? {
            let (to, entry) = (data.felt()?, data.felt()?);
            let args = data.many(Reader::felt)?;
            if (to, entry) == (self.vault, selector(name)) {
                out.push(Reader::new(args));
            }
        }
        Ok(out)
    }

    fn account(&self, who: &Key) -> SingleOwnerAccount<&JsonRpcClient<Patient>, LocalWallet> {
        let signer = LocalWallet::from(SigningKey::from_secret_scalar(who.key));
        let (rpc, id) = (&self.rpc, self.id);
        SingleOwnerAccount::new(rpc, signer, who.address, id, ExecutionEncoding::New)
    }
    fn check_class(&self, who: &Key) -> Result<()> {
        let class = self.class_at(who.address)?.context("no such account")?;
        let ContractClass::Sierra(class) = self.wait(self.rpc.get_class(LATEST, class))? else {
            bail!("account {:#x} has a Cairo 0 class", who.address);
        };
        let mut version = Reader::new(class.sierra_program[..2].to_vec());
        let (major, minor) = (version.number()?, version.number()?);
        ensure!(
            (major, minor) >= OLDEST_CLASS,
            "account {:#x} has a Sierra {major}.{minor} class, and {}.{} is the oldest accepted",
            who.address,
            OLDEST_CLASS.0,
            OLDEST_CLASS.1
        );
        Ok(())
    }

    fn estimate(&self, query: BroadcastedTransaction) -> Result<FeeEstimate> {
        self.wait(self.rpc.estimate_fee_single(query, [], LATEST))
            .map_err(readable)
    }

    /// Asks for an estimate, which fails with the reason if the calls would, and
    /// sends. `before` receives the nonce and the hash before
    /// anything leaves this computer, so a caller can look for the transaction
    /// after a restart. If it is lost, sending again with the same nonce cannot
    /// make it happen twice.
    pub fn send(
        &self,
        who: &Key,
        calls: Vec<Call>,
        nonce: Option<Felt>,
        before: impl FnOnce(Felt, Felt) -> Result<()>,
    ) -> Result<Receipt> {
        self.check_class(who)?;
        let account = self.account(who);
        let nonce = nonce.map_or_else(|| self.wait(account.get_nonce()), Ok)?;
        let widest = bounded!(account.execute_v3(calls.clone()).nonce(nonce), WIDEST).prepared();
        let query = self.wait(prepared(widest)?.get_invoke_request(true, false))?;
        let fee = self.estimate(BroadcastedTransaction::Invoke(query))?;
        let sent = prepared(bounded!(account.execute_v3(calls).nonce(nonce), fee).prepared())?;
        let hash = sent.transaction_hash(false);
        before(nonce, hash)?;
        if let Err(error) = self.wait(sent.send()) {
            // It may have arrived although the answer did not.
            return self.outcome(hash)?.ok_or_else(|| readable(error));
        }
        self.settled(hash)
    }
    pub fn submit(&self, who: &Key, calls: Vec<Call>) -> Result<Receipt> {
        self.send(who, calls, None, |_, _| Ok(()))
    }

    /// What became of a transaction, or `None` when the network has not seen it.
    /// Waits for its block, so that every later read includes it.
    pub fn outcome(&self, tx: Felt) -> Result<Option<Receipt>> {
        let missing = StarknetError::TransactionHashNotFound;
        let found = loop {
            let found = match self.runtime.block_on(self.rpc.get_transaction_receipt(tx)) {
                Err(ProviderError::StarknetError(e)) if e == missing => return Ok(None),
                found => found?,
            };
            if let ReceiptBlock::Block { block_number, .. } = found.block {
                if self.height()? >= block_number {
                    break found.receipt;
                }
            }
            self.pause();
        };
        if let ExecutionResult::Reverted { reason: why } = found.execution_result() {
            return Err(Refused(reason(why)).into());
        }
        let used = match found {
            TransactionReceipt::Invoke(r) => r.execution_resources,
            TransactionReceipt::Declare(r) => r.execution_resources,
            _ => bail!("not a transaction of an account"),
        };
        let gas = Gas {
            l2: used.l2_gas,
            l1_data: used.l1_data_gas,
        };
        Ok(Some(Receipt { tx, gas }))
    }
    fn pause(&self) {
        let pause = async { tokio::time::sleep(Duration::from_millis(500)).await };
        self.runtime.block_on(pause);
    }
    fn settled(&self, tx: Felt) -> Result<Receipt> {
        for _ in 0..600 {
            if let Some(receipt) = self.outcome(tx)? {
                return Ok(receipt);
            }
            self.pause();
        }
        bail!("transaction {tx:#x} is not in a block yet")
    }

    /// Declares a built class unless the network has it. Returns its hash.
    pub fn declare(&self, who: &Key, sierra: &[u8], casm: &[u8]) -> Result<Felt> {
        let class: SierraClass = serde_json::from_slice(sierra)?;
        let casm: CompiledClass = serde_json::from_slice(casm)?;
        let hash = class.class_hash()?;
        if self.wait(self.rpc.get_class(LATEST, hash)).is_ok() {
            return Ok(hash);
        }
        let account = self.account(who);
        let (class, compiled) = (Arc::new(class.flatten()?), casm.class_hash()?);
        let nonce = self.wait(account.get_nonce())?;
        let declaration = || account.declare_v3(class.clone(), compiled).nonce(nonce);
        let widest = prepared(bounded!(declaration(), WIDEST).prepared())?;
        let query = self.wait(widest.get_declare_request(true, false))?;
        let fee = self.estimate(BroadcastedTransaction::Declare(query))?;
        let declaration = bounded!(declaration(), fee);
        let sent = self.wait(declaration.send()).map_err(readable)?;
        self.settled(sent.transaction_hash)?;
        Ok(hash)
    }

    /// Deploys a declared class unless it is there already with these arguments.
    pub fn deploy(&self, who: &Key, class: Felt, args: &Args) -> Result<Felt> {
        let deployed = address(class, args);
        if self.class_at(deployed)?.is_none() {
            self.submit(who, vec![deployment(class, args)])?;
        }
        Ok(deployed)
    }
}

fn prepared<T, E>(transaction: Result<T, E>) -> Result<T> {
    transaction.map_err(|_| anyhow!("incomplete transaction"))
}

fn readable(error: anyhow::Error) -> anyhow::Error {
    type Failure = AccountError<<LocalWallet as Signer>::SignError>;
    let from_network = |e: &ProviderError| matches!(e, ProviderError::StarknetError(_));
    let refused = match error.downcast_ref::<Failure>() {
        Some(AccountError::Provider(e)) => from_network(e),
        _ => error.downcast_ref().is_some_and(from_network),
    };
    match refused {
        true => Refused(reason(&format!("{error:?}"))).into(),
        false => error,
    }
}

/// The Cairo messages in a node's long error text, for example `day locked`.
fn reason(text: &str) -> String {
    let messages = text.split("('").skip(1);
    let mut messages: Vec<_> = messages
        .filter_map(|part| Some(part.split_once("')")?.0))
        .filter(|m| !["ENTRYPOINT_FAILED", "argent/multicall-failed"].contains(m))
        .collect();
    messages.dedup();
    match messages.is_empty() {
        true => text.to_string(),
        false => messages.join(", "),
    }
}
