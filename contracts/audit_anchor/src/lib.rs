//! Audit anchor: Scam Shield writes the head hash of its hash-chained verdict log here, so a verdict receipt can
//! later be checked against a value the operator cannot rewrite. Only the owner may anchor; sequence numbers must
//! strictly increase; every anchor and every ownership change is an event. Ownership moves in two steps
//! (propose, then accept by the new account), so a typo cannot lock the anchor forever.
#![no_std]
use concordium_std::*;

#[derive(Serialize, SchemaType, Clone, Debug, PartialEq, Eq)]
pub struct Anchor {
    /// Sequence number of the last log entry covered by `head`.
    pub seq: u64,
    /// SHA-256 head of the hash chain after entry `seq`.
    pub head: HashSha2256,
    /// Block time when the anchor was written.
    pub at: Timestamp,
}

#[derive(Serialize, SchemaType)]
pub struct State {
    pub owner: AccountAddress,
    pub proposed_owner: Option<AccountAddress>,
    pub latest: Option<Anchor>,
}

#[derive(Serialize, SchemaType)]
pub struct AnchorParams {
    pub seq: u64,
    pub head: HashSha2256,
}

#[derive(Serialize, SchemaType, Debug, PartialEq, Eq)]
pub enum Event {
    Anchored(Anchor),
    OwnershipProposed { owner: AccountAddress, proposed: AccountAddress },
    OwnerChanged { old: AccountAddress, new: AccountAddress },
}

#[derive(Debug, PartialEq, Eq, Reject, Serialize, SchemaType)]
pub enum Error {
    #[from(ParseError)]
    Parse,
    NotOwner,
    NotProposedOwner,
    SeqNotIncreasing,
    #[from(LogError)]
    Log,
}

#[init(contract = "audit_anchor", event = "Event")]
fn init(ctx: &InitContext, _state_builder: &mut StateBuilder) -> InitResult<State> {
    Ok(State { owner: ctx.init_origin(), proposed_owner: None, latest: None })
}

#[receive(contract = "audit_anchor", name = "anchor", parameter = "AnchorParams", error = "Error", mutable, enable_logger)]
fn anchor(ctx: &ReceiveContext, host: &mut Host<State>, logger: &mut Logger) -> Result<(), Error> {
    ensure!(ctx.sender().matches_account(&host.state().owner), Error::NotOwner);
    let p: AnchorParams = ctx.parameter_cursor().get()?;
    if let Some(prev) = &host.state().latest {
        ensure!(p.seq > prev.seq, Error::SeqNotIncreasing);
    }
    let a = Anchor { seq: p.seq, head: p.head, at: ctx.metadata().slot_time() };
    logger.log(&Event::Anchored(a.clone()))?;
    host.state_mut().latest = Some(a);
    Ok(())
}

#[receive(contract = "audit_anchor", name = "proposeOwner", parameter = "AccountAddress", error = "Error", mutable, enable_logger)]
fn propose_owner(ctx: &ReceiveContext, host: &mut Host<State>, logger: &mut Logger) -> Result<(), Error> {
    let owner = host.state().owner;
    ensure!(ctx.sender().matches_account(&owner), Error::NotOwner);
    let proposed: AccountAddress = ctx.parameter_cursor().get()?;
    host.state_mut().proposed_owner = Some(proposed);
    logger.log(&Event::OwnershipProposed { owner, proposed })?;
    Ok(())
}

#[receive(contract = "audit_anchor", name = "acceptOwnership", error = "Error", mutable, enable_logger)]
fn accept_ownership(ctx: &ReceiveContext, host: &mut Host<State>, logger: &mut Logger) -> Result<(), Error> {
    let new = match host.state().proposed_owner {
        Some(p) if ctx.sender().matches_account(&p) => p,
        _ => bail!(Error::NotProposedOwner),
    };
    let old = host.state().owner;
    host.state_mut().owner = new;
    host.state_mut().proposed_owner = None;
    logger.log(&Event::OwnerChanged { old, new })?;
    Ok(())
}

#[receive(contract = "audit_anchor", name = "latest", return_value = "Option<Anchor>", error = "Error")]
fn latest(_ctx: &ReceiveContext, host: &Host<State>) -> Result<Option<Anchor>, Error> {
    Ok(host.state().latest.clone())
}

#[receive(contract = "audit_anchor", name = "owner", return_value = "AccountAddress", error = "Error")]
fn owner(_ctx: &ReceiveContext, host: &Host<State>) -> Result<AccountAddress, Error> {
    Ok(host.state().owner)
}
