use audit_anchor::*;
use concordium_smart_contract_testing::*;
use concordium_std::{AccountAddress, HashSha2256, Timestamp};

const OWNER: AccountAddress = AccountAddress([1; 32]);
const OTHER: AccountAddress = AccountAddress([2; 32]);
const SIGNER: Signer = Signer::with_one_key();
const ENERGY: Energy = Energy { energy: 30_000 };

fn setup() -> (Chain, ContractAddress) {
    let mut chain = Chain::builder().block_time(Timestamp::from_timestamp_millis(1_000)).build().unwrap();
    chain.create_account(Account::new(OWNER, Amount::from_ccd(1000)));
    chain.create_account(Account::new(OTHER, Amount::from_ccd(1000)));
    let module = module_load_v1("concordium-out/module.wasm.v1").expect("build the module first: cargo concordium test --out concordium-out/module.wasm.v1");
    let deployed = chain.module_deploy_v1(SIGNER, OWNER, module).unwrap();
    let init = chain
        .contract_init(SIGNER, OWNER, ENERGY, InitContractPayload {
            amount: Amount::zero(),
            mod_ref: deployed.module_reference,
            init_name: OwnedContractName::new_unchecked("init_audit_anchor".into()),
            param: OwnedParameter::empty(),
        })
        .unwrap();
    (chain, init.contract_address)
}

fn call(chain: &mut Chain, c: ContractAddress, sender: AccountAddress, name: &str, param: OwnedParameter) -> Result<ContractInvokeSuccess, ContractInvokeError> {
    chain.contract_update(SIGNER, sender, Address::Account(sender), ENERGY, UpdateContractPayload {
        amount: Amount::zero(),
        address: c,
        receive_name: OwnedReceiveName::new_unchecked(format!("audit_anchor.{name}")),
        message: param,
    })
}

fn anchor(chain: &mut Chain, c: ContractAddress, sender: AccountAddress, seq: u64, head: u8) -> Result<ContractInvokeSuccess, ContractInvokeError> {
    call(chain, c, sender, "anchor", OwnedParameter::from_serial(&AnchorParams { seq, head: HashSha2256([head; 32]) }).unwrap())
}

fn latest(chain: &Chain, c: ContractAddress) -> Option<Anchor> {
    let r = chain
        .contract_invoke(OWNER, Address::Account(OWNER), ENERGY, UpdateContractPayload {
            amount: Amount::zero(),
            address: c,
            receive_name: OwnedReceiveName::new_unchecked("audit_anchor.latest".into()),
            message: OwnedParameter::empty(),
        })
        .unwrap();
    r.parse_return_value().unwrap()
}

fn error_of(e: ContractInvokeError) -> Error { e.parse_return_value().unwrap() }

#[test]
fn owner_anchors_and_event_is_logged() {
    let (mut chain, c) = setup();
    assert_eq!(latest(&chain, c), None);
    let ok = anchor(&mut chain, c, OWNER, 5, 7).unwrap();
    let events: Vec<Event> = ok.events().flat_map(|(_, evs)| evs.iter().map(|e| e.parse().unwrap())).collect();
    let expected = Anchor { seq: 5, head: HashSha2256([7; 32]), at: Timestamp::from_timestamp_millis(1_000) };
    assert_eq!(events, vec![Event::Anchored(expected.clone())]);
    assert_eq!(latest(&chain, c), Some(expected));
}

#[test]
fn stranger_cannot_anchor() {
    let (mut chain, c) = setup();
    let e = anchor(&mut chain, c, OTHER, 1, 1).unwrap_err();
    assert_eq!(error_of(e), Error::NotOwner);
    assert_eq!(latest(&chain, c), None);
}

#[test]
fn sequence_must_strictly_increase() {
    let (mut chain, c) = setup();
    anchor(&mut chain, c, OWNER, 10, 1).unwrap();
    assert_eq!(error_of(anchor(&mut chain, c, OWNER, 10, 2).unwrap_err()), Error::SeqNotIncreasing);
    assert_eq!(error_of(anchor(&mut chain, c, OWNER, 9, 3).unwrap_err()), Error::SeqNotIncreasing);
    anchor(&mut chain, c, OWNER, 11, 4).unwrap();
    assert_eq!(latest(&chain, c).unwrap().seq, 11);
}

#[test]
fn ownership_moves_in_two_steps() {
    let (mut chain, c) = setup();
    let propose = |chain: &mut Chain, from, to: AccountAddress| call(chain, c, from, "proposeOwner", OwnedParameter::from_serial(&to).unwrap());
    // only the owner may propose
    assert_eq!(error_of(propose(&mut chain, OTHER, OTHER).unwrap_err()), Error::NotOwner);
    // accepting without a proposal fails
    assert_eq!(error_of(call(&mut chain, c, OTHER, "acceptOwnership", OwnedParameter::empty()).unwrap_err()), Error::NotProposedOwner);
    propose(&mut chain, OWNER, OTHER).unwrap();
    // a proposal alone changes nothing: the old owner still anchors, the new one cannot yet
    anchor(&mut chain, c, OWNER, 1, 1).unwrap();
    assert_eq!(error_of(anchor(&mut chain, c, OTHER, 2, 2).unwrap_err()), Error::NotOwner);
    // only the proposed account can accept
    assert_eq!(error_of(call(&mut chain, c, OWNER, "acceptOwnership", OwnedParameter::empty()).unwrap_err()), Error::NotProposedOwner);
    let ok = call(&mut chain, c, OTHER, "acceptOwnership", OwnedParameter::empty()).unwrap();
    let events: Vec<Event> = ok.events().flat_map(|(_, evs)| evs.iter().map(|e| e.parse().unwrap())).collect();
    assert_eq!(events, vec![Event::OwnerChanged { old: OWNER, new: OTHER }]);
    assert_eq!(error_of(anchor(&mut chain, c, OWNER, 3, 3).unwrap_err()), Error::NotOwner);
    anchor(&mut chain, c, OTHER, 3, 3).unwrap();
}
