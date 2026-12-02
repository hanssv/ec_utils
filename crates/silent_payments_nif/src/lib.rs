use rustler::{Binary, Env, NewBinary};
use silentpayments::receiving::{Label, Receiver};
use silentpayments::secp256k1::{PublicKey, SecretKey, XOnlyPublicKey};
use silentpayments::sending::generate_recipient_pubkeys;
use silentpayments::utils::OutPoint;
use silentpayments::utils::receiving::{
    calculate_ecdh_shared_secret as recv_shared_secret, calculate_tweak_data,
};
use silentpayments::utils::sending::calculate_partial_secret;
use silentpayments::{Network, SilentPaymentCode, SilentPaymentKeyMaterial, SpVersion};

#[rustler::nif]
fn is_loaded() -> bool {
    true
}

fn parse_network(network: &str) -> Result<Network, rustler::Error> {
    match network {
        "mainnet" => Ok(Network::Mainnet),
        "testnet" => Ok(Network::Testnet),
        "regtest" => Ok(Network::Regtest),
        _ => Err(rustler::Error::BadArg),
    }
}

fn parse_pubkey(bin: &[u8]) -> Result<PublicKey, rustler::Error> {
    PublicKey::from_slice(bin).map_err(|_| rustler::Error::BadArg)
}

fn parse_seckey(bin: &[u8]) -> Result<SecretKey, rustler::Error> {
    SecretKey::from_slice(bin).map_err(|_| rustler::Error::BadArg)
}

fn parse_xonly(bin: &[u8]) -> Result<XOnlyPublicKey, rustler::Error> {
    XOnlyPublicKey::from_slice(bin).map_err(|_| rustler::Error::BadArg)
}

fn parse_outpoints(outpoints: Vec<Binary>) -> Result<Vec<OutPoint>, rustler::Error> {
    outpoints
        .into_iter()
        .map(|b| {
            let arr: [u8; 36] = b
                .as_slice()
                .try_into()
                .map_err(|_| rustler::Error::BadArg)?;
            Ok(OutPoint::from_bytes(arr))
        })
        .collect()
}

fn to_binary<'a>(env: Env<'a>, bytes: &[u8]) -> Binary<'a> {
    let mut nb = NewBinary::new(env, bytes.len());
    nb.as_mut_slice().copy_from_slice(bytes);
    nb.into()
}

#[rustler::nif]
fn encode_address<'a>(
    env: Env<'a>,
    scan_pk_bin: Binary,
    spend_pk_bin: Binary,
    network: String,
) -> Result<Binary<'a>, rustler::Error> {
    let scan_pk = parse_pubkey(scan_pk_bin.as_slice())?;
    let spend_pk = parse_pubkey(spend_pk_bin.as_slice())?;
    let net = parse_network(&network)?;
    let code = SilentPaymentCode::new_v0(scan_pk, spend_pk, net);
    let s = code.to_string();
    Ok(to_binary(env, s.as_bytes()))
}

#[rustler::nif]
fn decode_address<'a>(
    env: Env<'a>,
    addr_bin: Binary,
) -> Result<(u8, Binary<'a>, Binary<'a>, String), rustler::Error> {
    let s = std::str::from_utf8(addr_bin.as_slice()).map_err(|_| rustler::Error::BadArg)?;
    let code = SilentPaymentCode::try_from(s).map_err(|_| rustler::Error::BadArg)?;
    let net_str = match code.network() {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Regtest => "regtest",
    };
    let ver: u8 = code.version().into();
    let km = SilentPaymentKeyMaterial::from(code);
    Ok((
        ver,
        to_binary(env, &km.scan_key().serialize()),
        to_binary(env, &km.m_pubkey().serialize()),
        net_str.to_string(),
    ))
}

#[rustler::nif]
fn create_label<'a>(
    env: Env<'a>,
    scan_sk_bin: Binary,
    spend_pk_bin: Binary,
    m: u32,
    network: String,
) -> Result<Binary<'a>, rustler::Error> {
    let scan_sk = parse_seckey(scan_sk_bin.as_slice())?;
    let spend_pk = parse_pubkey(spend_pk_bin.as_slice())?;
    let net = parse_network(&network)?;
    let secp = silentpayments::secp256k1::Secp256k1::new();
    let scan_pk = scan_sk.public_key(&secp);
    let mut receiver = Receiver::new(
        SpVersion::ZERO,
        scan_pk,
        spend_pk,
        Label::new(scan_sk, 0),
        net,
    )
    .map_err(|_| rustler::Error::BadArg)?;
    let label = Label::new(scan_sk, m);
    receiver
        .add_label(label.clone())
        .map_err(|_| rustler::Error::BadArg)?;
    let code = receiver
        .receiving_code_for_label(&label)
        .map_err(|_| rustler::Error::BadArg)?;
    Ok(to_binary(env, code.to_string().as_bytes()))
}

#[rustler::nif]
fn create_outputs<'a>(
    env: Env<'a>,
    input_keys: Vec<(Binary, bool)>,
    outpoints_bin: Vec<Binary>,
    recipients_bin: Vec<Binary>,
) -> Result<Vec<(Binary<'a>, Vec<Binary<'a>>)>, rustler::Error> {
    let mut keys = Vec::with_capacity(input_keys.len());
    for (sk_bin, is_taproot) in input_keys {
        keys.push((parse_seckey(sk_bin.as_slice())?, is_taproot));
    }
    let outpoints = parse_outpoints(outpoints_bin)?;
    let partial_secret =
        calculate_partial_secret(&keys, &outpoints).map_err(|_| rustler::Error::BadArg)?;

    let mut codes = Vec::with_capacity(recipients_bin.len());
    for r_bin in &recipients_bin {
        let s = std::str::from_utf8(r_bin.as_slice()).map_err(|_| rustler::Error::BadArg)?;
        let code = SilentPaymentCode::try_from(s).map_err(|_| rustler::Error::BadArg)?;
        codes.push(code);
    }

    let map =
        generate_recipient_pubkeys(codes, partial_secret).map_err(|_| rustler::Error::BadArg)?;

    let mut out = Vec::new();
    for (code, pks) in map {
        let code_bin = to_binary(env, code.to_string().as_bytes());
        let pk_bins: Vec<Binary<'a>> = pks
            .into_iter()
            .map(|pk| to_binary(env, &pk.serialize()))
            .collect();
        out.push((code_bin, pk_bins));
    }
    Ok(out)
}

#[rustler::nif]
fn scan_outputs<'a>(
    env: Env<'a>,
    scan_sk_bin: Binary,
    spend_pk_bin: Binary,
    labels_m: Vec<u32>,
    input_pubkeys_bin: Vec<Binary>,
    outpoints_bin: Vec<Binary>,
    outputs_xonly_bin: Vec<Binary>,
    network: String,
) -> Result<Vec<(Binary<'a>, Binary<'a>, Option<Binary<'a>>)>, rustler::Error> {
    let scan_sk = parse_seckey(scan_sk_bin.as_slice())?;
    let spend_pk = parse_pubkey(spend_pk_bin.as_slice())?;
    let net = parse_network(&network)?;
    let secp = silentpayments::secp256k1::Secp256k1::new();
    let scan_pk = scan_sk.public_key(&secp);

    let mut receiver = Receiver::new(
        SpVersion::ZERO,
        scan_pk,
        spend_pk,
        Label::new(scan_sk, 0),
        net,
    )
    .map_err(|_| rustler::Error::BadArg)?;
    for m in labels_m {
        receiver
            .add_label(Label::new(scan_sk, m))
            .map_err(|_| rustler::Error::BadArg)?;
    }

    let mut pks = Vec::with_capacity(input_pubkeys_bin.len());
    for b in input_pubkeys_bin {
        pks.push(parse_pubkey(b.as_slice())?);
    }
    let pk_refs: Vec<&PublicKey> = pks.iter().collect();
    let outpoints = parse_outpoints(outpoints_bin)?;

    let tweak_data =
        calculate_tweak_data(&pk_refs, &outpoints).map_err(|_| rustler::Error::BadArg)?;
    let shared_secret = recv_shared_secret(&tweak_data, &scan_sk);

    let mut outputs = Vec::with_capacity(outputs_xonly_bin.len());
    for b in outputs_xonly_bin {
        outputs.push(parse_xonly(b.as_slice())?);
    }

    let found = receiver
        .scan_transaction(&shared_secret, &outputs)
        .map_err(|_| rustler::Error::BadArg)?;

    let mut res = Vec::new();
    for (maybe_label, inner_map) in found {
        let label_bin = maybe_label.map(|l| to_binary(env, &l.as_inner().to_be_bytes()));
        for (xonly, tweak_scalar) in inner_map {
            let tweak_bytes: [u8; 32] = tweak_scalar.to_be_bytes();
            res.push((
                to_binary(env, &xonly.serialize()),
                to_binary(env, &tweak_bytes),
                label_bin.clone(),
            ));
        }
    }
    Ok(res)
}

rustler::init!("ecu_silent_payments_nif");
