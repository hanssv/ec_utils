use rustler::{Binary, Env, NewBinary};
use schnorr_fun::adaptor::{Adaptor, EncryptedSign, EncryptedSignature};
use schnorr_fun::fun::{Point, Scalar, marker::*};
use schnorr_fun::{Message, Schnorr, Signature};

#[rustler::nif]
fn is_loaded() -> bool {
    true
}

fn to_binary<'a>(env: Env<'a>, bytes: &[u8]) -> Binary<'a> {
    let mut nb = NewBinary::new(env, bytes.len());
    nb.as_mut_slice().copy_from_slice(bytes);
    nb.into()
}

fn parse_32(b: &[u8]) -> Result<[u8; 32], rustler::Error> {
    b.try_into().map_err(|_| rustler::Error::BadArg)
}

fn parse_33(b: &[u8]) -> Result<[u8; 33], rustler::Error> {
    b.try_into().map_err(|_| rustler::Error::BadArg)
}

fn parse_64(b: &[u8]) -> Result<[u8; 64], rustler::Error> {
    b.try_into().map_err(|_| rustler::Error::BadArg)
}

fn parse_nonzero_scalar(b: &[u8]) -> Result<Scalar<Secret, NonZero>, rustler::Error> {
    let arr = parse_32(b)?;
    Scalar::from_bytes(arr)
        .and_then(|s| s.non_zero())
        .ok_or(rustler::Error::BadArg)
}

fn parse_point(b: &[u8]) -> Result<Point<Normal, Public, NonZero>, rustler::Error> {
    let arr = parse_33(b)?;
    Point::from_bytes(arr).ok_or(rustler::Error::BadArg)
}

fn parse_xonly(b: &[u8]) -> Result<Point<EvenY, Public, NonZero>, rustler::Error> {
    let arr = parse_32(b)?;
    Point::from_xonly_bytes(arr).ok_or(rustler::Error::BadArg)
}

#[rustler::nif]
fn pre_sign<'a>(
    env: Env<'a>,
    seckey_bin: Binary,
    enc_pk_bin: Binary,
    msg_bin: Binary,
) -> Result<(Binary<'a>, Binary<'a>, bool), rustler::Error> {
    let schnorr = Schnorr::<sha2::Sha256, _>::verify_only();
    let sk = parse_nonzero_scalar(seckey_bin.as_slice())?;
    let kp = schnorr.new_keypair(sk);
    let y_pt = parse_point(enc_pk_bin.as_slice())?;
    let msg = Message::raw(msg_bin.as_slice());

    // Use deterministic nonce via Sha256
    let det_schnorr = schnorr_fun::new_with_deterministic_nonces::<sha2::Sha256>();
    let enc_sig = det_schnorr.encrypted_sign(&kp, &y_pt, msg);
    let r_bytes = enc_sig.R.to_xonly_bytes();
    let s_hat_bytes = enc_sig.s_hat.to_bytes();
    let _ = schnorr;
    Ok((
        to_binary(env, &r_bytes),
        to_binary(env, &s_hat_bytes),
        enc_sig.needs_negation,
    ))
}

#[rustler::nif]
fn pre_verify(
    pk_xonly_bin: Binary,
    enc_pk_bin: Binary,
    msg_bin: Binary,
    r_bin: Binary,
    s_hat_bin: Binary,
    needs_negation: bool,
) -> Result<bool, rustler::Error> {
    let schnorr = Schnorr::<sha2::Sha256, _>::verify_only();
    let pk = parse_xonly(pk_xonly_bin.as_slice())?;
    let y_pt = parse_point(enc_pk_bin.as_slice())?;
    let r_pt = parse_xonly(r_bin.as_slice())?;
    let s_hat = Scalar::<Public, Zero>::from_bytes(parse_32(s_hat_bin.as_slice())?)
        .ok_or(rustler::Error::BadArg)?;
    let enc_sig = EncryptedSignature {
        R: r_pt,
        s_hat,
        needs_negation,
    };
    let msg = Message::raw(msg_bin.as_slice());
    Ok(schnorr.verify_encrypted_signature(&pk, &y_pt, msg, &enc_sig))
}

#[rustler::nif]
fn adapt<'a>(
    env: Env<'a>,
    dec_key_bin: Binary,
    r_bin: Binary,
    s_hat_bin: Binary,
    needs_negation: bool,
) -> Result<Binary<'a>, rustler::Error> {
    let schnorr = Schnorr::<sha2::Sha256, _>::verify_only();
    let y_sec = parse_nonzero_scalar(dec_key_bin.as_slice())?;
    let r_pt = parse_xonly(r_bin.as_slice())?;
    let s_hat = Scalar::<Public, Zero>::from_bytes(parse_32(s_hat_bin.as_slice())?)
        .ok_or(rustler::Error::BadArg)?;
    let enc_sig = EncryptedSignature {
        R: r_pt,
        s_hat,
        needs_negation,
    };
    let sig = schnorr.decrypt_signature(y_sec, enc_sig);
    Ok(to_binary(env, &sig.to_bytes()))
}

#[rustler::nif]
fn extract<'a>(
    env: Env<'a>,
    enc_pk_bin: Binary,
    r_bin: Binary,
    s_hat_bin: Binary,
    needs_negation: bool,
    sig_bin: Binary,
) -> Result<Option<Binary<'a>>, rustler::Error> {
    let schnorr = Schnorr::<sha2::Sha256, _>::verify_only();
    let y_pt = parse_point(enc_pk_bin.as_slice())?;
    let r_pt = parse_xonly(r_bin.as_slice())?;
    let s_hat = Scalar::<Public, Zero>::from_bytes(parse_32(s_hat_bin.as_slice())?)
        .ok_or(rustler::Error::BadArg)?;
    let enc_sig = EncryptedSignature {
        R: r_pt,
        s_hat,
        needs_negation,
    };
    let sig = Signature::from_bytes(parse_64(sig_bin.as_slice())?).ok_or(rustler::Error::BadArg)?;
    Ok(schnorr
        .recover_decryption_key(&y_pt, &enc_sig, &sig)
        .map(|y| to_binary(env, &y.to_bytes())))
}

rustler::init!("ecu_adaptor_nif");
