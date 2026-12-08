use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use rustler::{Binary, Env, NewBinary};
use sha2::Sha512;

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

fn parse_64(b: &[u8]) -> Result<[u8; 64], rustler::Error> {
    b.try_into().map_err(|_| rustler::Error::BadArg)
}

fn parse_point(b: &[u8]) -> Result<RistrettoPoint, rustler::Error> {
    let comp = CompressedRistretto::from_slice(b).map_err(|_| rustler::Error::BadArg)?;
    comp.decompress().ok_or(rustler::Error::BadArg)
}

#[rustler::nif]
fn decode_valid(b: Binary) -> bool {
    parse_point(b.as_slice()).is_ok()
}

#[rustler::nif]
fn from_uniform_bytes<'a>(env: Env<'a>, bytes: Binary) -> Result<Binary<'a>, rustler::Error> {
    let arr = parse_64(bytes.as_slice())?;
    let pt = RistrettoPoint::from_uniform_bytes(&arr);
    Ok(to_binary(env, pt.compress().as_bytes()))
}

#[rustler::nif]
fn hash_from_bytes<'a>(env: Env<'a>, msg: Binary) -> Binary<'a> {
    let pt = RistrettoPoint::hash_from_bytes::<Sha512>(msg.as_slice());
    to_binary(env, pt.compress().as_bytes())
}

#[rustler::nif]
fn add<'a>(env: Env<'a>, a: Binary, b: Binary) -> Result<Binary<'a>, rustler::Error> {
    let pa = parse_point(a.as_slice())?;
    let pb = parse_point(b.as_slice())?;
    Ok(to_binary(env, (pa + pb).compress().as_bytes()))
}

#[rustler::nif]
fn scalar_mul<'a>(
    env: Env<'a>,
    s_le: Binary,
    pt_bin: Binary,
) -> Result<Binary<'a>, rustler::Error> {
    let s = Scalar::from_bytes_mod_order(parse_32(s_le.as_slice())?);
    let pt = parse_point(pt_bin.as_slice())?;
    Ok(to_binary(env, (pt * s).compress().as_bytes()))
}

#[rustler::nif]
fn scalar_mul_base<'a>(env: Env<'a>, s_le: Binary) -> Result<Binary<'a>, rustler::Error> {
    let s = Scalar::from_bytes_mod_order(parse_32(s_le.as_slice())?);
    let pt = RistrettoPoint::mul_base(&s);
    Ok(to_binary(env, pt.compress().as_bytes()))
}

rustler::init!("ecu_ristretto255_nif");
