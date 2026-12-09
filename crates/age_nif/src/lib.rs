use age::pq;
use age::secrecy::ExposeSecret;
use age::x25519;
use rustler::{Binary, Env, NewBinary};
use std::io::{Read, Write};
use std::str::FromStr;

#[rustler::nif]
fn is_loaded() -> bool {
    true
}

fn to_binary<'a>(env: Env<'a>, bytes: &[u8]) -> Binary<'a> {
    let mut nb = NewBinary::new(env, bytes.len());
    nb.as_mut_slice().copy_from_slice(bytes);
    nb.into()
}

#[rustler::nif]
#[allow(deprecated)]
fn generate_x25519<'a>(env: Env<'a>) -> (Binary<'a>, Binary<'a>) {
    let id = x25519::Identity::generate();
    let rec = id.to_public();
    let id_str = id.to_string();
    let rec_str = rec.to_string();
    (
        to_binary(env, rec_str.as_bytes()),
        to_binary(env, id_str.expose_secret().as_bytes()),
    )
}

#[rustler::nif]
fn generate_pq<'a>(env: Env<'a>) -> (Binary<'a>, Binary<'a>) {
    let id = pq::Identity::generate();
    let rec = id.to_public();
    let id_str = id.to_string();
    let rec_str = rec.to_string();
    (
        to_binary(env, rec_str.as_bytes()),
        to_binary(env, id_str.expose_secret().as_bytes()),
    )
}

#[rustler::nif]
#[allow(deprecated)]
fn encrypt<'a>(
    env: Env<'a>,
    recipients_bin: Vec<Binary>,
    plaintext: Binary,
) -> Result<Binary<'a>, rustler::Error> {
    let mut recs: Vec<Box<dyn age::Recipient + Send>> = Vec::with_capacity(recipients_bin.len());
    for r_bin in recipients_bin {
        let s = std::str::from_utf8(r_bin.as_slice()).map_err(|_| rustler::Error::BadArg)?;
        if s.starts_with("age1pq1") {
            let r = pq::Recipient::from_str(s).map_err(|_| rustler::Error::BadArg)?;
            recs.push(Box::new(r));
        } else {
            let r = x25519::Recipient::from_str(s).map_err(|_| rustler::Error::BadArg)?;
            recs.push(Box::new(r));
        }
    }
    let encryptor =
        age::Encryptor::with_recipients(recs.iter().map(|r| r.as_ref() as &dyn age::Recipient))
            .map_err(|_| rustler::Error::BadArg)?;
    let mut encrypted = vec![];
    let mut writer = encryptor
        .wrap_output(&mut encrypted)
        .map_err(|_| rustler::Error::BadArg)?;
    writer
        .write_all(plaintext.as_slice())
        .map_err(|_| rustler::Error::BadArg)?;
    writer.finish().map_err(|_| rustler::Error::BadArg)?;
    Ok(to_binary(env, &encrypted))
}

#[rustler::nif]
fn decrypt<'a>(
    env: Env<'a>,
    identities_bin: Vec<Binary>,
    ciphertext: Binary,
) -> Result<Binary<'a>, rustler::Error> {
    let mut ids: Vec<Box<dyn age::Identity>> = Vec::with_capacity(identities_bin.len());
    for id_bin in identities_bin {
        let s = std::str::from_utf8(id_bin.as_slice()).map_err(|_| rustler::Error::BadArg)?;
        if s.starts_with("AGE-SECRET-KEY-PQ-1") {
            let id = pq::Identity::from_str(s).map_err(|_| rustler::Error::BadArg)?;
            ids.push(Box::new(id));
        } else {
            let id = x25519::Identity::from_str(s).map_err(|_| rustler::Error::BadArg)?;
            ids.push(Box::new(id));
        }
    }
    let decryptor =
        age::Decryptor::new(ciphertext.as_slice()).map_err(|_| rustler::Error::BadArg)?;
    let mut decrypted = vec![];
    let mut reader = decryptor
        .decrypt(ids.iter().map(|i| i.as_ref()))
        .map_err(|_| rustler::Error::BadArg)?;
    reader
        .read_to_end(&mut decrypted)
        .map_err(|_| rustler::Error::BadArg)?;
    Ok(to_binary(env, &decrypted))
}

rustler::init!("ecu_age_nif");
