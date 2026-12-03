use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768, MlKem1024};
use rand::rngs::OsRng;
use rustler::{Binary, Env, NewBinary};
use sha2::Sha512;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret as X25519Sec};
use xeddsa::xed25519::{PrivateKey as XEdPriv, PublicKey as XEdPub};
use xeddsa::{Sign, Verify};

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

#[rustler::nif]
fn xeddsa_sign<'a>(
    env: Env<'a>,
    privkey_bin: Binary,
    msg: Binary,
) -> Result<Binary<'a>, rustler::Error> {
    let sk_bytes = parse_32(privkey_bin.as_slice())?;
    let sk = XEdPriv::from(&sk_bytes);
    let sig: [u8; 64] = sk.sign(msg.as_slice(), rand_010::rng());
    Ok(to_binary(env, &sig))
}

#[rustler::nif]
fn xeddsa_verify(pubkey_bin: Binary, msg: Binary, sig_bin: Binary) -> Result<bool, rustler::Error> {
    let pk_bytes = parse_32(pubkey_bin.as_slice())?;
    let sig_bytes = parse_64(sig_bin.as_slice())?;
    let pk = XEdPub(pk_bytes);
    Ok(pk.verify(msg.as_slice(), &sig_bytes).is_ok())
}

fn mlkem_encaps(suite: &[u8], ek_bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>), rustler::Error> {
    match suite {
        b"ml_kem_1024" => {
            let enc = Encoded::<<MlKem1024 as KemCore>::EncapsulationKey>::try_from(ek_bytes)
                .map_err(|_| rustler::Error::BadArg)?;
            let ek = <MlKem1024 as KemCore>::EncapsulationKey::from_bytes(&enc);
            let (ct, ss) = ek
                .encapsulate(&mut OsRng)
                .map_err(|_| rustler::Error::BadArg)?;
            Ok((ct.as_slice().to_vec(), ss.as_slice().to_vec()))
        }
        b"ml_kem_768" => {
            let enc = Encoded::<<MlKem768 as KemCore>::EncapsulationKey>::try_from(ek_bytes)
                .map_err(|_| rustler::Error::BadArg)?;
            let ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(&enc);
            let (ct, ss) = ek
                .encapsulate(&mut OsRng)
                .map_err(|_| rustler::Error::BadArg)?;
            Ok((ct.as_slice().to_vec(), ss.as_slice().to_vec()))
        }
        _ => Err(rustler::Error::BadArg),
    }
}

fn mlkem_decaps(suite: &[u8], dk_bytes: &[u8], ct_bytes: &[u8]) -> Result<Vec<u8>, rustler::Error> {
    match suite {
        b"ml_kem_1024" => {
            let dec = Encoded::<<MlKem1024 as KemCore>::DecapsulationKey>::try_from(dk_bytes)
                .map_err(|_| rustler::Error::BadArg)?;
            let dk = <MlKem1024 as KemCore>::DecapsulationKey::from_bytes(&dec);
            let ct = ml_kem::Ciphertext::<MlKem1024>::try_from(ct_bytes)
                .map_err(|_| rustler::Error::BadArg)?;
            let ss = dk.decapsulate(&ct).map_err(|_| rustler::Error::BadArg)?;
            Ok(ss.as_slice().to_vec())
        }
        b"ml_kem_768" => {
            let dec = Encoded::<<MlKem768 as KemCore>::DecapsulationKey>::try_from(dk_bytes)
                .map_err(|_| rustler::Error::BadArg)?;
            let dk = <MlKem768 as KemCore>::DecapsulationKey::from_bytes(&dec);
            let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ct_bytes)
                .map_err(|_| rustler::Error::BadArg)?;
            let ss = dk.decapsulate(&ct).map_err(|_| rustler::Error::BadArg)?;
            Ok(ss.as_slice().to_vec())
        }
        _ => Err(rustler::Error::BadArg),
    }
}

fn derive_pqxdh_sk(
    dh1: &[u8; 32],
    dh2: &[u8; 32],
    dh3: &[u8; 32],
    dh4: Option<&[u8; 32]>,
    kem_ss: &[u8],
    info: &[u8],
) -> Result<[u8; 32], rustler::Error> {
    let mut ikm = Vec::with_capacity(32 + 32 * 4 + kem_ss.len());
    ikm.extend_from_slice(&[0xffu8; 32]);
    ikm.extend_from_slice(dh1);
    ikm.extend_from_slice(dh2);
    ikm.extend_from_slice(dh3);
    if let Some(d4) = dh4 {
        ikm.extend_from_slice(d4);
    }
    ikm.extend_from_slice(kem_ss);

    let salt = [0u8; 64];
    let hk = Hkdf::<Sha512>::new(Some(&salt), &ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .map_err(|_| rustler::Error::BadArg)?;
    Ok(okm)
}

#[rustler::nif]
#[allow(clippy::too_many_arguments)]
fn pqxdh_initiate<'a>(
    env: Env<'a>,
    suite: Binary,
    alice_ik_priv: Binary,
    bob_ik_pub: Binary,
    bob_spk_pub: Binary,
    bob_spk_sig: Binary,
    bob_pqpk: Binary,
    bob_pqpk_sig: Binary,
    opt_bob_opk_pub: Option<Binary>,
    info: Binary,
) -> Result<(Binary<'a>, Binary<'a>, Binary<'a>, Binary<'a>), rustler::Error> {
    let b_ik_bytes = parse_32(bob_ik_pub.as_slice())?;
    let b_spk_bytes = parse_32(bob_spk_pub.as_slice())?;
    let b_spk_sig_bytes = parse_64(bob_spk_sig.as_slice())?;
    let b_pqpk_sig_bytes = parse_64(bob_pqpk_sig.as_slice())?;

    let verifier = XEdPub(b_ik_bytes);
    if verifier.verify(&b_spk_bytes, &b_spk_sig_bytes).is_err() {
        return Err(rustler::Error::BadArg);
    }
    if verifier
        .verify(bob_pqpk.as_slice(), &b_pqpk_sig_bytes)
        .is_err()
    {
        return Err(rustler::Error::BadArg);
    }

    let a_ik_sec = X25519Sec::from(parse_32(alice_ik_priv.as_slice())?);
    let a_ik_pub = X25519Pub::from(&a_ik_sec);
    let b_ik = X25519Pub::from(b_ik_bytes);
    let b_spk = X25519Pub::from(b_spk_bytes);

    let a_ek_sec = X25519Sec::random_from_rng(OsRng);
    let a_ek_pub = X25519Pub::from(&a_ek_sec);

    let dh1 = a_ik_sec.diffie_hellman(&b_spk);
    let dh2 = a_ek_sec.diffie_hellman(&b_ik);
    let dh3 = a_ek_sec.diffie_hellman(&b_spk);
    if !dh1.was_contributory() || !dh2.was_contributory() || !dh3.was_contributory() {
        return Err(rustler::Error::BadArg);
    }

    let dh4_val = match opt_bob_opk_pub {
        Some(opk_bin) => {
            let b_opk = X25519Pub::from(parse_32(opk_bin.as_slice())?);
            let dh4 = a_ek_sec.diffie_hellman(&b_opk);
            if !dh4.was_contributory() {
                return Err(rustler::Error::BadArg);
            }
            Some(*dh4.as_bytes())
        }
        None => None,
    };

    let (ct, kem_ss) = mlkem_encaps(suite.as_slice(), bob_pqpk.as_slice())?;
    let sk = derive_pqxdh_sk(
        dh1.as_bytes(),
        dh2.as_bytes(),
        dh3.as_bytes(),
        dh4_val.as_ref(),
        &kem_ss,
        info.as_slice(),
    )?;

    let mut ad = [0u8; 64];
    ad[0..32].copy_from_slice(a_ik_pub.as_bytes());
    ad[32..64].copy_from_slice(&b_ik_bytes);

    Ok((
        to_binary(env, &sk),
        to_binary(env, a_ek_pub.as_bytes()),
        to_binary(env, &ct),
        to_binary(env, &ad),
    ))
}

#[rustler::nif]
#[allow(clippy::too_many_arguments)]
fn pqxdh_respond<'a>(
    env: Env<'a>,
    suite: Binary,
    bob_ik_priv: Binary,
    bob_spk_priv: Binary,
    opt_bob_opk_priv: Option<Binary>,
    bob_pqsk: Binary,
    alice_ik_pub: Binary,
    alice_ek_pub: Binary,
    ct: Binary,
    info: Binary,
) -> Result<(Binary<'a>, Binary<'a>), rustler::Error> {
    let b_ik_sec = X25519Sec::from(parse_32(bob_ik_priv.as_slice())?);
    let b_ik_pub = X25519Pub::from(&b_ik_sec);
    let b_spk_sec = X25519Sec::from(parse_32(bob_spk_priv.as_slice())?);

    let a_ik_bytes = parse_32(alice_ik_pub.as_slice())?;
    let a_ek_bytes = parse_32(alice_ek_pub.as_slice())?;
    let a_ik = X25519Pub::from(a_ik_bytes);
    let a_ek = X25519Pub::from(a_ek_bytes);

    let dh1 = b_spk_sec.diffie_hellman(&a_ik);
    let dh2 = b_ik_sec.diffie_hellman(&a_ek);
    let dh3 = b_spk_sec.diffie_hellman(&a_ek);
    if !dh1.was_contributory() || !dh2.was_contributory() || !dh3.was_contributory() {
        return Err(rustler::Error::BadArg);
    }

    let dh4_val = match opt_bob_opk_priv {
        Some(opk_priv_bin) => {
            let b_opk_sec = X25519Sec::from(parse_32(opk_priv_bin.as_slice())?);
            let dh4 = b_opk_sec.diffie_hellman(&a_ek);
            if !dh4.was_contributory() {
                return Err(rustler::Error::BadArg);
            }
            Some(*dh4.as_bytes())
        }
        None => None,
    };

    let kem_ss = mlkem_decaps(suite.as_slice(), bob_pqsk.as_slice(), ct.as_slice())?;
    let sk = derive_pqxdh_sk(
        dh1.as_bytes(),
        dh2.as_bytes(),
        dh3.as_bytes(),
        dh4_val.as_ref(),
        &kem_ss,
        info.as_slice(),
    )?;

    let mut ad = [0u8; 64];
    ad[0..32].copy_from_slice(&a_ik_bytes);
    ad[32..64].copy_from_slice(b_ik_pub.as_bytes());

    Ok((to_binary(env, &sk), to_binary(env, &ad)))
}

rustler::init!("ecu_pqxdh_nif");
