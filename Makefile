.PHONY: all compile test eqc dialyzer fmt fmt-check bench bench-save bench-compare rustcrypto_reference schnorr_reference frost_reference reference_nifs clean

all: compile

fmt:
	erlfmt -w {src,include,test,eqc,bench}/*.{erl,hrl,app.src} rebar.config

fmt-check:
	erlfmt -c {src,include,test,eqc,bench}/*.{erl,hrl,app.src} rebar.config

compile:
	rebar3 compile

bench:
	rebar3 as bench compile
	./bin/bench $(ARGS)

bench-save:
	rebar3 as bench compile
	./bin/bench --save baseline.json $(ARGS)

bench-compare:
	rebar3 as bench compile
	./bin/bench --compare baseline.json $(ARGS)

test:
	rebar3 eunit

eqc:
	rebar3 as test eqc

dialyzer:
	rebar3 dialyzer

rustcrypto_reference:
	mkdir -p priv
	cd crates/rustcrypto_nif && cargo build --release
	@if [ -f crates/rustcrypto_nif/target/release/libecu_rustcrypto_nif.dylib ]; then \
		cp crates/rustcrypto_nif/target/release/libecu_rustcrypto_nif.dylib priv/ecu_rustcrypto_nif.so; \
	elif [ -f crates/rustcrypto_nif/target/release/libecu_rustcrypto_nif.so ]; then \
		cp crates/rustcrypto_nif/target/release/libecu_rustcrypto_nif.so priv/ecu_rustcrypto_nif.so; \
	elif [ -f crates/rustcrypto_nif/target/release/ecu_rustcrypto_nif.dll ]; then \
		cp crates/rustcrypto_nif/target/release/ecu_rustcrypto_nif.dll priv/ecu_rustcrypto_nif.dll; \
	fi

schnorr_reference: rustcrypto_reference

frost_reference:
	mkdir -p priv
	cd crates/frost_nif && cargo build --release
	@if [ -f crates/frost_nif/target/release/libecu_frost_nif.dylib ]; then \
		cp crates/frost_nif/target/release/libecu_frost_nif.dylib priv/ecu_frost_nif.so; \
	elif [ -f crates/frost_nif/target/release/libecu_frost_nif.so ]; then \
		cp crates/frost_nif/target/release/libecu_frost_nif.so priv/ecu_frost_nif.so; \
	elif [ -f crates/frost_nif/target/release/ecu_frost_nif.dll ]; then \
		cp crates/frost_nif/target/release/ecu_frost_nif.dll priv/ecu_frost_nif.dll; \
	fi

musig2_reference:
	mkdir -p priv
	cd crates/musig2_nif && cargo build --release
	@if [ -f crates/musig2_nif/target/release/libecu_musig2_nif.dylib ]; then \
		cp crates/musig2_nif/target/release/libecu_musig2_nif.dylib priv/ecu_musig2_nif.so; \
	elif [ -f crates/musig2_nif/target/release/libecu_musig2_nif.so ]; then \
		cp crates/musig2_nif/target/release/libecu_musig2_nif.so priv/ecu_musig2_nif.so; \
	elif [ -f crates/musig2_nif/target/release/ecu_musig2_nif.dll ]; then \
		cp crates/musig2_nif/target/release/ecu_musig2_nif.dll priv/ecu_musig2_nif.dll; \
	fi

fn_dsa_reference:
	mkdir -p priv
	cd crates/fn_dsa_nif && cargo build --release
	@if [ -f crates/fn_dsa_nif/target/release/libecu_fn_dsa_nif.dylib ]; then \
		cp crates/fn_dsa_nif/target/release/libecu_fn_dsa_nif.dylib priv/ecu_fn_dsa_nif.so; \
	elif [ -f crates/fn_dsa_nif/target/release/libecu_fn_dsa_nif.so ]; then \
		cp crates/fn_dsa_nif/target/release/libecu_fn_dsa_nif.so priv/ecu_fn_dsa_nif.so; \
	elif [ -f crates/fn_dsa_nif/target/release/ecu_fn_dsa_nif.dll ]; then \
		cp crates/fn_dsa_nif/target/release/ecu_fn_dsa_nif.dll priv/ecu_fn_dsa_nif.dll; \
	fi

bls12_381_reference:
	mkdir -p priv
	cd crates/bls12_381_nif && cargo build --release
	@if [ -f crates/bls12_381_nif/target/release/libecu_bls12_381_nif.dylib ]; then \
		cp crates/bls12_381_nif/target/release/libecu_bls12_381_nif.dylib priv/ecu_bls12_381_nif.so; \
	elif [ -f crates/bls12_381_nif/target/release/libecu_bls12_381_nif.so ]; then \
		cp crates/bls12_381_nif/target/release/libecu_bls12_381_nif.so priv/ecu_bls12_381_nif.so; \
	elif [ -f crates/bls12_381_nif/target/release/ecu_bls12_381_nif.dll ]; then \
		cp crates/bls12_381_nif/target/release/ecu_bls12_381_nif.dll priv/ecu_bls12_381_nif.dll; \
	fi

poseidon_reference:
	mkdir -p priv
	cd crates/poseidon_nif && cargo build --release
	@if [ -f crates/poseidon_nif/target/release/libecu_poseidon_nif.dylib ]; then \
		cp crates/poseidon_nif/target/release/libecu_poseidon_nif.dylib priv/ecu_poseidon_nif.so; \
	elif [ -f crates/poseidon_nif/target/release/libecu_poseidon_nif.so ]; then \
		cp crates/poseidon_nif/target/release/libecu_poseidon_nif.so priv/ecu_poseidon_nif.so; \
	elif [ -f crates/poseidon_nif/target/release/ecu_poseidon_nif.dll ]; then \
		cp crates/poseidon_nif/target/release/ecu_poseidon_nif.dll priv/ecu_poseidon_nif.dll; \
	fi

bn254_reference:
	mkdir -p priv
	cd crates/bn254_nif && cargo build --release
	@if [ -f crates/bn254_nif/target/release/libecu_bn254_nif.dylib ]; then \
		cp crates/bn254_nif/target/release/libecu_bn254_nif.dylib priv/ecu_bn254_nif.so; \
	elif [ -f crates/bn254_nif/target/release/libecu_bn254_nif.so ]; then \
		cp crates/bn254_nif/target/release/libecu_bn254_nif.so priv/ecu_bn254_nif.so; \
	elif [ -f crates/bn254_nif/target/release/ecu_bn254_nif.dll ]; then \
		cp crates/bn254_nif/target/release/ecu_bn254_nif.dll priv/ecu_bn254_nif.dll; \
	fi

vrf_reference:
	mkdir -p priv
	cd crates/vrf_nif && cargo build --release
	@if [ -f crates/vrf_nif/target/release/libecu_vrf_nif.dylib ]; then \
		cp crates/vrf_nif/target/release/libecu_vrf_nif.dylib priv/ecu_vrf_nif.so; \
	elif [ -f crates/vrf_nif/target/release/libecu_vrf_nif.so ]; then \
		cp crates/vrf_nif/target/release/libecu_vrf_nif.so priv/ecu_vrf_nif.so; \
	elif [ -f crates/vrf_nif/target/release/ecu_vrf_nif.dll ]; then \
		cp crates/vrf_nif/target/release/ecu_vrf_nif.dll priv/ecu_vrf_nif.dll; \
	fi

babyjubjub_reference:
	mkdir -p priv
	cd crates/babyjubjub_nif && cargo build --release
	@if [ -f crates/babyjubjub_nif/target/release/libecu_babyjubjub_nif.dylib ]; then \
		cp crates/babyjubjub_nif/target/release/libecu_babyjubjub_nif.dylib priv/ecu_babyjubjub_nif.so; \
	elif [ -f crates/babyjubjub_nif/target/release/libecu_babyjubjub_nif.so ]; then \
		cp crates/babyjubjub_nif/target/release/libecu_babyjubjub_nif.so priv/ecu_babyjubjub_nif.so; \
	elif [ -f crates/babyjubjub_nif/target/release/ecu_babyjubjub_nif.dll ]; then \
		cp crates/babyjubjub_nif/target/release/ecu_babyjubjub_nif.dll priv/ecu_babyjubjub_nif.dll; \
	fi

circom_reference:
	mkdir -p priv
	cd crates/circom_nif && cargo build --release
	@if [ -f crates/circom_nif/target/release/libecu_circom_nif.dylib ]; then \
		cp crates/circom_nif/target/release/libecu_circom_nif.dylib priv/ecu_circom_nif.so; \
	elif [ -f crates/circom_nif/target/release/libecu_circom_nif.so ]; then \
		cp crates/circom_nif/target/release/libecu_circom_nif.so priv/ecu_circom_nif.so; \
	elif [ -f crates/circom_nif/target/release/ecu_circom_nif.dll ]; then \
		cp crates/circom_nif/target/release/ecu_circom_nif.dll priv/ecu_circom_nif.dll; \
	fi

plonk_reference:
	mkdir -p priv
	cd crates/plonk_nif && cargo build --release
	@if [ -f crates/plonk_nif/target/release/libecu_plonk_nif.dylib ]; then \
		cp crates/plonk_nif/target/release/libecu_plonk_nif.dylib priv/ecu_plonk_nif.so; \
	elif [ -f crates/plonk_nif/target/release/libecu_plonk_nif.so ]; then \
		cp crates/plonk_nif/target/release/libecu_plonk_nif.so priv/ecu_plonk_nif.so; \
	elif [ -f crates/plonk_nif/target/release/ecu_plonk_nif.dll ]; then \
		cp crates/plonk_nif/target/release/ecu_plonk_nif.dll priv/ecu_plonk_nif.dll; \
	fi

jubjub_reference:
	mkdir -p priv
	cd crates/jubjub_nif && cargo build --release
	@if [ -f crates/jubjub_nif/target/release/libecu_jubjub_nif.dylib ]; then \
		cp crates/jubjub_nif/target/release/libecu_jubjub_nif.dylib priv/ecu_jubjub_nif.so; \
	elif [ -f crates/jubjub_nif/target/release/libecu_jubjub_nif.so ]; then \
		cp crates/jubjub_nif/target/release/libecu_jubjub_nif.so priv/ecu_jubjub_nif.so; \
	elif [ -f crates/jubjub_nif/target/release/ecu_jubjub_nif.dll ]; then \
		cp crates/jubjub_nif/target/release/ecu_jubjub_nif.dll priv/ecu_jubjub_nif.dll; \
	fi

silent_payments_reference:
	mkdir -p priv
	cd crates/silent_payments_nif && cargo build --release
	@if [ -f crates/silent_payments_nif/target/release/libecu_silent_payments_nif.dylib ]; then \
		cp crates/silent_payments_nif/target/release/libecu_silent_payments_nif.dylib priv/ecu_silent_payments_nif.so; \
	elif [ -f crates/silent_payments_nif/target/release/libecu_silent_payments_nif.so ]; then \
		cp crates/silent_payments_nif/target/release/libecu_silent_payments_nif.so priv/ecu_silent_payments_nif.so; \
	elif [ -f crates/silent_payments_nif/target/release/ecu_silent_payments_nif.dll ]; then \
		cp crates/silent_payments_nif/target/release/ecu_silent_payments_nif.dll priv/ecu_silent_payments_nif.dll; \
	fi

pqxdh_reference:
	mkdir -p priv
	cd crates/pqxdh_nif && cargo build --release
	@if [ -f crates/pqxdh_nif/target/release/libecu_pqxdh_nif.dylib ]; then \
		cp crates/pqxdh_nif/target/release/libecu_pqxdh_nif.dylib priv/ecu_pqxdh_nif.so; \
	elif [ -f crates/pqxdh_nif/target/release/libecu_pqxdh_nif.so ]; then \
		cp crates/pqxdh_nif/target/release/libecu_pqxdh_nif.so priv/ecu_pqxdh_nif.so; \
	elif [ -f crates/pqxdh_nif/target/release/ecu_pqxdh_nif.dll ]; then \
		cp crates/pqxdh_nif/target/release/ecu_pqxdh_nif.dll priv/ecu_pqxdh_nif.dll; \
	fi

adaptor_reference:
	mkdir -p priv
	cd crates/adaptor_nif && cargo build --release
	@if [ -f crates/adaptor_nif/target/release/libecu_adaptor_nif.dylib ]; then \
		cp crates/adaptor_nif/target/release/libecu_adaptor_nif.dylib priv/ecu_adaptor_nif.so; \
	elif [ -f crates/adaptor_nif/target/release/libecu_adaptor_nif.so ]; then \
		cp crates/adaptor_nif/target/release/libecu_adaptor_nif.so priv/ecu_adaptor_nif.so; \
	elif [ -f crates/adaptor_nif/target/release/ecu_adaptor_nif.dll ]; then \
		cp crates/adaptor_nif/target/release/ecu_adaptor_nif.dll priv/ecu_adaptor_nif.dll; \
	fi

ristretto255_reference:
	mkdir -p priv
	cd crates/ristretto255_nif && cargo build --release
	@if [ -f crates/ristretto255_nif/target/release/libecu_ristretto255_nif.dylib ]; then \
		cp crates/ristretto255_nif/target/release/libecu_ristretto255_nif.dylib priv/ecu_ristretto255_nif.so; \
	elif [ -f crates/ristretto255_nif/target/release/libecu_ristretto255_nif.so ]; then \
		cp crates/ristretto255_nif/target/release/libecu_ristretto255_nif.so priv/ecu_ristretto255_nif.so; \
	elif [ -f crates/ristretto255_nif/target/release/ecu_ristretto255_nif.dll ]; then \
		cp crates/ristretto255_nif/target/release/ecu_ristretto255_nif.dll priv/ecu_ristretto255_nif.dll; \
	fi

age_reference:
	mkdir -p priv
	cd crates/age_nif && cargo build --release
	@if [ -f crates/age_nif/target/release/libecu_age_nif.dylib ]; then \
		cp crates/age_nif/target/release/libecu_age_nif.dylib priv/ecu_age_nif.so; \
	elif [ -f crates/age_nif/target/release/libecu_age_nif.so ]; then \
		cp crates/age_nif/target/release/libecu_age_nif.so priv/ecu_age_nif.so; \
	elif [ -f crates/age_nif/target/release/ecu_age_nif.dll ]; then \
		cp crates/age_nif/target/release/ecu_age_nif.dll priv/ecu_age_nif.dll; \
	fi

reference_nifs: rustcrypto_reference frost_reference musig2_reference fn_dsa_reference bls12_381_reference poseidon_reference bn254_reference vrf_reference babyjubjub_reference circom_reference plonk_reference jubjub_reference silent_payments_reference pqxdh_reference adaptor_reference ristretto255_reference age_reference

clean:
	rebar3 clean
	rm -rf priv/ecu_rustcrypto_nif.* priv/ecu_schnorr_nif.* priv/ecu_frost_nif.* priv/ecu_musig2_nif.* priv/ecu_fn_dsa_nif.* priv/ecu_bls12_381_nif.* priv/ecu_poseidon_nif.* priv/ecu_bn254_nif.* priv/ecu_vrf_nif.* priv/ecu_babyjubjub_nif.* priv/ecu_circom_nif.* priv/ecu_plonk_nif.* priv/ecu_jubjub_nif.* priv/ecu_silent_payments_nif.* priv/ecu_pqxdh_nif.* priv/ecu_adaptor_nif.* priv/ecu_ristretto255_nif.* priv/ecu_age_nif.* crates/rustcrypto_nif/target crates/frost_nif/target crates/musig2_nif/target crates/fn_dsa_nif/target crates/bls12_381_nif/target crates/poseidon_nif/target crates/bn254_nif/target crates/vrf_nif/target crates/babyjubjub_nif/target crates/circom_nif/target crates/plonk_nif/target crates/jubjub_nif/target crates/silent_payments_nif/target crates/pqxdh_nif/target crates/adaptor_nif/target crates/ristretto255_nif/target crates/age_nif/target

