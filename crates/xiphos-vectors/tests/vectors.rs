//! Checks `vectors/xiphos768.json`: the committed file is exactly what the generator produces,
//! and every vector behaves as it says, through both decapsulation entry points.

use std::{fs, path::PathBuf};

use subtle::{Choice, ConstantTimeEq};
use xiphos::params::{CT_SIZE, PK_SIZE};
use xiphos::{ClosureOutput, DecapsulationError, DecryptionError, SecretKey, encap};
use xiphos_vectors::{
    D, DecapVector, KIND_ACCEPT, KIND_AFTER_SUCCESS, KIND_CLOSURE_FAILS, SCHEMA, VectorFile,
    generate, render,
};

fn vector_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/xiphos768.json")
}

fn load() -> VectorFile {
    let text = fs::read_to_string(vector_path()).expect("vectors/xiphos768.json is readable");
    serde_json::from_str(&text).expect("vectors/xiphos768.json parses")
}

fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    v.try_into().expect("vector field has the expected length")
}

#[test]
fn committed_file_matches_generator() {
    let committed = fs::read_to_string(vector_path()).expect("vectors/xiphos768.json is readable");
    assert!(
        committed == render(&generate()),
        "vectors/xiphos768.json is stale; regenerate it with `make vectors`"
    );
}

#[test]
fn header_and_census() {
    let file = load();
    assert_eq!(file.schema, SCHEMA);
    assert_eq!(file.parameter_set, "Xiphos-768");
    assert_eq!(file.diversifier_size, D);
    assert!(file.spec.contains(xiphos::SPEC_COMMIT));

    let count = |kind: &str| file.decap.iter().filter(|v| v.kind == kind).count();
    // A file that lost vectors, or a filter that matches nothing, must not pass.
    assert_eq!(file.keygen.len(), 6);
    assert_eq!(file.encap.len(), 4);
    assert_eq!(count(KIND_ACCEPT), 4);
    assert_eq!(count(KIND_CLOSURE_FAILS), 6);
    assert_eq!(count(KIND_AFTER_SUCCESS), 6);
    assert_eq!(file.decap.len(), 16);

    let mut ids: Vec<&str> = file
        .keygen
        .iter()
        .map(|v| v.id.as_str())
        .chain(file.encap.iter().map(|v| v.id.as_str()))
        .chain(file.decap.iter().map(|v| v.id.as_str()))
        .collect();
    let total = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), total, "vector ids are unique");
}

#[test]
fn keygen_vectors() {
    for v in load().keygen {
        let sk = SecretKey::from_bytes(&arr(&v.sk));
        let pk = sk.public_key::<D>(&arr(&v.d));
        assert_eq!(pk.as_slice(), v.pk.as_slice(), "{}", v.id);
    }
}

#[test]
fn encap_vectors() {
    for v in load().encap {
        let (k, ct) = encap(&arr(&v.randomness), &arr::<PK_SIZE>(&v.pk));
        assert_eq!(ct.as_slice(), v.ct.as_slice(), "{}: ct", v.id);
        assert_eq!(k.as_slice(), v.k.as_slice(), "{}: k", v.id);
        assert_ne!(v.k, v.kopis_k, "{}: Xiphos and Kopis keys differ", v.id);
    }
}

/// Runs one vector through the closure signature of the draft.
fn run_with_result(v: &DecapVector) -> Result<(), DecapsulationError> {
    let sk = SecretKey::from_bytes(&arr(&v.sk));
    let ct: [u8; CT_SIZE] = arr(&v.ct);
    let mut calls = 0;
    let out = sk.decap_with_result::<D, ()>(&ct, |k| {
        calls += 1;
        assert_eq!(k.as_slice(), v.provisional_key.as_slice(), "{}", v.id);
        if k.as_slice() == v.closure.accept_key.as_slice() {
            Ok((arr(&v.closure.diversifier), ()))
        } else {
            Err(DecryptionError)
        }
    });
    assert_eq!(calls, 1, "{}: the closure is called exactly once", v.id);
    out
}

/// Runs one vector through the constant-time entry point. The value released on acceptance is
/// a marker the closure chooses, so that a wrong value cannot be mistaken for success.
fn run_constant_time(v: &DecapVector) -> Option<u64> {
    const MARKER: u64 = 0x5869_7068_6f73_0001;
    let sk = SecretKey::from_bytes(&arr(&v.sk));
    let ct: [u8; CT_SIZE] = arr(&v.ct);
    let out = sk.decap::<D, u64>(&ct, |k| {
        let ok: Choice = k.as_slice().ct_eq(v.closure.accept_key.as_slice());
        ClosureOutput {
            ok,
            // On failure the closure still has to return something; it is never used.
            diversifier: arr(&v.closure.diversifier),
            value: MARKER,
        }
    });
    let out: Option<u64> = out.into();
    if let Some(value) = out {
        assert_eq!(value, MARKER, "{}", v.id);
    }
    out
}

#[test]
fn decap_vectors() {
    for v in load().decap {
        let closure_succeeds = v.provisional_key == v.closure.accept_key;
        match v.kind.as_str() {
            KIND_ACCEPT => assert!(closure_succeeds && v.expect == "accept", "{}", v.id),
            KIND_CLOSURE_FAILS => assert!(!closure_succeeds && v.expect == "reject", "{}", v.id),
            KIND_AFTER_SUCCESS => assert!(closure_succeeds && v.expect == "reject", "{}", v.id),
            other => panic!("{}: unknown kind {other}", v.id),
        }

        let accepted = run_with_result(&v).is_ok();
        assert_eq!(accepted, v.expect == "accept", "{} (Result closure)", v.id);

        let accepted = run_constant_time(&v).is_some();
        assert_eq!(
            accepted,
            v.expect == "accept",
            "{} (constant-time closure)",
            v.id
        );
    }
}

/// What the `reject-after-closure-success` vectors are for: an implementation that accepts as
/// soon as the enclosing decryption succeeds gets every one of them wrong, and no other vector
/// tells it apart from a correct one.
#[test]
fn accepting_on_closure_success_fails_exactly_the_after_success_vectors() {
    for v in load().decap {
        let naive_accepts = v.provisional_key == v.closure.accept_key;
        let wrong = naive_accepts != (v.expect == "accept");
        assert_eq!(wrong, v.kind == KIND_AFTER_SUCCESS, "{}", v.id);
    }
}
