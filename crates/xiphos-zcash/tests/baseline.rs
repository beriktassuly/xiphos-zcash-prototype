//! The conventional trial decryption written with this crate's classical code
//! (`xiphos_zcash::baseline`) accepts and rejects exactly what `zcash_note_encryption` does.
//! It is the benchmark's same-code baseline, so it must be the same operation.

mod common;

use common::{fvk, scenario};
use orchard::{
    keys::Scope,
    note::{ExtractedNoteCommitment, Nullifier},
    note_encryption::{
        CompactAction, CompactNoteCiphertextBytes, IronwoodDomain, NoteBytesData,
        NoteCiphertextBytes,
    },
};
use xiphos_zcash::{HybridIvk, HybridOutput};
use zcash_note_encryption::{
    EphemeralKeyBytes, NoteEncryption, ShieldedOutput, try_note_decryption,
};

struct Conventional {
    ephemeral_key: [u8; 32],
    cmx: ExtractedNoteCommitment,
    enc: NoteCiphertextBytes,
}

impl ShieldedOutput<IronwoodDomain> for Conventional {
    fn ephemeral_key(&self) -> EphemeralKeyBytes {
        EphemeralKeyBytes(self.ephemeral_key)
    }
    fn cmstar(&self) -> &ExtractedNoteCommitment {
        &self.cmx
    }
    fn enc_ciphertext(&self) -> Option<&NoteCiphertextBytes> {
        Some(&self.enc)
    }
    fn enc_ciphertext_compact(&self) -> CompactNoteCiphertextBytes {
        NoteBytesData(self.enc.0[..52].try_into().unwrap())
    }
}

/// What `zcash_note_encryption` says about `output` read as a conventional output.
fn reference(ivk: &HybridIvk, output: &HybridOutput) -> Option<orchard::Note> {
    let cmx = Option::from(ExtractedNoteCommitment::from_bytes(&output.cmx))?;
    let nf = Option::from(Nullifier::from_bytes(&output.nf_old))?;
    let view = Conventional {
        ephemeral_key: output.ephemeral_key,
        cmx,
        enc: NoteBytesData(output.enc_ciphertext),
    };
    let domain = IronwoodDomain::for_compact_action(&CompactAction::from_parts(
        nf,
        cmx,
        EphemeralKeyBytes(output.ephemeral_key),
        output.enc_ciphertext[..52].try_into().unwrap(),
    ));
    try_note_decryption(&domain, &ivk.ivk_c().prepare(), &view).map(|(note, _, _)| note)
}

#[test]
fn agrees_with_zcash_note_encryption() {
    let stranger = HybridIvk::from_fvk(&fvk(8), Scope::External);
    let internal = HybridIvk::from_fvk(&fvk(7), Scope::Internal);

    for j in [0u32, 1, 9] {
        let s = scenario(j);
        let other = scenario(j + 50);

        // The same note, conventionally encrypted by orchard, in the place of C^enc.
        let mut conventional = s.output.clone();
        conventional.enc_ciphertext = NoteEncryption::<IronwoodDomain>::new(None, s.note, s.memo)
            .encrypt_note_plaintext()
            .0;

        let mut outputs = vec![
            ("conventional", conventional.clone()),
            // A hybrid output is not a conventional one.
            ("hybrid", s.output.clone()),
        ];
        let mut tampered = |what: &'static str, f: &dyn Fn(&mut HybridOutput)| {
            let mut o = conventional.clone();
            f(&mut o);
            outputs.push((what, o));
        };
        tampered("enc first byte", &|o| o.enc_ciphertext[0] ^= 1);
        tampered("enc tag", &|o| o.enc_ciphertext[579] ^= 1);
        tampered("ephemeral_key of another output", &|o| {
            o.ephemeral_key = other.output.ephemeral_key
        });
        tampered("ephemeral_key not a point", &|o| {
            o.ephemeral_key = [0xff; 32]
        });
        tampered("cmx", &|o| o.cmx = other.output.cmx);
        tampered("nf_old", &|o| o.nf_old = other.output.nf_old);
        // ct_x plays no part in conventional decryption.
        tampered("ct_x", &|o| o.ct_x[0] ^= 1);

        for (what, output) in &outputs {
            for (who, ivk) in [
                ("owner", &s.recipient),
                ("stranger", &stranger),
                ("internal", &internal),
            ] {
                assert_eq!(
                    ivk.try_decrypt_conventional(output).map(|d| d.note),
                    reference(ivk, output),
                    "index {j}, {what}, {who}"
                );
            }
        }

        assert_eq!(
            s.recipient
                .try_decrypt_conventional(&conventional)
                .unwrap()
                .note,
            s.note
        );
        assert!(s.recipient.try_decrypt_conventional(&s.output).is_none());
        // And the hybrid decryption does not accept the conventional output.
        assert!(s.recipient.try_decrypt(&conventional).is_none());
    }
}

#[test]
fn ordinary_kdf_is_the_pools() {
    use blake2b_simd::Params;
    let (a, b) = ([7u8; 32], [9u8; 32]);
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(&a);
    input[32..].copy_from_slice(&b);
    let expected = Params::new()
        .hash_length(32)
        .personal(b"Zcash_OrchardKDF")
        .hash(&input);
    assert_eq!(
        xiphos_zcash::baseline::kdf_orchard(&a, &b).as_slice(),
        expected.as_bytes()
    );
}
