# Test vectors

| File | Contents |
|---|---|
| `xiphos768.json` | Xiphos-768 with 11-byte diversifiers: 6 key-derivation, 4 encapsulation and 16 decapsulation vectors |
| `hybrid-orchard.json` | Hybrid Orchard construction with Ironwood notes: 4 `ivk^X`, 5 receiver, 3 KDF and 10 note vectors |
| `SHA256SUMS` | checksums of the files above |

The vectors follow `zips/draft-str4d-xiphos.md` and `zips/draft-str4d-full-pq-privacy.md` of
`zcash/zips` pull request #1499 at commit `b31d2534e9d2c3deb490affe4e124398962ae8bf`. They are produced by
[`crates/xiphos-vectors`](../crates/xiphos-vectors/src/lib.rs) from fixed labels, so
`make vectors` always rewrites the same bytes. All byte strings are lower-case hex.

**These vectors come from one implementation and are checked by the same one.** They let a
second implementation compare itself with this one. Agreement between two independent
implementations is what would give them authority; that has not happened yet.

# `xiphos768.json`

## `keygen`

`pk = XiphosSkToPk(sk, d)`.

## `encap`

`(k, ct) = XiphosEncap(randomness, pk)`. `kopis_k` is the shared key plain Kopis-768 returns
for the same public key and randomness: the ciphertext is identical and the key is not.

## `decap`

Xiphos decapsulation takes a closure that stands for the enclosing decryption. Every vector
models it the same way:

> the closure succeeds if and only if it is called with `closure.accept_key`, and on success
> it returns the diversifier `closure.diversifier`.

An implementation under test must call the closure with exactly `provisional_key` and end in
the state `expect`.

| `kind` | Closure | `expect` | Count |
|---|---|---|---|
| `accept` | succeeds | `accept` | 4 |
| `reject-closure-fails` | fails | `reject` | 6 |
| `reject-after-closure-success` | succeeds | `reject` | 6 |

The third kind is what distinguishes a correct implementation from one that accepts as soon as
the enclosing decryption succeeds: such an implementation passes every vector of the first two
kinds and fails all six of the third.

# `hybrid-orchard.json`

Generator: [`crates/xiphos-vectors/src/hybrid.rs`](../crates/xiphos-vectors/src/hybrid.rs).

**Keys in this file.** It contains full, incoming and outgoing viewing keys of two test
accounts. They are derived from fixed labels; the spending keys are never written out, and the
accounts hold nothing on any network.

## `ivk_x`

`ivk_x = BLAKE2b-256("Zcash_XiphosIVK1", 0x01 || protocol_id || scope || raw_fvk)`. For the
internal scope `raw_fvk` is the internal full viewing key derived from `account_fvk`.
`hybrid_ivk` is the 96-byte hybrid Orchard IVK Encoding for the same key and scope.

## `receiver`

The 1,035-byte Receiver Encoding derived from `hybrid_ivk` at `diversifier_index`.

## `kdf`

`k_enc = BLAKE2b-256("ZcashXOrchardKDF", enc32_shared_secret || ephemeral_key || ss_x)`.

## `note`

Decrypt `output` with `hybrid_ivk` and compare with `expect`.

| `kind` | What happens | `expect` | Count |
|---|---|---|---|
| `accept` | the note decrypts and Xiphos accepts `ct_x` | `accept` | 4 |
| `reject` | the enclosing note decryption fails | `reject` | 5 |
| `reject-after-note-decrypts` | the note decrypts and passes every note check; Xiphos rejects `ct_x` | `reject` | 1 |

`receiver`, `value`, `rseed`, `memo` and `m` are the sender's inputs (`ρ` is `output.nf_old`).
For `accept` vectors whose description does not say the output was modified, and for
`reject-after-note-decrypts`, encrypting those inputs reproduces `ct_x`, `enc_ciphertext` and
`ephemeral_key`.

`out_ciphertext` is `C^out` as the draft defines it, under `ovk`.

**`extended_out_ciphertext` is not part of the draft.** It is the 112-byte `C^out` over
`pk_d || esk || m` of an experiment described in `FINDINGS.md`, finding F-03.
