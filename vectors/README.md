# Test vectors

| File | Contents |
|---|---|
| `xiphos768.json` | Xiphos-768 with 11-byte diversifiers: 6 key-derivation, 4 encapsulation and 16 decapsulation vectors |
| `SHA256SUMS` | checksum of the file above |

The vectors follow `zips/draft-str4d-xiphos.md` of `zcash/zips` pull request #1499 at commit
`b31d2534e9d2c3deb490affe4e124398962ae8bf`. They are produced by
[`crates/xiphos-vectors`](../crates/xiphos-vectors/src/lib.rs) from fixed labels, so
`make vectors` always rewrites the same bytes. All byte strings are lower-case hex.

**These vectors come from one implementation and are checked by the same one.** They let a
second implementation compare itself with this one. Agreement between two independent
implementations is what would give them authority; that has not happened yet.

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
