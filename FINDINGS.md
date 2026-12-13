# Findings

Observations about the draft ZIPs "Xiphos: Diversifiable Kopis" and "Full Post-Quantum Privacy"
made while implementing them. Written for the authors of the drafts.

All references are to `zcash/zips` pull request #1499 at commit
`b31d2534e9d2c3deb490affe4e124398962ae8bf` (see [`docs/spec-pin.md`](docs/spec-pin.md)):

* **X:NNN** — `zips/draft-str4d-xiphos.md`, line NNN;
* **F:NNN** — `zips/draft-str4d-full-pq-privacy.md`, line NNN.

## How to read this file

Every entry carries exactly one status. The status says what kind of evidence stands behind it.

| Status | Meaning |
|---|---|
| `confirmed` | Reproduced by a test in this repository. The entry names the test. |
| `measured` | A number produced by a benchmark or tool in this repository. The entry names the artifact and the machine. |
| `textual` | Follows from the text of the draft alone. No code is needed to check it, only the cited lines. |
| `hypothesis` | Believed to hold but not yet shown here. The entry says what would confirm or refute it. |
| `question` | Not a defect: a place where the draft could be read two ways, or where the intent is not stated. |

An entry is a **finding** only when its status is `confirmed`, `measured` or `textual`.
Nothing with status `hypothesis` or `question` should be quoted as a result of this project.

Each entry has the same shape:

> **ID. Title** — `status`
> **Draft:** the lines concerned.
> **Observation:** what was seen.
> **Evidence:** test, artifact or cited text.
> **Why it matters:** who is affected and how.
> **Suggestion:** a concrete change or question for the draft, if there is one.

## Findings

### F-01. One secret used as a Kopis key and as a Xiphos key links its diversified keys — `confirmed`

**Draft:** X:162-167 (`XiphosExpandSecretKey` hashes `sk || ℓ` under `DOMSEP_KGEXPAND` and
splits the result into `mat_seed`, `secret_seed`, `z`), X:174 (`rho_d` is derived from
`mat_seed` and the diversifier), X:186-188 (Xiphos derives the public matrix seed from
`mat_seed` rather than using it directly).
**Observation:** the key expansion is the same call, with the same domain separator and the
same input, as secret-key expansion in Kopis, where `mat_seed` is published as the last 32
bytes of the public key. If one 32-byte secret is used both ways, the Kopis public key reveals
`mat_seed`; anyone can then compute `TurboSHAKE256(mat_seed || d, 32, DOMSEP_DIVERSIFY)` for a
known diversifier and compare it with the last 32 bytes of a diversified public key.
**Evidence:** `crates/xiphos/tests/f01_kopis_key_reuse.rs`. From one secret it derives the
Kopis-768 public key (with the vendored Kopis crate) and three diversified Xiphos public keys,
and recognises all three using public values only; keys of an unrelated secret are not matched.
**Why it matters:** unlinkability of diversified keys rests on `mat_seed` staying secret. The
draft does not say so, and does not say that a Xiphos secret key must never be used as a Kopis
secret key. An implementer who reuses a Kopis key store for Xiphos gets linkable addresses with
no test failing.
**Not affected:** the Zcash integration as drafted derives a dedicated key (F:164-168) and does
not use it with plain Kopis.
**Suggestion:** a distinct domain separator for Xiphos key expansion, which makes the reuse
harmless; or, at least, one sentence stating that `mat_seed` is secret and that Xiphos and
Kopis keys must not share a secret.

### F-02. Ciphertexts that satisfy the enclosing decryption and fail re-encryption are easy to make — `confirmed`

**Draft:** X:264-268 (the closure must not reveal its result before final acceptance),
X:286-294 (provisional decapsulation before ciphertext validation requires chosen-ciphertext
analysis), X:327-335 (both successful and failed closure invocations must undergo final
validation), F:515-516 (independent test vectors are requested).
**Observation:** the key handed to the closure depends only on the message the ciphertext
decrypts to and on the ciphertext itself (X:199-200), both of which a sender controls. A
sender can therefore make the enclosing decryption succeed for a ciphertext that is not a
valid encapsulation. Three constructions are exercised: (a) PKE encryption with randomness not
derived from the message; (b) changing one low-order bit of an honest ciphertext, which in the
two cases tested leaves the decrypted message unchanged; (c) an honest ciphertext for one
diversified key combined with an enclosing ciphertext that names another diversifier of the
same recipient. In all three the closure succeeds and only the re-encryption check rejects.
**Evidence:** `vectors/xiphos768.json`, the six vectors of kind `reject-after-closure-success`;
`crates/xiphos-vectors/tests/vectors.rs`, in particular
`accepting_on_closure_success_fails_exactly_the_after_success_vectors`, which shows that a
decapsulation accepting on closure success gets exactly these six vectors wrong and no others;
`crates/xiphos/tests/xiphos.rs`, `every_single_bit_flip_in_one_ciphertext_is_rejected`.
**Why it matters:** this is not a defect in the draft, which requires the final check. It shows
that the requirement is cheap to violate unnoticed: an implementation that skips the check, or
acts on the closure result first, passes every honest-sender test. Vectors of this kind are the
only thing that tells the two apart.
**Not shown here:** what an attacker gains from observing closure success (U-04). Case (b) is
the precondition for a plaintext-checking attack; the attack itself is not implemented.
**Suggestion:** include vectors of this kind in the ZIP's test-vector set.

## Under investigation

U-05 and U-10 have become F-02 and F-01.

The entries below are a work plan, not results. Each is listed with the draft lines it concerns
and with what would settle it.

### U-01. Recovery of an outgoing hybrid note with the outgoing viewing key — `textual`, test pending

**Draft:** F:308 (the KEM randomness `m` is sampled independently of the note's other
randomness), F:319-320 (the outgoing plaintext is `pk_d ‖ esk`), F:293-416 (the sections on
encryption, decryption with an incoming viewing key, and batch trial decryption; there is no
section on decryption with an outgoing viewing key).
**Observation so far:** the note key depends on the Xiphos shared secret, which depends on `m`;
`m` is not part of the outgoing ciphertext and is not derivable from its contents.
**What would settle it:** a test that follows the draft literally and tries to recover a sent
hybrid note from the outgoing viewing key, and the same test with `m` appended to the outgoing
plaintext.
**Question for the authors:** is losing outgoing-viewing-key recovery for hybrid outputs
intended?

### U-02. Cost of a failed trial decryption — not yet measured

**Draft:** F:343-350 (failures must be accumulated with constant-time selections and dummy
intermediates, including after failed authenticated decryption), X:270-277, X:329-334.
**What would settle it:** a benchmark of one failed trial in three variants: the classical path
with its early exit, the full closure on dummy values, and the share of that taken by the note
commitment.

### U-03. Secret-dependent table lookups inside the closure — `hypothesis`

**Draft:** F:348-350, X:275-277 (the closure must avoid secret-dependent timing).
**Hypothesis:** recomputing the Orchard note commitment inside the closure indexes a
precomputed table with bits of the decrypted plaintext in the `sinsemilla` crate, which would
be a secret-dependent memory access in the sense of the draft's requirement.
**What would settle it:** a Valgrind taint run of the composed decapsulation, built on the same
method upstream `kopis-rs` uses for Kopis.

### U-04. Acting on a closure result before final validation — `hypothesis`

**Draft:** X:288-293 (provisional decapsulation before ciphertext validation requires
chosen-ciphertext analysis), X:329-334, F:373, F:413-416 (compact-prefix scanning needs a
separately specified integration), F:441-443.
**Hypothesis:** a scanning wallet that does anything observable when the closure succeeds but
before the re-encryption check completes (for example, requesting the full transaction from a
light-wallet server) gives the sender a plaintext-checking oracle on the long-lived Xiphos
secret.
**State:** the precondition is confirmed (F-02, case b): a sender can modify a ciphertext so
that the closure still succeeds and only the re-encryption check fails. Whether and at what
cost this recovers the secret is not shown here.
**What would settle it:** an argument or simulation for the number of queries.

### U-06. Number of LWR samples revealed per secret — note in preparation

**Draft:** X:120 (requirement: diversified public keys are unlinkable), X:39-43 (definition),
X:361-367 (the joint distribution of diversified keys must be analysed), F:517-518.
**Context:** the Kopis paper argues that a known LWR-specific attack does not apply because
"Kopis and Saber only reveal a few samples per instance" (Basso and Rosenberg, ePrint 2026/2268,
section 3.4). Each diversified public key reveals further samples for the same secret vector.
**Plan:** a short note that states precisely which assumption unlinkability of diversified keys
reduces to, and how the number of published addresses enters it.

### U-07. Light-client bandwidth — arithmetic from the drafts, encodings not yet measured

**Draft:** F:424-427 (`ct_x` is present for every output/action of the new bundle variant),
F:429-431 (conventional outputs carry 1,088 random bytes), F:441-443 (compact scanning data
contains `ct_x`).

### U-08. Address size — not yet measured

**Draft:** F:197-200 (a hybrid receiver is 1,035 bytes).

### U-09. Recipient-key context in the hybrid KDF — `question`

**Draft:** F:243-244 (the hybrid KDF has not received security analysis), F:493-497 (whether
recipient-key substitution or replay across receiver contexts is prevented requires separate
analysis).

### U-11. Editorial — to be re-checked against the latest revision before reporting

**Draft:** F:93 (a "TODO" left in the Motivation), F:506-508 and X:494-498 (reference
implementation), the reference list at the end of F.

## Implementation notes

Not findings: places where this implementation had to choose, recorded so that the choice can
be checked.

* **Closure type.** The draft types the closure as returning
  `Result<([u8; DIVERSIFIER_SIZE], T), DecryptionError>` (X:236-240) and says that an ordinary
  branching `Result` alone does not meet its constant-time requirements (X:270-277).
  `SecretKey::decap` therefore takes a closure returning a success flag (`subtle::Choice`) next
  to a diversifier and a value that are always present; on failure the closure supplies
  dummies. `SecretKey::decap_with_result` keeps the draft's signature for tests.
* **Fallback path.** On closure failure the implementation derives the public key from
  `TurboSHAKE256(z || cth, 32, DOMSEP_FALLBACK)` and the all-zero diversifier and re-encrypts
  under it (X:249-256), exactly as on success. Since acceptance is `ok AND equal` (X:257), the
  outcome of that comparison never affects the result; the path exists to make the work done
  independent of the closure outcome.
* **Diversifier length.** Key derivation and decapsulation are generic over the diversifier
  length (X:150-156); vectors and the Zcash integration use 11 bytes.
