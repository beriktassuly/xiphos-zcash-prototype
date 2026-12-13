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

*None yet.* This section is filled in as the stages below complete.

## Under investigation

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
**What would settle it:** reject-after-closure-success test vectors (U-05), and an argument or
simulation for the number of queries.

### U-05. Test vectors that must be rejected after the closure succeeds — planned

**Draft:** X:329-334 ("collecting only successful closure results for re-encryption is not
equivalent to the specified operation"), F:515-516 (independent test vectors are requested).
**Plan:** vectors in which the enclosing decryption succeeds under the provisional key but the
Xiphos ciphertext is not the re-encryption of the recovered message, so that an implementation
which accepts on closure success fails the vector.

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

### U-10. Key expansion shared with Kopis — `textual`, test pending

**Draft:** X:162-167 (`XiphosExpandSecretKey` hashes `sk || ℓ` under `DOMSEP_KGEXPAND`),
X:174 (`rho_d` is derived from `mat_seed` and the diversifier), X:187-189.
**Observation so far:** this is the same call, with the same domain separator and input, as
`ExpandSecretKey` in the Kopis specification, where `mat_seed` is the public matrix seed and is
published as the last 32 bytes of the public key. In Xiphos, anyone who knows `mat_seed` can
recompute `rho_d` for a given diversifier and compare it with the last 32 bytes of a diversified
public key. The draft does not say that `mat_seed` must stay secret, or that a Xiphos secret
key must never be used as a Kopis secret key.
**What would settle it:** a test that derives the Kopis public key and two diversified Xiphos
public keys from one 32-byte secret and links the latter using only public values.
**Not affected:** the Zcash integration as drafted derives a dedicated key (F:164-168) and does
not use it with plain Kopis.
**Suggestion to consider:** a separate domain separator for Xiphos key expansion, or an
explicit requirement in the text.

### U-11. Editorial — to be re-checked against the latest revision before reporting

**Draft:** F:93 (a "TODO" left in the Motivation), F:506-508 and X:494-498 (reference
implementation), the reference list at the end of F.
