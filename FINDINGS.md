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

### F-03. An outgoing viewing key cannot recover a hybrid note — `confirmed`

**Draft:** F:308-310 (the note key is derived from the Xiphos shared secret of
`XiphosEncap(m, pk^X_d)`, with `m` sampled independently of everything else in the note),
F:312-320 (`C^out` is built exactly as for a conventional note: `op = pk_d || esk`),
F:325-416 (decryption is specified for an incoming viewing key only; no operation in the draft
reads `C^out`).
**Observation:** `C^out` is still produced, and it still opens under the outgoing viewing key,
but what it contains is no longer enough. `pk_d` and `esk` give the classical shared secret;
the note key also needs `ss^X`, which is a function of `m` and `ct^X` (X:199-200). `m` is not
in `op`, and the only other way to `ss^X` is decapsulation with the recipient's `ivk^X`. So a
sender who restores a wallet from seed, or anyone holding only the outgoing viewing key, can
tell that a hybrid output is theirs, learns `pk_d`, and cannot read the value or the memo.
**Evidence:** `crates/xiphos-zcash/tests/ovk_recovery.rs`:
* `v1_c_out_is_the_conventional_c_out` — the drafted `C^out` is byte for byte the one
  `zcash_note_encryption` produces for a conventional Ironwood output with the same note;
* `v1_c_out_does_not_depend_on_m` — two encryptions that differ only in `m` have different
  `ct^X` and `C^enc` and the identical `C^out`;
* `v1_conventional_ovk_recovery_fails_on_a_hybrid_output` — the existing recovery routine of
  `zcash_note_encryption`, with the right key, returns nothing for a hybrid output and
  recovers the same note from a conventional one;
* `v1_recovery_completes_only_with_m` — given `m` from outside the output, recovery
  succeeds; with any other value it fails;
* `v1_rseed_and_recipient_open_a_conventional_note_and_not_a_hybrid_one` — the same gap
  without an outgoing viewing key: whoever holds the note's `rseed` and its recipient derives
  `esk` (ZIP 212) and opens a conventional output, does not open a hybrid one as drafted, and
  opens it once `m` is added.
**Prior mention:** the question was first raised, from the text of the draft and without
code, in a comment on the pull request by `danielgorgonha`
(<https://github.com/zcash/zips/pull/1499#issuecomment-7389531034>). What is added here is
the confirmation by tests and the experimental variant below. That comment also raises the
cases of a ZIP 374 signer and of coinbase outputs (protocol specification, section 7.1.2);
neither is examined here.
**Why it matters:** outgoing-viewing-key recovery is how a wallet restored from seed shows what
it sent and to whom, and what an auditor holding a full viewing key sees of outgoing payments.
For hybrid outputs that capability is gone, and the draft does not say so.
**Question for the authors:** is this intended? If it is, a sentence saying so, and that `C^out`
of a hybrid output is not sufficient for recovery, would prevent wallets from relying on it.
**If it is not intended, one possible change** (implemented here as an experiment, in
`xiphos_zcash::ovk`, **not part of the draft**): encrypt `op' = pk_d || esk || m`. `C^out`
grows from 80 to 112 bytes. Recovery then needs no Xiphos key at all, because the Xiphos
shared secret does not depend on the public key. Tests: `v2_ovk_alone_recovers_the_note`,
`v2_rejections`, `v2_extends_the_drafted_plaintext`.
**What the experiment does not settle:** it changes the length of a field of the transaction
format; it has had no security analysis; `m` becomes protected by `PRF^ock` and the AEAD
instead of by Xiphos, so (our reading, not an analysis) the confidentiality of the note
against a quantum adversary then also rests on the outgoing viewing key staying secret; and recovery does not validate `ct^X`, which it could only
do with the recipient's Xiphos public key
(`v2_ct_x_can_be_checked_only_with_the_recipients_public_key`).

### F-04. A receiver whose two halves do not belong together yields a payment its recipient rejects — `confirmed`

**Draft:** F:198-200 (a hybrid receiver is a payment address followed by `pk^X_d`), F:211-213
(consumers must reject a receiver whose `(d, pk_d)` or `pk^X_d` encoding is invalid), F:456-459
(a sender "cannot establish its relationship to `d` without the recipient's secret key"),
F:491-497 (the Xiphos public key is not in the note commitment; whether recipient-key
substitution is prevented "requires separate analysis").
**Observation:** two things, both reproduced.
1. For Xiphos-768 there is no invalid `pk^X_d` encoding. A public key is 960 bytes of packed
   10-bit coefficients, all values of which are in range, and a 32-byte seed; every 992-byte
   string parses. The requirement of F:211-213 can therefore only ever reject on length and on
   the classical half.
2. If the Xiphos half is the recipient's own key for a *different* diversifier, the sender's
   output decrypts as a note in full — key, plaintext, ephemeral key and commitment all check
   — and is then rejected by the re-encryption check of Xiphos, as the draft requires. If the
   Xiphos half is someone else's key, the recipient cannot derive the note key at all. In both
   cases the recipient's wallet does not see the payment, and nothing visible to the sender
   distinguishes the receiver from a good one.
**Evidence:** `crates/xiphos-zcash/tests/keys_and_receivers.rs`,
`receiver_parsing_rejects_what_it_can`; `crates/xiphos-zcash/tests/hybrid_notes.rs`,
`mismatched_receiver_halves_are_rejected_after_the_note_decrypts` and
`foreign_xiphos_key_in_a_receiver_makes_the_note_unreadable`; vector `note-after-decrypt-0` in
`vectors/hybrid-orchard.json`.
**Why it matters, and how much:** the draft already says the sender cannot check the
relationship; it does not say what happens when the relationship does not hold. The
consequence is a payment that exists on chain and that the recipient's scanning never reports.
In the first case the funds are not destroyed. The secret vector `s` is shared by all
diversified keys (X:186-188), so the recipient recovers `m`, derives the note key and decrypts
the note completely; the only thing that fails is the re-encryption under the public key for
the `d` found in the note. The note itself is an ordinary note to the recipient's own address
with a matching commitment. A wallet that broke the draft's requirement and released the note
anyway could show it; the draft requires rejection (F:343-350, F:373), and this implementation
rejects.
This needs a receiver that was assembled wrongly on purpose or by a faulty implementation: a
Unified Address carries a checksum (ZIP 316), so transmission errors are not the concern. A
party who can substitute a whole address can redirect a payment in any address scheme; what is
specific here is that substituting only the Xiphos half leaves the classical half, which is
the part a user might compare, unchanged.
This is one concrete case of the recipient-key substitution that F:491-497 leaves open: it
shows the substitution is not detected by the sender and is detected, by rejection, on the
recipient's side.
**Suggestion:** state the consequence next to F:456-459, and say in F:211-213 that for the
selected parameter set no `pk^X_d` encoding is invalid, so that implementers do not look for a
check that does not exist. A test vector of this kind (`note-after-decrypt-0`) exercises the
rejection path of the note-level closure.
**Related:** U-09.

### F-05. What the draft requires of a failed trial adds about 0.8 ms of classical note checks to a trial that takes under 0.1 ms today; Xiphos adds under 0.03 ms — `measured`

**Draft:** F:343-350 (inside the closure, failures must be accumulated "rather than
secret-dependent early exits, including after failed authenticated decryption"), X:270-277,
F:413-414 and F:429-433 (in a bundle of the new variant every output is scanned both
conventionally and as a hybrid output; neither result permits skipping the other).
**Observation:** `make bench` times one trial decryption by a key that does not own the
output, which is what a scanning wallet does almost all of the time. Two recorded runs are
quoted: a laptop (Intel Core i5-8300H, Docker under WSL2) and a GitHub Actions hosted runner
(AMD EPYC 9V74).

*What is added, in time.* These differences do not depend on which baseline one prefers.

| Added to a failed trial | i5-8300H | CI |
|---|---|---|
| by Xiphos: decrypt, hashes, fallback key derivation, re-encryption (`xiphos768/decap_closure_fails`) | 28.8 µs | 22.1 µs |
| by performing the remaining note-decryption steps on a dummy plaintext after the failed check, with `orchard` as it is (`hybrid_fail_dummy_work − hybrid_fail_early_exit`) | 821 µs | 796 µs |
| the same with one note commitment instead of `orchard`'s two | 516 µs | 511 µs |

The second and third rows model different things. `orchard` computes the note commitment
twice on the way to an accepted note (`Note::from_parts` validates the note through it, and
the comparison with `cmx` computes it again), so the second row is the cost of reusing the
existing code inside the closure. The draft's steps need the commitment once (F:369-370), so
the third row is the model for a closure written for those steps.

*What it is added to.* A failed conventional trial was measured three ways, because the code
that computes it differs, and the difference is about as large as what Xiphos adds:

| A failed conventional trial | i5-8300H | CI |
|---|---|---|
| `orchard` and `zcash_note_encryption`, one trial at a time (`ironwood/trial_fail`) | 88.3 µs | 85.9 µs |
| this repository's classical code, one trial at a time (`baseline/trial_fail`) | 69.9 µs | 66.5 µs |
| `orchard` and `zcash_note_encryption` through their batch interface, per output (`ironwood/batch_trial_fail`) | 55.2 µs | 53.3 µs |

The single-trial routine of `zcash_note_encryption` with `orchard` is the dearest of the
three on every machine recorded. In CI the `step/` rows show where: it decodes the ephemeral
key and builds a window table for it (9.9 µs), then multiplies with prepared keys (71.9 µs),
where this repository's code decodes, does one plain multiplication and encodes (57.6 µs in
all). On the i5-8300H the three key-agreement `step/` rows were disturbed during the run:
their slowest batches are two to three times their fastest, and their medians (11.9, 90.8 and
109.6 µs) contradict the trial rows of the same run, which were steady. They are recorded as
measured and should not be read; the trial rows should. We did not look into why the
single-trial routine is slower inside `orchard`. The consequence is for the comparison: **a
baseline taken from the single-trial routine overstates what a failed trial costs today, and
ratios to it understate what the draft adds.** The hybrid rows here are built on this
repository's classical code, so only the middle row is a same-code baseline.

*The ratios, for each baseline* (i5-8300H / CI):

| Failed hybrid trial | ÷ same-code baseline | ÷ `orchard` single trial | ÷ `orchard` batch |
|---|---|---|---|
| closure returns at the first failed check (not allowed by the draft) | 1.41 / 1.32 | 1.11 / 1.02 | 1.78 / 1.65 |
| dummy work, `orchard` as it is | 13.15 / 13.30 | 10.40 / 10.30 | 16.63 / 16.60 |
| dummy work, one note commitment | 8.79 / 9.01 | 6.95 / 6.98 | 11.12 / 11.25 |

Against the same-code baseline Xiphos adds 41% (i5-8300H) and 33% (CI) to a failed trial, and
the dummy work makes it nine to thirteen times as long. The column for the `orchard` single
trial is the one that earlier revisions of this file quoted; those figures were correct as
measured and are the least informative of the three, for the reason above. The batch column
compares an unbatched hybrid trial with a batched conventional one; a hybrid implementation
can batch its key agreement the same way (F:390-391), which this prototype does not do.
**Evidence:** [`docs/measurements/TABLE.md`](docs/measurements/TABLE.md), generated from the recorded runs
[`docs/measurements/runner-i5-8300h/`](docs/measurements/runner-i5-8300h/trial-decryption.txt) and
[`docs/measurements/ci-ubuntu-24.04/`](docs/measurements/ci-ubuntu-24.04/trial-decryption.txt) (each with its `env.txt`); a third column is the
machine the code was developed on. `crates/xiphos-zcash/tests/baseline.rs` checks that the
same-code baseline accepts and rejects exactly what `zcash_note_encryption` does, and
`dummy_work_changes_nothing_but_the_work` in `tests/hybrid_notes.rs` that the dummy steps run
and never change the answer.
**What this is and is not:** the dummy-work rows are a *cost model*: the work of the successful
path performed on a fixed dummy plaintext. It is not a constant-time implementation; one could
be cheaper or dearer. Everything except the batch row is single-threaded and one trial at a
time. Between runs and between machines the figures move by several percent, and a single
row can be disturbed, as the `step/` rows on the laptop were.
**Why it matters:** the cost of post-quantum privacy in scanning is usually discussed as the
cost of the KEM. Here the KEM adds 22 to 29 µs. The requirement that a failed trial do the
work of a successful one adds about thirty times that, and that work is classical: two scalar
multiplications, a hash to the curve and a Sinsemilla commitment. An output of the new bundle
variant is scanned both ways, so it pays this in addition to its conventional trial.
**Over a day:** [`docs/measurements/IMPACT.md`](docs/measurements/IMPACT.md) (`make impact`)
multiplies these per-trial times by the largest number of Orchard-protocol actions a day of
Mainnet can carry under ZIP 218: 3,456 blocks of at most 330 actions, 1,140,480 in all. For
one viewing key on one thread that is 63 s (i5-8300H) and 61 s (CI) of failed trials today
through `orchard`'s batch interface; 1,048 s and 1,008 s, about 17 minutes, in the drafted
order with dummy work; 701 s and 683 s with one note commitment; and 115 s and 101 s in the
deferred order of U-12. These are estimates computed from the measurements above for a chain
that is full all day, on a laptop and a CI runner, with no batching of the hybrid trial. They
are not measurements of a wallet, and nothing here was run on a phone.
**Question for the authors:** see U-12, which asks whether the note checks may be moved
behind Xiphos's validation and measures what that would cost.

### F-06. The note-decryption steps of the closure branch on and index by secrets in the code wallets use today — `measured`

**Draft:** X:270-277 ("The closure MUST likewise avoid secret-dependent timing. An ordinary
branching `Result` implementation alone does not satisfy these requirements"), F:347-350.
**Method:** Valgrind taint tracking, as in the `ct-check` harness of `kopis-rs`: the incoming
viewing keys are marked undefined, and every conditional jump and every memory address that
depends on them is reported (`make ct`, `crates/xiphos-ct`). Two builds: Kopis's AVX2 backend
and its portable one.
**Observation:**
1. *Xiphos itself.* Secret-key expansion and public-key derivation, encapsulation, and
   decapsulation on six kinds of input (accepted; closure failure on a valid, a modified and
   an arbitrary ciphertext; closure success followed by a failed re-encryption; closure
   success with another diversifier), with a closure that compares in constant time: **no
   report**, in both builds. A positive control — the same decapsulation with the closure
   typed as the draft types it and inspected with an ordinary branch — is reported, at the
   branch, as X:276-277 predicts.
2. *A failed trial of the hybrid note decryption as drafted* (`note/trial_fail`): one place,
   in the AEAD. `chacha20poly1305` verifies the tag and branches on the outcome before it
   decrypts.
3. *A trial in which the note decrypts* (`note/trial_success`): 36 places in 111 call stacks.
   They include the table lookup of Sinsemilla indexed by chunks of the decrypted note
   (`sinsemilla` 0.2.1, `src/lib.rs:94`, `SINSEMILLA_S[j]`), the square-root tables of
   `pasta_curves` used when hashing the diversifier to the curve, branches in point addition,
   and windowed scalar multiplication with the incoming viewing key.
4. *A trial in which the note decrypts and Xiphos then rejects* (`note/trial_reject_after_note`,
   the situation of F-02 and F-04): the same 36 places in the same 111 call stacks as a
   successful trial. With the early-exit closure it also takes 832 µs (i5-8300H) and 799 µs
   (CI) longer than a failed trial ("drafted order, closure with early exit" in
   [`docs/measurements/TABLE.md`](docs/measurements/TABLE.md)).
The counts in items 1 to 4 are identical on the three machines recorded and in both builds.
**Evidence:** [`docs/measurements/runner-i5-8300h/ct-xiphos-native-summary.txt`](docs/measurements/runner-i5-8300h/ct-xiphos-native-summary.txt)
and [`ct-xiphos-serial-summary.txt`](docs/measurements/runner-i5-8300h/ct-xiphos-serial-summary.txt); the same two
files under [`docs/measurements/ci-ubuntu-24.04/`](docs/measurements/ci-ubuntu-24.04/ct-xiphos-native-summary.txt) and `docs/measurements/dev-vm/`;
the full Valgrind logs are in the `ct-check` artifact of CI. Valgrind 3.22.0, rustc 1.97.0,
`-C target-cpu=x86-64-v3`.
**Limits of the method:** it sees the instructions that ran on these inputs, for this compiler
and these flags; "no report" is not a proof. It says that a branch or address depends on a
secret, not that the dependence can be exploited. And it does not follow a secret through a
branch: once code has branched on a secret, what that code computes is no longer marked. That
is why the two `classical/*` checks — conventional Ironwood scanning, entirely `orchard` and
`zcash_note_encryption` — report only the windowed scalar multiplication of the key agreement
and nothing after it: the marking is lost there. Their lower counts do not mean that
conventional decryption does less of this; it runs the same parsing and commitment code.
**Why it matters:** none of this is a defect in those crates. They were written for a setting
in which the outcome of authenticated decryption may be acted on at once. The draft changes
that setting: between the provisional key and the final check, whether the closure succeeded
is a secret, and items 3 and 4 show that the existing code reveals it both by what it executes
and by how long it takes. An implementation that meets X:275-277 by making the whole closure
constant-time needs constant-time replacements for each of these: an AEAD that selects instead
of branching, hashing to the curve, scalar multiplication, Sinsemilla with a secret message,
point encoding.
**Suggestion:** say in the draft which parts of note decryption the closure's constant-time
requirement is meant to cover, and whether reusing the pool's existing decryption routine
inside the closure is acceptable. As written, the obvious implementation is the non-compliant
one. U-12 is one way the question could be answered.

### F-07. Sharing the ciphertext hash between viewing keys saves 7% of a decapsulation — `measured`

**Draft:** X:409-419 (the ciphertext is hashed separately so that keys tried against one
ciphertext share the hash; "the expected benefit is for multiple-key scanning, and its size
remains to be measured").
**Observation:** hashing the 1,088-byte ciphertext is 7% of the Xiphos part of one failed
trial, on the i5-8300H and in CI alike (2.1 µs of 28.8 µs, and 1.6 µs of 22.1 µs). Each
viewing key after the first saves that much of its Xiphos work by reusing the hash: about
2 µs, against the 0.9 ms of a failed trial with dummy work (F-05).
**Evidence:** the last line of [`docs/measurements/TABLE.md`](docs/measurements/TABLE.md); rows `xiphos768/hash_ciphertext`,
`xiphos768/hash_64_bytes` and `xiphos768/decap_closure_fails` of
[`docs/measurements/runner-i5-8300h/trial-decryption.txt`](docs/measurements/runner-i5-8300h/trial-decryption.txt) and
[`docs/measurements/ci-ubuntu-24.04/trial-decryption.txt`](docs/measurements/ci-ubuntu-24.04/trial-decryption.txt); same caveats as F-05. This
implementation does not share the hash between keys; the figure is what sharing would save.

### F-08. A hybrid-only Unified Address is 1,700 characters; a conventional Orchard one is 106 — `confirmed`

**Draft:** F:197-200 (a hybrid receiver is 1,035 bytes: the 43-byte payment address and the
992-byte Xiphos public key), F:215 ("A hybrid-only UA contains exactly one hybrid Receiver"),
F:220 (the typecodes are experimental).
**Observation:** encoded as a ZIP 316 Unified Address by the `zcash_address` crate, with the
hybrid receiver as an item of typecode `0xFFFB`:

| Unified Address | Mainnet (`u1…`) | Testnet (`utest1…`) |
|---|---|---|
| hybrid Orchard receiver only | 1,700 characters | 1,704 |
| conventional Orchard receiver only, same payment address | 106 characters | 110 |

Sixteen times as long. `zcash_address` 0.14.1 accepts the item without modification: it
carries a receiver of a typecode it does not know as opaque bytes, and the string decodes and
re-encodes through that crate alone, byte for byte.
**Evidence:** `crates/xiphos-zcash/tests/unified_address.rs`:
`length_next_to_a_conventional_orchard_address` (the four lengths are asserted),
`zcash_address_carries_the_receiver_as_an_unknown_item`, `round_trip`, `rejections`. No part
of the container encoding (F4Jumble, Bech32m, item order) is implemented in this repository.
**Why it matters:** an address is something people copy, display and scan. Every diversified
address is this long, because every one carries its own Xiphos public key.
**For scale:** a single item of 1,227 bytes — 43 plus 1,184, the size of an ML-KEM-768
encapsulation key (FIPS 203) — gives 2,007 characters on Mainnet and 2,011 on Testnet, 18%
more than the Xiphos-768 address (`length_with_an_item_the_size_of_an_ml_kem_768_key`). No
such receiver is defined; the item is carried under the same experimental typecode and only
its length matters. In review of the pull request the draft's author notes that with
"ML-KEM-768 (and thus dropped diversification)" the key would be 1,184 bytes and addresses
about 20% longer (<https://github.com/zcash/zips/pull/1499#discussion_r4830493181>). Measured
on the encoded string, the difference is 18.1%. The two addresses are not equivalent: ML-KEM
has no diversified keys, so the longer address would also be without diversification, which
is what Xiphos exists to provide.
**Not measured:** a Unified Address that carries a hybrid receiver together with other
receivers; the hybrid Sapling receiver; the hybrid IVK inside a Unified Viewing Key.

### F-09. With every block full, a light wallet downloads 1,410 MB of compact data a day where it downloads 169 MB today — `measured`

**Draft:** F:423-427 (`ct_x` is present for every output/action of the new bundle variant),
F:429-431 (a conventional output of that variant carries 1,088 random bytes in it), F:441-443
(compact scanning data contains `ct_x`), F:447-448 (the compact-sync transport format is not
assigned).
**Observation:** the compact form of an action is 148 bytes today: nullifier, `cmx`,
`ephemeralKey` and the first 52 bytes of `encCiphertext`, the fields of
`orchard::note_encryption::CompactAction`. With `ct_x` it is 1,236 bytes, 8.35 times as
much. Both sizes are lengths of serializations produced by this repository's code, not sums
of field lengths.

| Compact data | Bytes per action | Per day, every block full |
|---|---|---|
| today | 148 | 168.8 MB |
| draft, new bundle variant | 1,236 | 1,409.6 MB |

"Every block full" is 3,456 blocks a day (25-second target spacing) of at most 330
Orchard-protocol actions, the limits of ZIP 218, which is Final and in force on Mainnet from
NU7; 1,140,480 actions a day. ZIP 218 itself gives "169 MB bandwidth" a day as the worst
case for a light client under these limits, which is the first row. The draft ZIP 223
(20 seconds, 264 actions) leaves the daily maximum where it is.
**Evidence:** `compact_sizes` in `crates/xiphos-zcash/tests/hybrid_notes.rs` asserts the two
lengths and where `ct_x` sits; [`docs/measurements/IMPACT.md`](docs/measurements/IMPACT.md) is
generated by `make impact`, and a test fails if the committed file is not what the generator
prints.
**What this is and is not:** an upper bound from the consensus limits, in megabytes of 10^6
bytes. It is not a figure for today's traffic: a dated, reliable count of Orchard and Ironwood
actions per day over 30 days was not found, so no real-load row is given; the table is linear
and `IMPACT.md` has the figure per 100,000 actions. The draft assigns no transport format, so
the 1,236 bytes are the named fields with no framing; block headers are left out.
**Why it matters:** the increase does not depend on how many payments are hybrid. Once a
wallet makes conventional outputs in the new variant, each carries 1,088 random bytes that
every light wallet downloads (F:429-431). The growth in what a wallet must download is 8.35
times; the growth in what it must compute is in F-05.
**Question for the authors:** is `ct_x` meant to be in the data every light wallet downloads
for every action, or could a wallet fetch it only for outputs it has some other reason to
examine? F:413-416 leaves compact-prefix scanning to a separately specified integration; a
sentence on the intended bandwidth would help wallet developers plan.

## Under investigation

U-01, U-02, U-03, U-05, U-07, U-08 and U-10 have become F-03, F-05, F-06, F-02, F-09, F-08
and F-01.

The entries below are a work plan, not results. Each is listed with the draft lines it concerns
and with what would settle it.

### U-04. Acting on a closure result before final validation — `hypothesis`

**Draft:** X:288-293 (provisional decapsulation before ciphertext validation requires
chosen-ciphertext analysis), X:329-334, F:373, F:413-416 (compact-prefix scanning needs a
separately specified integration), F:441-443.
**Hypothesis:** a scanning wallet that does anything observable when the closure succeeds but
before the re-encryption check completes (for example, requesting the full transaction from a
light-wallet server) gives the sender a plaintext-checking oracle on the long-lived Xiphos
secret.
**State:** the precondition is confirmed (F-02, case b): a sender can modify a ciphertext so
that the closure still succeeds and only the re-encryption check fails. An implementation
whose closure returns early makes that case observable without any deliberate action by the
wallet: it runs different code and takes 799 µs to 832 µs longer on the machines measured
(F-06, item 4). Whether and at
what cost this recovers the secret is not shown here.
**What would settle it:** an argument or simulation for the number of queries.

### U-06. Number of LWR samples revealed per secret — `question`

**Draft:** X:120 (requirement: diversified public keys are unlinkable), X:39-43 (definition),
X:361-367 (the joint distribution of diversified keys must be analysed), F:517-518.
**Context:** the Kopis paper argues that a known LWR-specific attack does not apply because
"Kopis and Saber only reveal a few samples per instance" (Basso and Rosenberg, ePrint 2026/2268,
section 3.4). Each diversified public key reveals further samples for the same secret vector.
**Open:** which assumption the unlinkability of diversified keys reduces to, and how the
number of published addresses enters it, has not been worked out here. This entry is a
question, not a result.

### U-09. Recipient-key context in the hybrid KDF — `question`

**Draft:** F:243-244 (the hybrid KDF has not received security analysis), F:493-497 (whether
recipient-key substitution or replay across receiver contexts is prevented requires separate
analysis).

### U-11. Editorial — to be re-checked against the latest revision before reporting

**Draft:** F:93 (a "TODO" left in the Motivation), F:506-508 and X:494-498 (reference
implementation), the reference list at the end of F.

### U-12. Moving the note checks behind Xiphos's validation — `hypothesis`

**Not part of the draft.** An experiment of this repository, implemented in
`xiphos_zcash::deferred` so that the question comes with measurements.
**Draft:** F:343-371 (the closure performs authenticated decryption and every note check),
X:264-277 (until final validation, whether the closure succeeded must not be revealed),
X:444-450 (the closure exists because decryption recovers the diversifier that re-encryption
needs).
**The order tried:**
1. closure: KDF, authenticated decryption, and the diversifier read from the plaintext —
   nothing else. The authenticated decryption does not branch on the tag: it is compared with
   `subtle`, the keystream is applied in every case, and the plaintext is released by
   selection;
2. Xiphos validates the ciphertext by re-encryption for that diversifier, as drafted;
3. only if Xiphos accepted: the note checks of F:354-370, with the existing `orchard` code.

The answer is the same as in the drafted order: a note is returned exactly when authenticated
decryption succeeds, Xiphos accepts, and every note check passes.
**What was measured:**
* *Same answer.* On every scenario of `crates/xiphos-zcash/tests/deferred.rs`
  (`same_answer_as_the_drafted_order`: four payments, eleven variants of each output, three
  keys) and on every note vector of `vectors/hybrid-orchard.json`, the two orders agree. The
  selecting AEAD agrees with `chacha20poly1305` on nine lengths and on every single-bit change
  of ciphertext and tag (`selecting_aead_agrees_with_chacha20poly1305`).
  On 200,000 generated outputs (`make diff-orders`, fixed seed; `make check` runs the first
  1,000) there are zero differences: modified honest outputs and outputs no honest sender
  makes, of which 167,454 end at Xiphos, 13,743 at a note check after Xiphos accepted, 11,595
  on public data, and 7,208 return a note (`crates/xiphos-zcash/tests/diff_orders.rs`). This
  is functional agreement: the two orders compute the same function on these inputs. It is not
  a security argument.
* *No secret-dependent branch or address before the outcome is released*, under the method and
  limits of F-06, in both builds and on all three machines recorded: for a failed authenticated decryption
  (`deferred/trial_fail`), for a successful one followed by a failed re-encryption
  (`deferred/trial_reject_after_closure`), and for an accepted trial
  (`deferred/trial_accept`). These three checks are required to be clean by `make ct`. The
  note checks after acceptance (`deferred/note_checks_after_accept`) report what
  `note/trial_success` reports: they are `orchard`'s.
* *Cost.* In the deferred order a failed trial is the conventional trial plus Xiphos, and
  nothing else: no dummy note work.

  | | i5-8300H | CI |
  |---|---|---|
  | failed trial, deferred order (`deferred/trial_fail`) | 101.1 µs | 88.4 µs |
  | closure succeeds and Xiphos rejects, deferred order | 98.5 µs | 88.4 µs |
  | difference between the two | −2.6 µs | 0.0 µs |
  | the same difference in the drafted order with an early-exit closure | 832 µs | 799 µs |
  | for comparison: failed trial with dummy work in the drafted order (F-05) | 919 µs | 884 µs |
  | failed trial, deferred order ÷ same-code baseline | 1.45 | 1.33 |
  | ÷ `orchard` single trial | 1.14 | 1.03 |
  | ÷ `orchard` batch | 1.83 | 1.66 |

  Against the same-code baseline the deferred order costs 1.45 and 1.33 times a failed
  conventional trial, where the dummy work of F-05 costs 13 (or 9 with one note commitment).
  The selecting authenticated decryption costs 0.6 µs more than the branching one when it
  rejects (`step/aead_select_reject`, `step/aead_reject`).

  The two cases that must not be told apart cost the same to within the noise of the
  measurement: on the laptop the difference is negative, and smaller than the spread between
  batches of either row.
**Evidence:** `crates/xiphos-zcash/src/deferred.rs` and its tests;
[`docs/measurements/runner-i5-8300h/ct-xiphos-native-summary.txt`](docs/measurements/runner-i5-8300h/ct-xiphos-native-summary.txt) and the
serial one, and the same under [`docs/measurements/ci-ubuntu-24.04/`](docs/measurements/ci-ubuntu-24.04/ct-xiphos-native-summary.txt); the lines
marked EXPERIMENT in [`docs/measurements/TABLE.md`](docs/measurements/TABLE.md).
**What stays visible:** a note check that fails *after* Xiphos accepted
(`a_note_check_can_fail_after_xiphos_accepted`). Xiphos accepts only a ciphertext that is the
honest encapsulation of its message to the recipient's key for the diversifier in the
plaintext. So this case needs an honestly made `ct^X` together with an authentic `C^enc` whose
note does not pass the checks, and whoever produced that pair chose both and knows the
outcome. A successful trial also runs the note checks and is distinguishable from a failed
one by its duration, as it is in conventional scanning today.
**What is not known:** whether that is all an observer learns. **There is no analysis.** In
particular we have not examined what releasing the plaintext to non-constant-time code after
acceptance means for the secret vector that all diversified keys share, nor batch scanning,
nor whether the drafted order was chosen for a reason this experiment overlooks.
**Question for the authors:** is an order of this kind acceptable? If it is, the closure's
constant-time requirement reduces to an AEAD that selects, and F-06's list of replacements is
not needed. If it is not, a sentence saying why would help implementers.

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
* **Closure of the note decryption.** The closure that `HybridIvk::try_decrypt` hands to Xiphos
  is not constant-time: it calls `orchard`'s note parsing and returns early on the first
  failed check. The draft requires failures to be accumulated (F:347-350). F-06 records what
  that code does under taint tracking; `FailureWork::DummyWork` is a cost model of the
  requirement (F-05), not an implementation of it.
* **Recipient-side key agreement.** The scalar of `ivk_c` is parsed once when the key is
  imported, and the shared secret is not tested for the identity during a trial: for a
  validated non-zero scalar and a validated non-identity ephemeral key it cannot be. This
  removed two secret-dependent branches that the first Valgrind run found in this
  repository's own code, and the shared point is
  encoded without `pasta_curves`' test for the identity (`encode_point`, checked against
  `to_bytes`), which removed a third.
* **Key agreement and internal full viewing key.** `orchard` does not export the shared
  secret of its key agreement as bytes, nor `rivk_internal`. Both are needed (F:260-261,
  F:178-179) and are recomputed in `crates/xiphos-zcash`, with tests that tie them back to
  `orchard`: a conventional ciphertext made by `orchard` opens under the recomputed secret,
  and the recomputed internal full viewing key has the internal incoming viewing key and
  addresses as its external ones.
* **Diversifier length.** Key derivation and decapsulation are generic over the diversifier
  length (X:150-156); vectors and the Zcash integration use 11 bytes.
