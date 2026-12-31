# crypto-lab-ed25519-forge

## What It Is

Ed25519 Forge is an interactive browser demo of Ed25519 keypair generation, message signing, and signature verification using the `@noble/curves` library. Ed25519 is an Edwards-curve Digital Signature Algorithm with a roughly 128-bit classical security target under its assumptions, operating on edwards25519 over a ~255-bit prime field. X25519 is a separate Diffie-Hellman function on the related Montgomery curve; neither scheme is post-quantum. Ed25519 produces compact, deterministic signatures: in a correct, fault-free execution, the nonce is derived from secret key material and the message instead of a fresh random draw, preventing the ordinary weak-RNG and accidental-reuse failures that affect randomized signing. Signing an identical message with the same key intentionally repeats the nonce and signature; this does not give the distinct-message equations needed for the reuse attack. Determinism is not a defense against active faults or side-channel leakage. The security model assumes the hardness of the elliptic curve discrete logarithm problem and the required properties of the hash function.

In the Challenge at the end of the page, students write a small Python program that makes a signature for a small-order public key, run it in the browser, and measure how often it wins.

## When to Use It

- **SSH authentication keys** — Ed25519 has been supported by OpenSSH since 6.5 (2014) and is the `ssh-keygen` default since 9.5 (2023), offering short keys (32-byte public) and fast operations compared to RSA.
- **Protocol message signing with compact signatures** — At 64 bytes per signature with no DER overhead, Ed25519 is well-suited for bandwidth- or storage-constrained protocols like TLS 1.3.
- **Systems requiring deterministic signature output** — Correct Ed25519 signing derives its nonce from secret material and the message, so it needs no fresh randomness for each signature. Key generation still requires secure randomness. Determinism alone gives no protection against implementation faults or side-channel leakage. [RFC 8032 §§5.1.5–5.1.6 and §8](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.5).
- **High-throughput verification workloads** — Verification throughput depends on the implementation, hardware and workload. This lab provides no paired P-256 timing from which to infer a speed ratio.
- **Do NOT use Ed25519 for key agreement or encryption** — Ed25519 is a signature scheme; for Diffie-Hellman key exchange on the same curve family, use X25519 instead.
- **For new systems, plan for post-quantum signatures** — NIST lists Ed25519 as deprecated, and disallowed after 2027 except for legacy use. See [Curve status](#curve-status--dec-2026) below.
- Do NOT treat this as production code — it is a browser teaching demo, not a hardened signing library.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-ed25519-forge](https://systemslibrarian.github.io/crypto-lab-ed25519-forge/)**

The demo lets you generate an Ed25519 keypair, sign an arbitrary text message, and verify the resulting 64-byte signature. You can also tamper a single bit in the signature (byte index 32, XOR 0x01) and re-verify to observe deterministic failure. All hex displays are uppercase with 4-byte grouping; the private key is truncated to first/last 8 hex characters. The signature is shown split into its two colored halves — **R** (bytes 0–31, the commitment point) and **S** (bytes 32–63, the scalar response) — the same coloring reused in the cofactor exhibit so the crafted `R = [S]·B` acceptance case is legible.

### Exhibits

1. **Key Forge with animated scalar multiplication** — the 32-byte private key is a seed, not the multiplication scalar. The animation interprets the pruned SHA-512 head as the unreduced little-endian integer from RFC 8032 section 5.1.5. It walks the leading bit plus the next 12 bits through real doubles and additions. A distinct **summary** frame reports how many arithmetic operations were displayed and how many remain skipped, then jumps to the exact public key. This jump is not an `add G` and is not counted as one. Noble's separately reduced scalar gives the same public key but a different bit sequence; it is used only to calculate the summary endpoint. Plot coordinates are approximate, not a signing-library execution trace or constant-time claim. The full 254-bit continuation reaches the public key without a jump; regressions independently hash/prune RFC TEST 2 and check every labelled point against its group operation.
2. **Sign with a determinism demonstrator** — sign a message, then hit **Sign Again**: the two signatures are shown side by side with an **IDENTICAL — same key + same message always yields the same signature** verdict in green. Edit one character of the message and re-sign to watch the signature change completely (**CHANGED**). This makes Ed25519's headline deterministic-nonce property observable, not merely asserted.
3. **Verify with one-click failure presets** — beyond the single-bit tamper, **Different public key** and **Modified message** buttons pre-fill a real failing scenario and produce **INVALID**, so the learner explores the failure surface without hand-editing hex.
4. **Live malicious-small-order-key / ZIP215 message-binding failure** — the standout exhibit (below), now scaffolded with plain-language framing and an inline glossary for *torsion point*, *cofactor 8*, and the verification equation.
5. **Challenge in Python** — write the signature from exhibit 4 yourself, for a new message and a new small-order key in every game, and measure the success rate.

The **Pitfalls & ZIP215** tab includes a live malicious-key message-binding exhibit. It takes one of the eight low-order (torsion) points as an attacker-chosen "public key" and hands the verifier a 64-byte string that no normal secret-key signing execution produced. Because a small-order key vanishes from the *cofactored* verification equation `[8]·(R + [k]·A − [S]·B) == 0` — the equation RFC 8032 §5.1.7, FIPS 186-5 §7.7 and ZIP 215 all specify — the demo's default verifier (`@noble/curves` in its ZIP 215 mode) **accepts** it for any message, while the same library's strict mode (`{ zip215: false }`) **rejects** the identical bytes. This is a message-binding failure for a maliciously chosen small-order key, not an EUF-CMA forgery against an honestly generated Ed25519 public key; [Brendel et al.](https://eprint.iacr.org/2020/823) analyze that distinction explicitly. The strict verdict is not produced by the standards' verification equation: noble's strict mode checks the same cofactored equation, but first rejects any public key of small order, an extra check the library adds deliberately and documents as going beyond RFC 8032 / FIPS 186-5 (see the standards note below). This is one concrete verifier-profile disagreement of the wider class catalogued by [Chalkias, Garillot and Nikolaenko](https://eprint.iacr.org/2020/1244). All of this is real, not simulated — the two verdicts are computed live from `@noble/curves`.

**Standards reviewed 29 November 2026:** [RFC 8032 §5.1.7](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.7) verifies by decoding `R` and `A` (rejecting if decoding fails — a `y` encoding `>= p`, a `y` with no matching `x`, or `x = 0` with the sign bit set), checking `0 <= S < L`, and checking `[8][S]B = [8]R + [8][k]A'`; it calls the cofactorless `[S]B = R + [k]A'` "sufficient, but not required", and it contains no check on the order of the public key. [FIPS 186-5 §7.7](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf) is the same procedure (`[2^c·t]G = [2^c]R + [2^c·u]Q'`, with the cofactorless form again permitted). NIST puts the order check in a separate key-validation step: [SP 800-186](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf) Appendix D.1.3.2 "Full Public Key Validation" for twisted Edwards curves rejects `Q = (0,1)` and any `Q` with `[n]Q ≠ (0,1)`, and FIPS 186-5 §3.3 requires the verifier to have "assurance of the validity of the public key" before treating a verified signature as valid. [ZIP 215](https://zips.z.cash/zip-0215) requires the cofactored equation (the cofactorless form "MUST NOT be used") and explicitly accepts non-canonical encodings of `A` and `R`. In [`@noble/curves`](https://github.com/paulmillr/noble-curves) 2.4.0 (`abstract/edwards.js`, `verify`) both modes check the cofactored equation; `{ zip215: false }` additionally rejects non-canonical encodings and returns `false` when `A.isSmallOrder()`, and the library's own comment states that RFC 8032 and FIPS 186-5 "do not add a separate low-order-public-key rejection here". The seven torsion points this exhibit uses are all canonically encoded and decode in strict mode, so the strict REJECTS verdict comes from that small-order check alone.

### Tests

The crypto is covered by a Vitest suite (`npm test`, wired into the deploy gate):

- **RFC 8032 §7.1 Known-Answer Tests** — fixed seed → public key → signature triples (TEST 1/2/3), verifying `@noble/curves` reproduces the reference vectors byte-for-byte.
- **Round-trip and forgery rejection** — sign/verify, wrong-message rejection, wrong-key rejection, single-bit tamper rejection, and determinism.
- **Malicious-small-order-key message binding** — the ZIP215-vs-strict divergence above is asserted for every torsion point, with an explicit statement and control showing this is not a forgery against a normal prime-order key.
- **Twelve-vector verifier profile** — the exact Appendix C vectors from *Taming the many EdDSAs* pin the installed `@noble/curves` 2.4.0 behavior for non-canonical `S`, `R` and `A`, small- and mixed-order points, the cofactored-only equation and premature hash reduction. The tests distinguish decoding, small-order-key, scalar and verification-equation rejection.

## Challenge: Sign for a Small-Order Key in Python

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-ed25519-forge/#challenge) lets students write and run Python in the page. It has one exercise at beginner level.

| | |
| --- | --- |
| The program receives | a new message, a public key `A` of small order, and the encodings of all eight small-order points |
| It may ask for | the point `S·B` for up to 8 numbers `S` of its choice |
| It must return | a signature: exactly 64 bytes, `R` followed by `S` |

A small-order point becomes the zero point when it is multiplied by 8. Nobody who generates a key in the normal way gets such a public key. The game picks one of the seven that are not the zero point itself.

A game is won only when all of these are true:

1. ZIP215 mode accepts the 64 bytes for this message and this key.
2. `S` is not 0. With `S = 0` even 64 zero bytes are accepted, so that does not count.
3. Strict mode rejects the same 64 bytes.

Strict mode rejects every small-order key before it looks at the equation. So the third condition holds in every game, whatever the message is.

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. The worked solution wins every game. The starter wins none, and neither does a program that returns the public key as `R`. When ZIP215 mode accepts an answer, the page and the Python kit also try the same 64 bytes under a normal public key, where ZIP215 mode rejects them. A random answer wins with a chance below 2⁻²⁵⁰. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. The result is about small-order keys that the game makes on purpose. It says nothing about a key that was generated in the normal way.

Both decisions come from the same `@noble/curves` calls as in exhibit 4. The rules of the game are in `src/challenge/small-order.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `ed25519-forge-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. Its source is in [`python/`](python/), with its own [README](python/README.md).

## What Can Go Wrong

- **Cross-library verification disagreement** — Implementations can return conflicting valid/invalid results for the same bytes because of different cofactor, encoding, scalar and point-order checks. Monero was affected by this ambiguity. ZIP215 fixes one consensus profile for systems that adopt it; it does not retroactively make every Ed25519 implementation agree.
- **Malicious-small-order-key message-binding failure** — The Ed25519 group has cofactor 8, so eight low-order ("torsion") points sit alongside the prime-order subgroup honest keys live in. Note which way the causality runs, because it is commonly stated backwards: *cofactored* verification, which checks `[8]·(R + [k]·A − [S]·B) == 0`, is the **permissive** one — the factor of 8 annihilates a small-order `A`, so it can accept bytes that no normal secret-key signing execution produced. That cofactored equation is the primary check in RFC 8032 §5.1.7 and FIPS 186-5 §7.7 (both also allow the cofactorless `[S]·B = R + [k]·A`), and ZIP 215 makes it mandatory; none of the three screens small-order public keys inside signature verification. What **rejects** in the exhibit is `@noble/curves`' strict mode (`{ zip215: false }`), which adds its own small-order check on `A` ahead of the equation. NIST rejects such keys as a separate step: SP 800-186 Appendix D.1.3.2 full public key validation rejects any Edwards point `Q` with `[n]Q ≠ (0,1)`. Cofactor-aware verification does not prevent this; it is why the bytes are accepted. The live exhibit runs both library modes on identical bytes and shows the split verdict.
- **What this is not** — this divergence is not an EUF-CMA forgery against an honestly generated Ed25519 key. It needs a maliciously chosen small-order *public key*; against a normal prime-order key the same construction fails, and the demo includes that control. The damage is message binding, consensus and identity: implementations can disagree about whether the same bytes are valid, and a small-order-key owner can make one `R = [S]·B` value verify for different messages under a permissive profile.
- **Clamping errors in custom implementations** — Ed25519 private key processing requires specific bit manipulation (clearing low bits, setting a high bit) of the SHA-512 hash of the seed. Incorrect clamping produces keys that may work locally but fail interoperability or leak information about the scalar.
- **Confusing Ed25519 seed vs. expanded private key** — The 32-byte seed is hashed to produce the 64-byte expanded key; using the raw seed where the expanded key is expected (or vice versa) is a common implementation bug that produces invalid signatures silently.

## Real-World Usage

- **OpenSSH** — Ed25519 has been supported since OpenSSH 6.5 (2014) and is the `ssh-keygen` default since 9.5 (2023), used for both user authentication and host keys.
- **Signal Protocol** — Signal specifies [XEdDSA](https://signal.org/docs/specifications/xeddsa/), which creates EdDSA-compatible signatures from Montgomery-format keys and includes an additional random input. It is related to, but not the plain Ed25519 key-generation and signing procedure demonstrated here.
- **Zcash** — Ed25519 signatures appear in the Zcash consensus rules, which is why ZIP-215 had to pin down exactly which signatures every implementation must accept.
- **TLS 1.3** — Ed25519 is a named signature scheme (ed25519 in RFC 9846) for certificate verification and handshake authentication.
- **age encryption tool** — age's native recipients and identities are **X25519**, not Ed25519. As a convenience feature age also accepts `ssh-ed25519` (and `ssh-rsa`) SSH public keys as recipients, which is an interoperability path for existing SSH infrastructure rather than age's own key format.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-ed25519-forge
cd crypto-lab-ed25519-forge
npm install
npm run dev
```

## Build & Verify

```bash
npm test                          # the Python kit tests, then the unit tests
npm run build                     # reading list check, type check and production build
npm run test:a11y                 # browser and accessibility tests on that build
npm run test:mutations            # deliberate mistakes in the lab itself
npm run test:challenge-mutations  # deliberate mistakes in the rules of the Challenge
```

- **54 unit tests**, 13 of them for the Challenge.
- **21 tests for the Python kit**, which has its own separate Python version of both verification modes.
- **30 browser tests**. They run real Python in the page, and they check the panel for accessibility problems after a finished run.
- **48 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one changes the production build and makes a named test fail. The measured hashes are in `mutation-evidence-challenge.json`.

`python/fixtures/small-order.json` holds the values that the page and the kit must both reproduce. They were computed with the Python code printed in RFC 8032 section 6, not with this lab's code. The file also holds public keys and signatures from RFC 8032 section 7.1, and the twelve vectors that the authors of *Taming the Many EdDSAs* published, with the published ZIP215 results.

## Curve status · Dec 2026

Reviewed **31 December 2026**. **OFFICIAL ACTION:** on 30 December 2026, ODNI, ONCD, NSA, CISA and NIST asked organizations to move quickly from prime-field elliptic curves other than P-384 and P-521 to post-quantum cryptography. The statement names **Ed25519** as an example. The same day, NIST listed Ed25519 as deprecated. After 2027 it is disallowed, except for legacy use such as verifying signatures on information that is already protected. The statement publishes no attack, cost, or security level. For new designs, plan for a post-quantum signature such as ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). The small-order key exhibit in this lab is a separate matter: it is about which checks a verifier makes, not about the strength of the curve. [Joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) · [NIST transitions](https://csrc.nist.gov/projects/crypto-transitions) · [dated notice and sources](https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md)

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original Ed25519 paper.** Daniel J. Bernstein, Niels Duif, Tanja Lange, Peter Schwabe, Bo-Yin Yang. High-speed high-security signatures. Journal of Cryptographic Engineering 2(2), 2012, pp. 77-89. [doi:10.1007/s13389-012-0027-1](https://doi.org/10.1007/s13389-012-0027-1). The design paper behind Ed25519: fast signing and verification on an elliptic curve at a 2¹²⁸ security level, with 32-byte public keys and 64-byte signatures, and no data flow from secret keys to array indices or branch conditions. These are the keys and signatures that Key Forge, Sign and Verify show.
- **Ed25519 specification.** S. Josefsson, I. Liusvaara. Edwards-Curve Digital Signature Algorithm (EdDSA). RFC 8032, RFC Editor, 2017. [doi:10.17487/RFC8032](https://doi.org/10.17487/RFC8032). The defining signing, verification and encoding reference; sections 5.1 and 8 cover key generation, deterministic signing, verification and implementation considerations.
- **Why Ed25519 verifiers disagree.** Konstantinos Chalkias, François Garillot, Valeria Nikolaenko. Taming the Many EdDSAs. Security Standardisation Research (SSR 2020), Springer, 2020, pp. 67-90. [doi:10.1007/978-3-030-64357-7_4](https://doi.org/10.1007/978-3-030-64357-7_4). Catalogues how EdDSA implementations disagree about whether the same bytes are a valid signature: canonical S, encodings of R and A, small- and mixed-order points, and cofactored or cofactorless equations. The Pitfalls & ZIP215 tab and the lab's tests use the twelve test vectors its authors published, and the Challenge card links it.
- **Security proofs for the Ed25519 variants.** Jacqueline Brendel, Cas Cremers, Dennis Jackson, Mang Zhao. The Provable Security of Ed25519: Theory and Practice. 2021 IEEE Symposium on Security and Privacy (SP), IEEE, 2021, pp. 1659-1676. [doi:10.1109/SP40001.2021.00042](https://doi.org/10.1109/SP40001.2021.00042). Gives the first detailed proofs of which security properties the Ed25519 variants have, including existential and strong unforgeability and resilience against key substitution. The Pitfalls & ZIP215 tab points to it for the line between a malicious-key message-binding failure and an EUF-CMA forgery against an honest key.
- **Fault attack on deterministic EdDSA signing.** Niels Samwel, Lejla Batina. Practical Fault Injection on Deterministic Signatures: The Case of EdDSA. Progress in Cryptology – AFRICACRYPT 2018, LNCS 10831, Springer, 2018, pp. 306-321. [doi:10.1007/978-3-319-89339-6_17](https://doi.org/10.1007/978-3-319-89339-6_17). A practical fault-injection attack on EdDSA signing that recovers the private scalar from correct and faulted signatures. The Ed25519 vs ECDSA tab cites it when it says that deterministic nonces do not protect against active faults.
- **Quantum algorithm for discrete logarithms.** Peter W. Shor. Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer. SIAM Journal on Computing 26(5), 1997, pp. 1484-1509. [doi:10.1137/S0097539795293172](https://doi.org/10.1137/S0097539795293172). Why a classical security target does not mean post-quantum protection.
- **X25519 key agreement.** A. Langley, M. Hamburg, S. Turner. Elliptic Curves for Security. RFC 7748, RFC Editor, 2016. [doi:10.17487/RFC7748](https://doi.org/10.17487/RFC7748). Section 5: X25519's separate key-agreement function and encoding.
- **Signal's XEdDSA specification.** Trevor Perrin (ed.). The XEdDSA and VXEdDSA Signature Schemes. Signal, Revision 1, 2016-10-20. [Official specification](https://signal.org/docs/specifications/xeddsa/). How the related signature scheme differs from plain Ed25519: Montgomery-format keys, signature compatibility and the random signing input.
- **SHA-512 component.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). The hash-function standard for the SHA-512 component of Ed25519.
- **Secondary overview of elliptic curve cryptography.** CEO Economy. Elliptic curve cryptography explained. 10 December 2026. [CEO Economy article](https://ceoeconomy.com/article/elliptic-curve-cryptography-explained-ecdsa-bitcoin-quantum). Secondary overview; use the specifications above for the exact algorithm and nonce behavior.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [ECDSA Forge](https://systemslibrarian.github.io/crypto-lab-ecdsa-forge/)
- [Curve Lens](https://systemslibrarian.github.io/crypto-lab-curve-lens/)
- [Curve448](https://systemslibrarian.github.io/crypto-lab-curve448/)
- [RSA Forge](https://systemslibrarian.github.io/crypto-lab-rsa-forge/)
- [FROST Threshold](https://systemslibrarian.github.io/crypto-lab-frost-threshold/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
