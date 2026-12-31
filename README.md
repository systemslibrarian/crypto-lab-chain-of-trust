# Chain of Trust — X.509 path building & validation (RFC 5280)

A real X.509 hierarchy the learner must validate by hand, showing that **finding a chain and
validating a chain are two different problems — and only one of them is about signatures**.

## Curve status · Dec 2026

Reviewed **31 December 2026**. These entries record policy and advisory status. They do not disclose an attack.

### OFFICIAL ACTION

- **U.S. joint statement · 30 December:** ODNI, ONCD, NSA, CISA and NIST list what to move to post-quantum cryptography first. **Mitigate immediately:** DSA, deprecated Diffie–Hellman groups (such as IKE groups 22, 23 and 24) and **pairing-based cryptography**. **Transition quickly:** prime-field elliptic curves other than **P-384 and P-521**, such as P-256 and Ed25519. The statement publishes no attack, cost, or security level, and does not mention RSA. [Joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography)
- **NIST transition dates · 30 December:** These replace the dates in SP 800-131A and IR 8547. Elliptic curves smaller than 384 bits, including P-256 and Ed25519, are **deprecated now** and **disallowed after 2027**, except to verify signatures and recompute keys for information already protected. RSA, P-384 and P-521 are **deprecated after 2028**. NIST plans to disallow quantum-vulnerable public-key algorithms generally **after 2032**. The tables do not list X25519, secp256k1, pairings or hybrids by name. [NIST overview](https://csrc.nist.gov/projects/crypto-transitions) · [timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines)
- **NSA · 2 December:** National Security Systems must accelerate their move to post-quantum cryptography. The advisory's inventory step flags elliptic curves other than **P-384 and P-521** for ECDH or ECDSA, and separately flags EdDSA and pairing-based cryptography. Those two exceptions apply to that inventory wording; they are not post-quantum protection. **RSA-3072 or P-384** are named as interim classical roots. [NSA press release][nsa] · [advisory, §§1–3][nsa-pdf]
- **Chrome · 3 December, clarified 11 December:** From **15 March 2027**, Chrome intends to reject chains to a **Chrome Root Store** root if **any CA key**, including an intermediate, uses **ECDSA P-256 (secp256r1)**. Affected sites will show a full-page certificate warning. Replacement chains must have no P-256 CA key; CNSA 1.0 compliance is preferred. **Leaf P-256 keys are encouraged to migrate but are not blocked by this rule. Locally trusted private PKIs are excluded.** Chrome recommends hybrid **X25519MLKEM768** and plans Merkle Tree Certificate support in early 2027. It identifies no specific finding behind this policy. [Chrome announcement][chrome] · [Root Program scope][chrome-scope]
- **Ethereum Foundation · 6 December:** “BN254 should now be treated as insecure, including against classical, non-quantum attackers.” The warning publishes no attack, cost, or security level. It states that Ethereum L1 and ordinary wallets are unaffected. [EF warning][ef]

### REPORTED

The **New York Times** reported on 7 December that an unnamed source described a weakness in a weaker form of elliptic-curve cryptography. The curve was not named. Neither AI lab has confirmed that detail. [Original report][nyt] · [NYT reporting republished by the Inquirer, 8 December][nyt-copy]

### NOT NAMED

**Anthropic and OpenAI's 5 December joint statement** says tests of unreleased models found weaknesses in some internet cryptography. It names no affected curve or algorithm. **secp256k1 and BLS12-381 are not named as affected curves in that statement or the EF warning.** The 30 December statement names neither, but its categories cover both: BLS12-381 is a pairing curve, and secp256k1 is a prime-field curve other than P-384 or P-521. “Not named” is not a security guarantee. [Joint statement][joint]

[nsa]: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
[nsa-pdf]: https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
[nsa-copy]: https://omb.report/downloads/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-national-security-systems-national-security-agency-central-security-service-press-relea/pdf
[chrome]: https://blog.google/security/keeping-https-connections-safe-in-chrome/
[chrome-scope]: https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o
[ef]: https://blog.ethereum.org/2026/12/06/bn254-security-warning
[nyt]: https://www.nytimes.com/2026/12/07/us/politics/nsa-encryption-ai.html
[nyt-copy]: https://www.inquirer.com/news/nation-world/ai-national-security-break-encryption-elliptic-curve-cryptography-anthropic-openai-china-20261208.html
[joint]: https://www.anthropic.com/news/joint-statement-cryptography

## What It Is

An interactive, browser-only demo of **X.509 certification path building and path validation**
(RFC 5280 §6, with RFC 6125/RFC 9525 server identity). On load it generates a fresh PKI in your
browser — two roots, a **cross-signed issuing CA** (one key, two certificates), and a branch of
deliberately defective intermediates and leaves — 19 certificates of real DER, each carrying a real
**ECDSA P-256** (FIPS 186-5 §6; curve per SP 800-186 §3.2.1.3) signature made through WebCrypto via
[`@peculiar/x509`](https://github.com/PeculiarVentures/x509). The RFC 5280 checks
(basicConstraints, pathLenConstraint, keyUsage, nameConstraints, EKU, validity, trust anchoring),
the hostname matcher, and both path builders are hand-rolled, inspectable TypeScript in
`src/pki/`.

The concept it teaches: **a valid signature on a certificate means someone signed it. It says
nothing about whether that someone was allowed to.** Path building is search; path validation is a
checklist of constraints that have nothing to do with cryptography — and the checklist is where
the bugs live. Throughout the UI the cryptographic result and the security verdict are rendered as
two separate indicators; `Signature: valid ✓ / Verdict: REJECT ✗` is the whole lab in one line.

In the **Challenge**, students write their own path builder in Python and measure how often it
finds a chain that this lab's validator accepts.

Security model honesty: revocation statuses are **local fixtures** (no CRL/OCSP network fetch —
deliberately, since the point is that revocation is an *input* to validation). This is a teaching
subset of RFC 5280 §6 — no policy mapping, no IP/email name constraints, no ASN.1 hardening.
Imported chains therefore receive `UNKNOWN`, rather than `ACCEPT`, when every evaluated check
passes but revocation was not evaluated.
**Not production crypto — a teaching demo.**

**Standards reviewed 12 December 2026:** ECDSA is cited to
[FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) (February 2023, §6), which superseded
FIPS 186-4 — [withdrawn 3 February 2024](https://csrc.nist.gov/pubs/fips/186-4/final); the P-256
domain parameters now live in [SP 800-186 §3.2.1.3](https://csrc.nist.gov/pubs/sp/800/186/final).

## Chrome's announced CA-key change

**OFFICIAL ACTION:** Chrome intends to reject public chains containing a P-256 CA key from
**15 March 2027**. The in-page panel distinguishes CA keys from website leaf keys, marks the
sample chain's roots and intermediate CAs, and explains replacement with non-P-256 CA keys.
The demo's roots are local teaching fixtures, not Chrome Root Store roots. Its existing
validator and certificate generator do not implement the announced browser policy.
See the [Chrome Root Program details](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o).

## Exhibits

1. **Building a path ≠ validating it** — the headline mechanism. A cross-signed diamond:
   `leaf → cross-sign A → Root X` is cryptographically flawless but fails nameConstraints;
   `leaf → cross-sign B → Root Y` is valid. Run the **naive builder** (commits to the first
   signature-valid issuer, no backtracking) and watch it report *no valid chain* for a leaf that
   has one — the bug class that made OpenSSL 1.0.2 clients reject valid Let's Encrypt chains when
   DST Root X3 expired in September 2021. Then run the **backtracking builder** (RFC 4158 style)
   on the same bytes and watch it recover. Every step in the animation is a real ECDSA
   verification or a real validator run.
2. **You are the validator** — puzzle mode, ten stages, learner-triggered one at a time. Each
   stage hands you a leaf, a bag of intermediates, and a trust store; you assemble the path and
   rule ACCEPT or REJECT (naming the failing check). Grading runs the real RFC 5280 §6
   implementation on the exact path you built and tells you which check you missed. Every stage
   carries a hint that points where to look without naming the check (a test enforces that),
   every failed check links straight to its evidence — the exact certificate fields, highlighted
   in the inspector — and a plain-language glossary sits where the jargon first bites. The trap
   ladder: valid baseline · basicConstraints CA:FALSE (the classic — signature fine, authority
   absent, cf. iOS CVE-2011-0228) · pathLenConstraint exceeded · expired intermediate under a
   fresh leaf · hostname vs SAN vs deprecated CN fallback · nameConstraints subtree violation ·
   EKU mismatch (clientAuth cert validated for serverAuth) · keyUsage lacking keyCertSign ·
   revoked intermediate (fixture status) · self-signed leaf presented as its own root. In every
   REJECT stage the signature chain is fully valid — that is the lab's thesis, and it is pinned by
   a test.
3. **Same chain, different trust store** — both cross-sign paths re-validated live under every
   combination of trusted roots. The bytes and ECDSA results never change; the verdicts do.
   Trust is configuration, not mathematics.
4. **Certificate inspector** — every certificate in the lab: parsed fields, decoded extensions
   (where all the authority lives), full DER hex, and a live signature verdict against every
   candidate issuer key.
5. **Bring your own chain** — paste any real PEM chain plus the anchors you choose to trust, and
   run the same builder and validator against it, entirely in the tab (nothing is uploaded or
   fetched). Revocation for imported chains is reported honestly as NOT EVALUATED, never as a
   clean pass. A one-click example loads the lab's own chain as editable PEM — flip one base64
   character and watch the signature check fail.
6. **Challenge** — write a Python program that receives a shuffled pile of 12 certificates and
   returns the one chain from the leaf to the trusted root that the validator accepts.

## When to Use It

- To learn or teach why X.509 validation is a *checklist*, not a signature check — before reading
  RFC 5280 §6 itself.
- To understand real incidents: CA:FALSE acceptance bugs, the DST Root X3 expiry, cross-signing
  and why "which chain did you build?" changes the answer.
- To build intuition for why trust stores — pure configuration — decide what the same mathematics
  means.
- **Do NOT use it** as a validation library, as a reference implementation for production path
  validation, or as evidence that a particular client behaves a particular way. The validator here
  is a teaching subset; production validators handle policy constraints, name forms, and encodings
  this lab deliberately omits.

## Challenge: Build the One Good Chain in Python

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-chain-of-trust/#challenge) lets
students write and run Python in the page. It has one exercise at intermediate level: find the one chain
through a cross-signed hierarchy that the validator accepts.

- **What the program receives:** `oracle.info()` returns today's date, the host, the id of the leaf,
  the id of the trusted root, and 12 certificates as plain fields: subject, issuer, key ids, dates,
  CA flag and name constraint. The fields are read from real certificates, which are made for each
  game with new keys, names, dates and a new order. The program may read them up to 8 times.
- **What it must return:** a list of certificate ids, with the leaf first and the trusted root last.

A game is won only when all of these are true:

1. Every id belongs to a certificate in the pile, and no id comes twice.
2. The list starts with the leaf.
3. `validatePath` in `src/pki/validate.ts` answers `ACCEPT`: the list ends at the trusted root, each
   certificate is signed by the next one, today is within the dates of every certificate, every CA has
   the CA flag, and the host is inside every name constraint.

Five certificates carry the name of the CA that signed the leaf. One is right. The other four are
expired, lack the CA flag, have a name constraint for other hosts, or start a side branch. On the side
branch every certificate looks right, but the root at its end is not trusted. One step higher, three
certificates share a name, and one is right. So 13 chains lead to a root, and one of them passes.

| Program | Predicted result |
| --- | --- |
| The starter returns the leaf and one certificate above it | wins no game: the list does not end at a trusted root |
| The naive builder takes the first certificate that fits | wins no game: a wrong turn always comes first in the pile, as in exhibit 1 |
| A random choice at both steps, starting at the leaf | wins 1 game in 15 |
| The first certificate that fits, starting at the leaf and going back at a dead end, but no other checks | wins 1 game in 32 |
| The first certificate that passes all checks, starting at the leaf, but never going back | wins 3 games in 16 |
| The worked solution checks each certificate and goes back at a dead end | wins every game |
| All checks, starting at the trusted root and working down | wins every game: in these piles this way has no dead end |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An
exception, a wrong return type or a timeout stops the run as an error and is never counted as a win.
The result is about the small piles in this lab, not about a real browser or a real library.

For the last game, the exported results also show what this lab's own two builders did with the same
pile: `buildAndValidate` finds nothing without backtracking, and finds the good chain with it. The
rules of the game are in `src/challenge/cross-signed-chain.ts`. Python runs in the browser with
Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `chain-of-trust-python-kit.zip`, which plays the same game on your
own computer. It needs Python 3.10 or newer and nothing else. It makes no real signatures: names and
key ids stand in for them. Its source is in [`python/`](python/), with its own
[README](python/README.md).

The idea of going back at a dead end is from
[RFC 4158](https://doi.org/10.17487/RFC4158), section 5.1. Its section 2.3 compares the two directions,
from the leaf and from the trusted root. The rules for a valid chain are from
[RFC 5280](https://doi.org/10.17487/RFC5280), section 6.1.

## Live Demo

**<https://systemslibrarian.github.io/crypto-lab-chain-of-trust/>**

Run both builders on the cross-signed diamond, play the ten validator stages (try accepting the
CA:FALSE chain and read the alarm), flip roots in and out of the trust store, and read the DER of
anything you don't believe.

## What Can Go Wrong

Each is a stage in the puzzle; each shipped somewhere as a real bug:

- **Skipping basicConstraints** — any website's key becomes a CA (iOS CVE-2011-0228 class).
- **Not backtracking during path building** — "no valid chain" for leaves with valid chains
  (OpenSSL 1.0.2 / DST Root X3, September 2021).
- **CN fallback** — accepting a certificate for a host its SAN never named.
- **Ignoring nameConstraints, pathLen, or keyUsage** — delegated authority silently escapes the
  territory or depth it was granted.
- **Failing open on revocation** — accepting certificates their issuer has disowned.
- **Trusting the presented "root"** — a self-signed certificate is real cryptography and empty
  authority.

## Real-World Usage

Every TLS client runs this algorithm on every connection: browsers (Chrome's verifier, Apple's,
Mozilla NSS), OpenSSL/BoringSSL/rustls, and OS trust stores. Cross-signing is how new roots
bootstrap (ISRG Root X1 via DST Root X3); nameConstraints scope enterprise and government CAs;
EKU and keyUsage separation is CA/Browser Forum baseline policy. The failures this lab stages are
drawn from that history, with the honest caveat that each real incident had its own specific
failing check.

## How to Run Locally

```bash
npm install
npm run dev        # serves on http://localhost:5173
npm test           # 21 kit tests (needs Python 3.10+), then 125 unit tests incl. 6 KATs
npm run build      # typecheck + production build
npm run test:a11y  # all browser tests, incl. the axe-core WCAG 2.1 A/AA gate (build first)
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

Requires Node 22.12+ (WebCrypto). No backend; keys are generated per session in memory and never
persisted.

## Curve status sources

- [Curve status · Dec 2026](https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md)
  — the shared dated notice and its primary sources.
- [Keeping HTTPS Connections Safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
  — announced CA-key change, including the 11 December private-PKI clarification.
- [Chrome Root Program's CA-key policy details](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o)
  — intermediate and cross-certificate scope, leaf keys, and replacement chains.
- [RFC 5280 §6](https://www.rfc-editor.org/rfc/rfc5280.html#section-6)
  — certification path validation.

## Build & Verify

- **125 Vitest tests** (`npm test`): 41 for the Challenge and 84 for the exhibits. The 84 include
  **6 known-answer tests** in `src/pki/kat.test.ts`:
  2 SHA-256 KATs (FIPS 180-4) and 4 ECDSA P-256 verification KATs (RFC 6979 §A.2.5 vectors — two
  accept, two must-reject), all through the same WebCrypto the demo uses.
- Behavioral tests pin the validator against **every stage of the trap ladder** (verdict, failing
  check, and the signature-chain fact independently), the naive-vs-backtracking builder outcomes,
  hostname matching, nameConstraints subtree semantics, PEM import round-trips, and invariants:
  any failed check forces REJECT, the builder never revisits a certificate, and empty/duplicate
  paths fail closed.
- **Rendered claims are gated too** (`e2e/claims.spec.ts`): the production build is driven in
  Chromium and every verdict on screen is re-derived. All ten stages are played to a correct
  ruling with exactly the intended checks failing and the signature fact still reading
  `valid ✓`; the alarm's "check you missed" must list precisely the `✗ FAIL` rows beneath it;
  "Candidate paths validated: N" must equal the number of validator runs in the step log; the
  trust-store matrix must change all four verdicts while the signature chips stay byte-identical;
  the DER dump must hold exactly as many bytes as its own header claims; and flipping one base64
  character of an imported chain must fail the signature check, not a policy check.
- **21 tests for the Python kit**, which has its own separate Python version of the game.
- **The Challenge runs in a browser test too** (`e2e/challenge.spec.ts`): the starter, the naive
  builder and the worked solution play real games in the page, and broken programs must end as errors.
- **79 deliberate mistakes** in the pile and the rules of the Challenge, applied one at a time. Each
  one changes the production build and makes a named test fail. The measured hashes are in
  `mutation-evidence-challenge.json`.
- `python/fixtures/cross-signed-chain.json` holds one pile and 19 answers that the page and the kit
  must judge in the same way. The certificates were made with Python `cryptography`, and `openssl verify`
  gave 10 of the verdicts. The other 9 follow by hand from the rules about the list. None of it
  comes from this lab's code.
- Extending the lab? Read [docs/MAINTAINERS.md](docs/MAINTAINERS.md) — validator check order,
  stage-authoring rules, and why the fact/verdict split is non-negotiable.
- **Accessibility is gated in CI**: `npm run test:a11y` scans the production build with
  axe-core (WCAG 2.1 A/AA) in **both** themes plus a 390px mobile viewport — after driving the
  live demo into its alarm states — and the GitHub Pages deploy in
  `.github/workflows/deploy.yml` is blocked if it fails.

## Performance

PKI generation (19 ECDSA P-256 keypairs + certificates) takes well under a second in a modern
browser; every validator run is a handful of WebCrypto verifications and completes in
milliseconds.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Certificate path validation.** D. Cooper, S. Santesson, S. Farrell, S. Boeyen, R. Housley, W. Polk. Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile. RFC 5280, RFC Editor, 2008. [doi:10.17487/RFC5280](https://doi.org/10.17487/RFC5280). The X.509 certificate and CRL profile used to distinguish path construction from validation.
- **Adversarial testing of certificate validation.** Chad Brubaker, Suman Jana, Baishakhi Ray, Sarfraz Khurshid, Vitaly Shmatikov. Using Frankencerts for Automated Adversarial Testing of Certificate Validation in SSL/TLS Implementations. IEEE Symposium on Security and Privacy, 2014, pp. 114-129. [doi:10.1109/sp.2014.15](https://doi.org/10.1109/sp.2014.15). Builds test certificates from mutated parts of real ones and finds TLS libraries that let a server’s version 1 certificate act as a certificate authority, accept CAs created by unauthorized issuers, or accept certificates not intended for server authentication: the authority and extended-key-usage checks that exhibit 2’s stages turn on.
- **Service identity.** P. Saint-Andre, R. Salz. Service Identity in TLS. RFC 9525, 2023. [doi:10.17487/RFC9525](https://doi.org/10.17487/RFC9525). The service-name matching reference for the certificate identity checks.
- **Hostname verification flaws.** Suphannee Sivakorn, George Argyros, Kexin Pei, Angelos D. Keromytis, Suman Jana. HVLearn: Automated Black-Box Analysis of Hostname Verification in SSL/TLS Implementations. IEEE Symposium on Security and Privacy, 2017, pp. 521-538. [doi:10.1109/sp.2017.46](https://doi.org/10.1109/sp.2017.46). Infers which hostnames each tested TLS library accepts for certificates whose common name follows a set pattern, and finds 8 violations of the RFC hostname rules, several of them open to man-in-the-middle attacks; exhibit 2’s hostname stage is this check, where the lab’s verifier reads only the SAN.
- **Certificate path building.** M. Cooper, Y. Dzambasow, P. Hesse, S. Joseph, R. Nicholas. Internet X.509 Public Key Infrastructure: Certification Path Building. RFC 4158, RFC Editor, 2005. [doi:10.17487/RFC4158](https://doi.org/10.17487/RFC4158). Informational guidance for the backtracking path builder and alternate-chain exhibit. Building a candidate path remains separate from validating it under RFC 5280.
- **Cross-signing in the Web PKI.** Jens Hiller, Johanna Amann, Oliver Hohlfeld. The Boon and Bane of Cross-Signing: Shedding Light on a Common Practice in Public Key Infrastructures. ACM SIGSAC Conference on Computer and Communications Security (CCS), 2020, pp. 1289-1306. [doi:10.1145/3372297.3423345](https://doi.org/10.1145/3372297.3423345). Analyzes more than seven years of cross-signing in the Web PKI: it let new CAs such as Let’s Encrypt bootstrap trust, and it can leave valid trust paths in place after a CA certificate is revoked; exhibit 1, exhibit 3 and the Challenge all build paths through a cross-signed issuing CA.
- **ECDSA in the digital signature standard.** National Institute of Standards and Technology (US). Digital Signature Standard (DSS). FIPS 186-5, NIST, 2023. [doi:10.6028/NIST.FIPS.186-5](https://doi.org/10.6028/NIST.FIPS.186-5). Specifies ECDSA, used for the real certificate signatures checked here. A valid signature is one condition in certificate-path validation; RFC 5280 separately defines the certificate constraints and trust processing.
- **P-256 domain parameters.** Lily Chen, Dustin Moody, Andrew Regenscheid, Angela Robinson, Karen Randall. Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters. NIST SP 800-186, 2023. [doi:10.6028/NIST.SP.800-186](https://doi.org/10.6028/NIST.SP.800-186). Defines the P-256 domain parameters used by the lab’s ephemeral WebCrypto certificate keys. Parameter identity is distinct from path-building rules and from the dated browser-policy discussion.
- **SHA-256 function specification.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). Defines SHA-256, the digest used by the lab’s ECDSA certificate signing and verification component. The certificate encoding, issuer authorization and path constraints remain separate requirements.

<!-- END GENERATED FURTHER READING -->

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [TLS Handshake](https://systemslibrarian.github.io/crypto-lab-tls-handshake/)
- [PKI Chain](https://systemslibrarian.github.io/crypto-lab-pki-chain/)
- [Web of Trust](https://systemslibrarian.github.io/crypto-lab-web-of-trust/)
- [ECDSA Forge](https://systemslibrarian.github.io/crypto-lab-ecdsa-forge/)

<!-- END GENERATED RELATED DEMOS -->

The page and these two lists share `src/reading.json` and `src/related.json`. Run `npm run reading:write` after editing either; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
