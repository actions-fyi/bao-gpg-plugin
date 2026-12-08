# Security Review — bao-gpg-plugin

Date: 2026-12-08
Scope: `main.go`, `gpg/*.go`, `go.mod`/`go.sum`, `.github/` CI configuration.
Method: manual audit against Go backend security best practices, with suspected library
behaviors verified against the pinned `github.com/ProtonMail/go-crypto v1.5.2` source
(module cache). Language: Go 1.27. Framework: OpenBao plugin SDK v2.7.1.

## Executive summary

The plugin is small, has no shell/exec or SQL sinks, uses a vetted OpenPGP library, keeps
private keys seal-wrapped, and never logs key material. No critical findings. However,
the audit found **3 High** issues, all in the signature-verification and input-parsing
paths:

1. `show-session-key` documents a signature requirement via `signer_key` but **never
   verifies any signature**, silently returning session keys (full message decryption
   capability) for unsigned messages.
2. `decrypt`'s `signer_key` check accepts a signature made by the **stored key itself**
   instead of the claimed signer — a scope bug that defeats the authentication purpose of
   the parameter, exploitable via the plugin's own `sign` endpoint.
3. Crafted inputs (`key`, `signer_key`) containing a well-formed armor block with zero key
   packets cause an **index-out-of-range panic** at `el[0]` in three code paths, crashing
   the plugin process (DoS of the whole mount).

Plus 3 Medium (nil-pointer panic in `show-session-key`, unbounded `key_bits` CPU DoS,
weak signature-hash acceptance) and 4 Low findings.

---

## HIGH

### H-1: `show-session-key` never enforces the documented `signer_key` signature check

- Rule ID: GO-AUTH-001 (missing authentication check)
- Severity: High
- Location: `gpg/path_show_session_key.go`, `pathShowSessionKeyWrite` (lines 51–124);
  field doc at lines 36–39; API doc `docs/http-api.md` line 410.
- Evidence: the `signer_key` is only parsed and appended to the keyring (lines 74–81):

  ```go
  signerKey := data.Get("signer_key").(string)
  if signerKey != "" {
      el, err := openpgp.ReadArmoredKeyRing(strings.NewReader(signerKey))
      ...
      keyring = append(keyring, el[0])
  }
  ```

  The function then walks packets and returns the session key without any signature
  verification. Compare `gpg/path_decrypt.go` lines 108–110, which does check:

  ```go
  if signerKey != "" && (!md.IsSigned || md.SignedBy == nil || md.SignatureError != nil) {
      return logical.ErrorResponse("Signature is invalid or not present: %s", md.SignatureError), nil
  }
  ```

  `docs/http-api.md` line 410 promises: "If present, the ciphertext must be signed and the
  signature valid otherwise the decryption fail." The test suite confirms the gap: the
  decrypt tests assert failure for "Message is not signed" (`gpg/path_decrypt_test.go`
  line 131), while `TestGPG_ShowSessionKeyError` has no such case.
- Impact: a caller that passes `signer_key` to pin message authenticity receives session
  keys — enough to decrypt the message offline — for unsigned or forged-signature
  ciphertexts. The documented security control silently does not exist.
- Fix: when `signer_key` is present, verify the signature before returning the session key.
  Because signature verification requires reading the signed body, use
  `openpgp.ReadMessage` over the ciphertext with the combined keyring, consume
  `md.UnverifiedBody` to EOF, then require `md.IsSigned && md.SignedBy != nil &&
  md.SignatureError == nil` **and** that the signer is the `signer_key` entity (see H-2);
  only then extract the session key with the existing packet walk. Alternatively reject
  the request if `signer_key` is given and verification is not possible, but do not accept
  and ignore it.
- Mitigation: until fixed, policies should not rely on `signer_key` on
  `gpg/show-session-key/*`; treat that endpoint as equivalent to `decrypt` in policies.
- False positive notes: none — the check is absent from the code path; this is confirmed.

### H-2: `decrypt`'s `signer_key` check accepts signatures from the wrong key

- Rule ID: GO-AUTH-001 (authentication scope bypass)
- Severity: High
- Location: `gpg/path_decrypt.go`, `pathDecryptWrite`, lines 72–79 (keyring append) and
  lines 108–110 (check).
- Evidence: the check only asks whether *some* key in the keyring signed the message:

  ```go
  keyring = append(keyring, el[0])   // signer_key entity added to keyring
  ...
  if signerKey != "" && (!md.IsSigned || md.SignedBy == nil || md.SignatureError != nil) {
  ```

  `md.SignedBy` is populated from a signature by **any** entity in the keyring — which
  includes the stored key itself (added at line 66–70 from `openpgp.ReadKeyRing`). Nothing
  binds `md.SignedBy` to the supplied `signer_key`. The plugin's own `gpg/sign/<name>`
  endpoint signs arbitrary input with the stored key, so an attacker who can call `sign`
  can construct a ciphertext that is validly signed by the stored key, then have a service
  that calls `decrypt` with `signer_key` set to a trusted third party accept it as
  authentic from that party.
- Impact: the authenticity guarantee of `signer_key` ("the ciphertext must be signed and
  the signature valid" by the stated signer) is not enforced; a caller can be tricked into
  trusting plaintext as coming from the pinned signer when it was signed by the stored key.
- Fix: bind the verification to the signer entity. After `ReadMessage` and reading
  `md.UnverifiedBody` to EOF, additionally require that the signing key belongs to the
  `signer_key` entity, e.g. keep `signerEntity := el[0]` and check
  `md.SignedBy.Entity == signerEntity` (pointer identity holds because the same entity is
  appended to the keyring), or compare `md.SignedByFingerprint` against the signer
  entity's primary key fingerprint and its signing subkeys.
- Mitigation: policies that expose `gpg/sign/<name>` should not also expose
  `gpg/decrypt/<name>` to the same untrusted callers when `signer_key` is relied on.
- False positive notes: the behavior is by construction of `openpgp.ReadMessage`; verify
  with a regression test: a message signed by the stored key and decrypted with a
  different `signer_key` must fail.

### H-3: Panic (DoS) on crafted `key` / `signer_key` input — `el[0]` on empty keyring

- Rule ID: GO-PATH-001 / input validation (unbounded parsing → crash)
- Severity: High (availability; crashes the plugin process for all clients of the mount)
- Location:
  - `gpg/path_keys.go` line 229 (`serializePrivateWithoutSigning(&buf, el[0])`) via the
    `key` field of `keys/<name>` with `generate=false`
  - `gpg/path_decrypt.go` line 78 (`keyring = append(keyring, el[0])`) via `signer_key`
  - `gpg/path_show_session_key.go` line 80 (same pattern) via `signer_key`
- Evidence: `openpgp.ReadArmoredKeyRing` → `ReadKeyRing` (go-crypto v1.5.2 `keys.go`
  lines 413–447) returns `(nil, nil)` — an empty list with a nil error — when the armor
  block is well-formed but contains zero key packets: the `io.EOF` path at lines 430–433
  sets `err = nil`, and the guard at lines 443–445 only sets `err` from
  `lastUnsupportedError`, which stays `nil` when no packets were seen. All three call
  sites then index `el[0]` without checking `len(el)`, causing an index-out-of-range
  panic. An attacker needs only `update` on the corresponding path and an armor block
  like `-----BEGIN PGP PUBLIC KEY BLOCK-----` with an empty body and valid CRC (trivially
  produced with `gpg --enarmor` on empty input).
- Impact: remote authenticated crash of the plugin; a request loop causes a persistent
  outage of GPG operations (release signing/verification pipelines stall).
- Fix: after every `ReadArmoredKeyRing`/`ReadKeyRing` call, check `len(el) == 0` and return
  `logical.ErrorResponse(...)`. Also guard `b.entity` (`gpg/path_keys.go` line 111) against
  an empty list for storage-corruption resilience.
- Mitigation: none needed once fixed; OpenBao restarts crashed plugins but the crash loop
  is the attack.
- False positive notes: confirmed against the pinned library source; a regression test
  with an empty armor block should be added.

---

## MEDIUM

### M-1: Nil-pointer panic in `show-session-key` session-key decryption loop

- Rule ID: GO-CONC-001 / input validation (nil dereference)
- Severity: Medium
- Location: `gpg/path_show_session_key.go` lines 106–121.
- Evidence:

  ```go
  keys := keyring.KeysById(encryptedKey.KeyId)
  for _, key := range keys {
      encryptedKey.Decrypt(key.PrivateKey, nil)
  ```

  `EntityList.KeysById` (go-crypto `keys.go` lines 334–348) returns entries regardless of
  whether a private key exists; the attacker-controlled `signer_key` entity (public-only,
  appended at line 80) is part of the keyring. `EncryptedKey.Decrypt`
  (`packet/encrypted_key.go` line 163) immediately dereferences `priv.KeyId`, so a
  ciphertext whose PKESK KeyId matches the signer's key ID (the attacker chooses both the
  ciphertext and knows the `signer_key` in use) reaches `Decrypt(nil, nil)` → panic. The
  `Decrypt` error return is also discarded.
- Impact: remote authenticated crash of the plugin (same availability impact class as
  H-3, narrower trigger).
- Fix: skip entries without private material and check the error:

  ```go
  for _, key := range keys {
      if key.PrivateKey == nil {
          continue
      }
      if err := encryptedKey.Decrypt(key.PrivateKey, nil); err != nil {
          continue
      }
      ...
  }
  ```

- False positive notes: reachable only when `signer_key` (or a stored key with public-only
  subkeys) is used; confirm with a test supplying `signer_key` plus a ciphertext addressed
  to that key's ID.

### M-2: Unbounded `key_bits` allows CPU/memory exhaustion via RSA key generation

- Rule ID: GO-DEPLOY-001 (resource exhaustion / DoS)
- Severity: Medium
- Location: `gpg/path_keys.go` lines 205–220 (lower bound only).
- Evidence: only `keyBits < 2048` is rejected (line 207); `key_bits` up to the 64-bit int
  range is passed to `packet.Config{RSABits: keyBits}`. `openpgp.NewEntity` then generates
  two primes of `keyBits/2` bits — e.g. `key_bits=1000000` spins the plugin's CPU for an
  effectively unbounded time and allocates heavily. Any client with `update` on
  `gpg/keys/<name>` can wedge the plugin goroutine and starve other requests.
- Impact: authenticated denial of service against the GPG mount (and CPU contention on the
  host).
- Fix: add a justified upper bound alongside the lower bound, e.g. reject outside
  `2048 <= keyBits <= 16384` (or match your operational maximum), returning
  `logical.ErrorResponse`.
- False positive notes: none.

### M-3: Weak signature hashes (MD5/SHA-1) accepted by the verify paths

- Rule ID: GO-CRYPTO-001 (weak cryptography acceptance)
- Severity: Medium
- Location: `gpg/path_sign_verify.go` lines 237–241 (`CheckDetachedSignature` /
  `CheckArmoredDetachedSignature` with `nil` config) and line 288
  (`block.VerifySignature(keyring, nil)` in `verifyClearSigned`).
- Evidence: the plugin pins go-crypto **v1** APIs. In v1, `Config.RejectHashAlgorithm`
  (which rejects MD5/RIPEMD160 by default — `packet/config.go` lines 22–25) is only
  invoked from `openpgp/v2/read.go` line 752; the v1 verification path
  (`read.go` `verifyDetachedSignature`, `checkMessageSignatureDetails`) never rejects weak
  hashes, and `PrepareVerify` only requires the hash to be linked in. Additionally,
  `clearsign` accepts `Hash: MD5`/`SHA1` headers
  (`openpgp/clearsign/clearsign.go` line 53). The sign side is fine (allowlist
  sha2-224/256/384/512), but the verify side will report `valid: true` for signatures over
  chosen content using MD5 or SHA-1, for which collision attacks are practical, and will
  disagree with modern GnuPG (which rejects such signatures).
- Impact: signature verification can be fooled by collision-based forgeries where MD5/SHA-1
  signatures are accepted; consumers trusting this endpoint's `valid` field get a weaker
  guarantee than GnuPG provides.
- Fix: use `openpgp.CheckDetachedSignatureAndHash` (v1 `read.go` line 482) with
  `expectedHashes = []crypto.Hash{crypto.SHA224, crypto.SHA256, crypto.SHA384, crypto.SHA512}`
  for the base64/ascii-armor paths; for `clearsign`, reject documents whose `block.HashHeader`
  is not in that allowlist before `VerifySignature`; for `decrypt` (H-2 fix), check
  `md.Signature.Hash` against the same allowlist.
- False positive notes: exploitation requires a chosen-prefix collision against the pinned
  signer; severity is driven by the trust placed in the `verify` endpoint.

---

## LOW

### L-1: Identity fields not validated before key generation (library enforces, error leaks as 500)

- Rule ID: GO-CONFIG-001 (input validation)
- Severity: Low
- Location: `gpg/path_keys.go` lines 40–51 (descriptions promise `"()<>\x00"` rejection) and
  `pathKeyCreate` line 213.
- Evidence: `real_name`, `email`, `comment` are passed straight to `openpgp.NewEntity`.
  The library does reject invalid characters (`packet.NewUserId` returns nil → error), so
  this is not exploitable, but the failure surfaces as an internal error
  (`return nil, err`) rather than a 400, and the promised validation exists only
  implicitly downstream.
- Fix: validate the three fields in `pathKeyCreate` (reject any of `"()<>\x00"`) and return
  `logical.ErrorResponse(...)`.

### L-2: Error handling bugs in `export` (swallowed write error, wrong error returned)

- Rule ID: correctness with security relevance (failed export could be misread as success)
- Severity: Low
- Location: `gpg/path_export.go` lines 50–52.
- Evidence:

  ```go
  w.Write(entry.SerializedKey)        // error ignored
  if w.Close() != nil {
      return nil, err                 // err is nil here (from armor.Encode)
  }
  ```

  On `Close` failure the function returns `(nil, nil)`.
- Fix: check `w.Write`'s error and return the `Close` error itself.

### L-3: No `govulncheck` visible in CI

- Rule ID: GO-DEPLOY-001 (dependency hygiene)
- Severity: Low
- Location: `.github/workflows/go.yml` (delegates to
  `actions-fyi/shared-workflows/_go.yml@v5.6.0`, whose described job list — "go mod
  verify, go mod tidy -diff, gofmt, go vet, go build, go test and golangci-lint" — does
  not include it).
- Fix: add a `govulncheck` step/job (or confirm the shared workflow runs one). Positive
  notes: module checksums are enforced (no `GOSUMDB`/`GOINSECURE` anywhere), actions are
  pinned via `actions.lock` and linted with zizmor, CodeQL is enabled.

### L-4: `TestBackend_InvalidCharIdentity` asserts nothing on the expected-failure path

- Rule ID: test quality (weakens H-3/L-1 regression protection)
- Severity: Low
- Location: `gpg/backend_test.go` lines 92–107 (`testAccStepCreateKey` with
  `expectFail=true` performs no assertions).
- Fix: on `expectFail`, assert that the request returned an error or an error response.

---

## Informational (no action required)

- Test fixtures embed private keys (`path_*_test.go`); these are obviously test-only keys
  and are fine.
- `logical.ErrorResponse("Signature is invalid or not present: %s", md.SignatureError)`
  (`gpg/path_decrypt.go` line 109) prints `%!s(<nil>)` when the message is unsigned;
  cosmetic.
- Request-size limits rely on OpenBao core (`max_request_size`); the plugin itself does not
  cap `input`/`ciphertext` sizes. Acceptable given core enforcement — noted for defense in
  depth.
- `keys/<name>/config` (`gpg/path_config.go`) accepts writes but configures nothing; dead
  endpoint, harmless — consider removing.

## Suggested remediation order

1. H-1 + H-2 (signature verification semantics) — one shared helper for
   "verify signed by signer entity, hash allowlisted", used by `decrypt` and
   `show-session-key`.
2. H-3 + M-1 (panics) — empty-keyring and nil-private-key guards.
3. M-2, M-3, then the Low items.
