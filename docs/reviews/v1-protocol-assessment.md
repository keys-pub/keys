# Keys.pub Protocol 1 assessment

December 2026. This is a design and code review of the [Protocol 1 paper](https://keys-pub-preview.gabrielh-612.workers.dev/v1/), the [original specifications](https://keys.pub/docs/specs/keys.html), and the Go repository at [revision `58c0215`](https://github.com/keys-pub/keys/tree/58c0215c689d4a9b97d370092fc34667ae8432c8). The preview HTML was compared byte for byte with the source in the website repository. This review is based on documents and selected code paths, with small local reproductions. It is not a full audit of the server, dependencies, deployed clients, operating system storage or cryptographic implementations.

## Overall assessment

Protocol 1 has a particularly good starting point. A `kex` identifier contains the 32-byte Ed25519 public key. A recipient can verify a signature offline without a directory. The same public key can be converted to X25519 for encryption, and a single signed chain records changes to public claims. The chain verifier checks signatures, sequence numbers and the SHA-256 link to the preceding signed record. The Go JSON reader also checks that parsed fields reproduce the exact signed serialization. Those checks matter.

The main weakness is the gap between **valid signed history** and **current, person-authorized history**. A server or intermediary can withhold later entries, including revocations. The key owner can sign different entries at the same sequence, producing valid forks. The protocol has no independent way to decide which fork expresses the owner's intention after that owner key is compromised. The single secret also serves signing, identity control and, after conversion, decryption. It cannot be replaced while retaining the same self-contained ID. Saltpack files remain decryptable with a retained long-term key, so the live Noise channel's possible forward secrecy does not protect saved files.

Several concrete implementation and specification inconsistencies appear below. None of the checks performed here proves an Ed25519 signature forgery, a SHA-256 collision or a break of X25519, Noise or Saltpack.

### Can an outsider break it?

**I did not find a way for an outsider who lacks the private key to forge a sigchain entry, make a signed document appear to come from that key, or establish a complete valid public account claim for it.** The concrete claim mismatches described below require the owner to sign the outer chain entry, and the full account check still requires a response from the claimed site. They are validation and interoperability defects with potential to mislead callers that skip part of the check. They are not a demonstrated takeover of an honest key.

An attacker who controls **delivery or the directory** can abuse the freshness gap by hiding a withdrawal or supplying a plausible old prefix. An attacker who controls **a proof resource** can make an unbounded fetch consume memory. An attacker who **steals the owner's secret** can sign as that identity and read saved ciphertext for its converted encryption key. The last case is the expected consequence of the deliberately chosen single-key design. It is severe after compromise, but it is not evidence that the key can be derived from its public ID.

This review cannot rule out a vulnerability in unexamined server code, clients, dependencies or cryptographic libraries. The conclusion from the evidence here is **a useful, limited protocol with real availability and trust-state weaknesses, not a demonstrated wholesale cryptographic break**.

## Findings at a glance

| ID | Severity | Finding | Evidence class |
| --- | --- | --- | --- |
| V1-01 | High | A valid chain prefix gives no proof of the latest state | Protocol design |
| V1-02 | High impact if compromised | The intentional single secret controls identity, signing and durable decryption | Protocol design |
| V1-03 | High | Conflicting signed histories have no safe automatic resolution | Protocol design |
| V1-04 | High | No specified protocol migration or cryptographic recovery path | Protocol design |
| V1-05 | Medium | Signed site proof omits URL and sequence | Reproduced behavior |
| V1-06 | Medium | User claim reader accepts a mismatched inner sequence | Reproduced behavior |
| V1-07 | Medium | GitHub proof reader chooses the first file from a map | Code inspection |
| V1-08 | Medium | Site identity is a mutable name, not an immutable account identifier | Code inspection |
| V1-09 | Medium | Published statement field order conflicts with the Go writer | Documentation against code |
| V1-10 | Medium | Streaming signatures use a different Saltpack version from the guide | Documentation against code |
| V1-11 | Medium | Signed HTTP requests depend on an external, atomic nonce check | Code and API design |
| V1-12 | Design limit | Offline file delivery and live channels have different secrecy guarantees | Protocol design |
| V1-13 | Design limit | No native multi-device, group, hardware or trust-web semantics | Scope assessment |
| V1-14 | Medium | Remote proof fetch has no response-size bound and accepts redirects as success | Code inspection |

Severity reflects the impact **if an application relies on the affected behavior**. It is not a claim that every deployment exposes that behavior or that every limitation was a mistake in the original scope.

## V1-01. A verified prefix can still be stale

The [chain verifier](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/sigchain.go#L235-L283) verifies each entry against the one before it. It cannot infer whether a later entry exists. A directory can return entry 1 while withholding entry 2 that revoked it. Bob can also receive a saved proof from a third party after the site removes it. Every signature he sees can be valid.

This is especially significant for account ownership, key loss and revocation. The [public API](https://keys.pub/docs/webapi/user.html) explicitly cautions against trusting search results alone. Directly checking the site improves the account claim, while a site check still cannot prove that the sigchain copy is complete. Persisting the highest observed sequence and head detects a later rollback to an older prefix on the same device. It does not establish freshness on first contact, after a lost local state, or for a recipient who never sees the new entry.

**Recommendation.** Treat a chain as a verifiable history *prefix*. Show the last personally compared checkpoint, the newest observed checkpoint and the time of the last independent site observation separately. For high-consequence changes, compare current state with the owner through an independent channel. Do not turn a directory result or a timestamp supplied by the signer into a freshness guarantee.

## V1-02. The one-key identity creates one large compromise domain

The [key format](https://keys.pub/docs/specs/keys.html) makes the Ed25519 public key the `kex` ID. The [private-key conversion](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/edx25519.go#L64-L71) derives an X25519 key from the same private material. The `kex` owner can sign new chain entries, documents, public site proofs and HTTP requests. A recipient of encrypted files may retain the corresponding decryption secret for years.

Loss of that one secret therefore affects several independent uses. Rotation to an unrelated Ed25519 key changes the ID. A purported successor link signed only with a compromised key cannot reliably distinguish its owner from the attacker. Revoking a claim leaves the old private key usable. The format has no separate offline root, per-device authority or recovery signer that can evict a compromised root.

Ed25519-to-X25519 conversion itself is a deliberate supported construction here. This finding concerns shared custody and lifecycle, and does not assert that public conversion reveals the private key.

**Recommendation.** For a successor protocol, preserve the simple one-key starting experience, then let an owner authorize separate signing, encryption and device keys. Specify what a device can do and how the owner removes it. Treat compromise of the owner secret as a new-identity event unless independent recovery authority was established beforehand.

## V1-03. A single signer can fork its history

The first chain entry has sequence 1 and no predecessor. Later entries sign the previous signed statement's SHA-256 digest. [`Sigchain.Add`](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/sigchain.go#L94-L111) checks a local copy, while the [publication API](https://keys.pub/docs/webapi/sigchain.html) assigns a position and returns 409 when it is occupied. These rules prevent an accidental second entry at one server position. They do not make it cryptographically impossible for two devices holding the same private key to sign different entries against the same predecessor. They also cannot prove which valid branch the owner intended after key exposure.

A server can select a branch for its clients, and disconnected peers can keep different branches. Detecting the difference requires exchanging heads or full statements. The published signer time `ts` is not a trusted clock or a tie breaker.

**Recommendation.** Define an explicit fork state. Preserve both conflicting signed branches as evidence, freeze trust decisions that depend on the disputed changes, and require independent owner verification or a fresh identity. Device-specific signing and a single-writer rule can reduce accidental forks. An automatic ordering rule alone cannot identify the legitimate signer after compromise.

## V1-04. The sigchain has no format version or independent migration path

The [statement layout](https://keys.pub/docs/specs/sigchain.html#format) has ordered JSON fields but no mandatory protocol or profile identifier. The fixed `[9:97]` extraction assumes the current first field and 88-character padded Base64 signature. Adding a different signature algorithm, key length, key type or serialization requires a new acceptance rule. The parser has a [TODO for other signing key types](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/statement.go#L51-L55).

The `kex` identifier itself fixes Ed25519 public bytes. Replacing a weakened signature or hash cannot preserve the exact same self-contained identifier. An old-key signature on a new identity only helps while the old algorithm and old key are still trusted. Saltpack has its own wire versions, which do not version the sigchain.

**Recommendation.** Use an explicit protocol family and versioned binary envelope before signing. Pin full public keys and complete accepted histories. Permit an independently checked replacement identity and a local policy that can reject an affected format offline. Publish migration rules before a crisis. Algorithm agility is more than a list of algorithm identifiers because the way a replacement gains trust is part of the protocol.

## V1-05. The signed site proof is reusable across a claim's locations

The [short proof writer](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/user/user.go#L46-L65) signs the key ID, name and service. It omits `u` and `sq`. The separate outer chain entry includes both. [`User.Verify`](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/user/user.go#L247-L291) compares the three fields in the proof and does not compare the URL or sequence.

A local reproduction generated one HTTPS proof for `example.org`. The same armored text passed `User.Verify` for both `/keyspub.txt` at sequence 1 and `/.well-known/keyspub.txt` at sequence 2. This was a deliberate convenience when the posting URL was not yet known. It weakens the proof as a standalone record of a specific publication.

This does **not** let an observer create a fresh chain entry. Verification of the complete claim still needs the owner-signed outer statement and a resource served by the claimed account or host. The risk arises when a caller treats `User.Verify` alone as proof of that URL or publication time, or presents an old cached proof as fresh evidence.

**Recommendation.** Verify the chain entry and site response as one operation. A new protocol should bind the exact resource and an explicit claim nonce or statement reference into the site proof after the location is chosen.

## V1-06. The user reader accepts a sequence mismatch

[`user.NewSigchainStatement`](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/user/user.go#L200-L229) checks that the embedded `sq` equals the new outer `seq`. That check is absent from the generic chain verifier and [`user.FindInSigchain`](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/user/user.go#L295-L311). A local reproduction constructed a valid owner-signed first `user` entry at outer sequence 1 with embedded `sq=2`. The chain accepted it and `FindInSigchain` returned an active user with sequence 2.

This is an invariant mismatch, not a signature forgery. The signer created both pieces. The [server index path](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/users/users.go#L91-L114) does check that the embedded key ID equals the chain key ID. That separate check limits a different key-confusion case. It does not enforce equality of the sequence numbers shown here.

**Recommendation.** Enforce `user.KID == statement.KID` and `user.Seq == statement.Seq` at every trust boundary that interprets a `user` statement. Validate those relationships during chain replay, not only in the writer.

## V1-07. GitHub verification depends on map iteration

The [GitHub reader](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/user/services/github.go#L36-L55) decodes Gist files into a Go map, checks the first file reached by a `range`, and returns immediately. Go does not define a stable iteration order for maps. A Gist with a signed proof in one file and other content in another can therefore fail depending on which file is selected. The reader also does not reject a truncated file before examining its `content`.

This is primarily a false-negative and interoperability problem. The code still verifies any proof it accepts. It becomes more consequential if a client displays a failure as evidence that a person has revoked a key.

**Recommendation.** Require one named proof file, or deterministically inspect every bounded file and accept only one unambiguous valid match. Treat missing, truncated and conflicting content distinctly.

## V1-08. GitHub and similar claims bind mutable names

The [GitHub validator](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/user/validate/github.go#L22-L75) uses a login in the signed claim and Gist URL. The [response reader](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/user/services/github.go#L36-L55) checks the normalized owner login. It parses `owner.id` but does not compare it with any signed account ID. Renames, account closure and provider policy changes can alter what the same handle denotes.

This does not show that a new owner of a recycled handle can forge an old Gist claim. The signed chain also fixes the specific Gist URL, and the service controls which account owns it. The narrower issue is that the signed identity assertion is about a display name whose lifetime is controlled by another service.

**Recommendation.** Bind stable provider account identifiers when available, plus the human-readable name and exact resource ID. Recheck both the provider account and the post at use time. Show historical names as historical evidence.

## V1-09. Statement examples disagree about field order

The [published sigchain format](https://keys.pub/docs/specs/sigchain.html#format) shows a sample statement with `kid` before `data`. The [Go writer](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/statement.go#L170-L202) places `data` before `kid` when data exists. The example of the bytes to be signed follows the writer's order. Because signatures cover exact JSON bytes, the order is a wire-format requirement.

The [Go reader](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/statement.go#L205-L248) reconstructs signed bytes using the hard-coded signature slice, parses JSON to locate `kid`, serializes the parsed fields again, compares the serialization byte for byte and verifies the signature. The comparison rejects reordering and alternate encodings. The parser nevertheless handles untrusted JSON before signature verification. A generic JSON object called “canonical” is insufficient guidance for an independent implementation.

**Recommendation.** Publish exact bytes and test vectors for every supported record shape, including optional fields, revocations, escaping and rejection cases. State the field order and rejection behavior normatively. A successor format can place key ID, version and lengths in a bounded header so the payload remains opaque until its signature is checked.

## V1-10. The signing guide and streaming code choose different Saltpack versions

The [signing guide](https://keys.pub/docs/cli/sign.html) says Saltpack version 2 signing is the output format. The [in-memory Go functions](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/saltpack/sign.go#L15-L46) choose version 2. The [streaming writer](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/saltpack/sign.go#L117-L127), used by the file path, explicitly chooses version 1. The [reader accepts both major versions](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/saltpack/saltpack.go#L43-L50).

This is a documented-output and interoperability mismatch. It is not evidence that the generated files are unsigned or that the reader accepts an invalid signature.

**Recommendation.** Determine the intended file format, add a file-level regression test that reads the packet version, and align the guide and writer. Keep Saltpack version numbers distinct from Keys.pub protocol numbers.

## V1-11. HTTP replay protection is a required server state

The [signed HTTP request specification](https://keys.pub/docs/webapi/auth.html) includes a timestamp and a nonce. The [Go verifier](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/http/auth.go#L109-L190) rejects requests more than 30 minutes from its clock and calls an injected `NonceCheck`. It rejects a missing callback. The security property depends on the actual callback checking and recording a nonce atomically for the full intended window, including across all server instances that can accept the request.

This review did not establish how the deployed server stores nonces. The library signature check by itself cannot prevent replay within the time window. The [documentation](https://keys.pub/docs/webapi/auth.html) describes retaining nonces for up to an hour, while `http/auth.go` includes only commented example storage code.

**Recommendation.** Specify nonce uniqueness scope, persistence, expiration, atomicity and failure behavior. Test simultaneous duplicate requests across instances. Verify the body hash against the exact received bytes at the application boundary.

## V1-12. Saved files and live sessions have different secrecy properties

The [Saltpack encryption integration](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/saltpack/encrypt.go#L15-L35) supports a portable ciphertext for a long-term recipient key. That makes offline delivery and later reopening useful. Anyone who later obtains the matching private key and an old ciphertext can attempt to decrypt it. Removing a recipient from future sends cannot revoke copies already sent.

The separate [Noise KK handshake](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/noise/noise.go#L40-L76) uses temporary handshake material for a live channel. It can offer different secrecy properties after a completed exchange and proper erasure. The [Wormhole description](https://keys.pub/docs/specs/wormhole.html) is preliminary and depends on both peers being available and able to establish a direct connection. It is not an offline message queue or a group ratchet.

**Recommendation.** Name the guarantee by mode and by compromise time. For asynchronous forward secrecy, use a reviewed prekey and ratchet design or a group key schedule with explicit offline delivery. Keep a separate durable archive mode for files intended to reopen years later. Avoid claiming that a live Noise session protects separately stored Saltpack files.

## V1-13. The core format does not define device or trust-web authority

The single `kex` identity can be copied to another device, but that copies its full authority. A user can also create different keys for different devices, but the base sigchain has no signed role, device admission, per-device revocation or recovery semantics. The core format likewise has no endorsements by one identity of another identity with scope, expiry and revocation. A signed public account claim is evidence about an external account, not a certification that one person personally trusts another.

Saltpack can encrypt one file for multiple recipients. That does not create a continuing group with ordered membership, removal, replay control and forward secrecy. These are missing features rather than defects in the original small protocol.

**Recommendation.** Make owner-authorized device keys and explicit introductions optional layers above a one-key identity. Give a device a distinct key and bounded authority. Treat every device as a separate group leaf. Specify how devices are removed, how a lost device affects old and future messages, how a new device joins, and what evidence contacts compare. Keep local personal trust distinct from public site claims and signed third-party introductions.

## V1-14. Remote proof fetching lacks a body limit

The default [HTTP client](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/http/client.go#L35-L56) has a 30-second overall timeout and intentionally declines ordinary redirects. Its [response reader](https://github.com/keys-pub/keys/blob/58c0215c689d4a9b97d370092fc34667ae8432c8/http/client.go#L67-L119) calls `ioutil.ReadAll` without a maximum byte count. A proof resource controlled by another party can cause excessive memory use before the user-proof parser sees the content. The status test divides the numeric HTTP status by 200 and accepts a quotient of 1, which includes every 300–399 response. A redirect body containing a proof can be treated as a successful response from the original URL despite the redirect not being followed.

This is a fetcher availability and status-handling defect. A 3xx response originates at the requested site, so accepting its signed content is not automatically an ownership forgery. The status should still be reported accurately.

**Recommendation.** Bound the response during reading, close it promptly, require an allowed 2xx status, and expose redirects as a separate observation. Apply limits to decompressed bytes and to the proof extracted from the body.

## What the paper gets right, and two wording changes

The [V1 paper](https://keys-pub-preview.gabrielh-612.workers.dev/v1/) correctly distinguishes a signature from personal identity, a saved proof from a live site observation, a deleted post from a signed revocation, and Saltpack files from the live Noise channel. Its worked example was generated offline with public test material. The original Go library verified the proof, both chain entries and the withdrawal. The paper also calls out the statement field-order mismatch and the signing-version mismatch.

Two descriptions deserve sharper wording.

1. The paper says the public post and the chain entry “describe the same key, name and service.” That is true, but it should say directly that the post does **not** sign the URL or sequence. The verifier checks those through the separate chain entry and its resource fetch.
2. The paper says the Go reader locates the key before verifying. It should distinguish parsing the untrusted JSON from *trusting* that key. Its byte-for-byte serialization comparison prevents alternate parsed meanings from being silently accepted. The remaining concern is pre-authentication parsing and brittleness of the format.

## How to reproduce the local checks

The checks below were run against Go revision `58c0215`. They use a published test seed, the reserved domain `example.org` and no external account. The small local probe created a signed `https` proof, then verified it against both allowed URLs at different claimed sequence numbers. It also signed one chain entry at outer sequence 1 whose payload declared `sq=2`. `Sigchain.Add` and `user.FindInSigchain` accepted that entry.

```text
proof verifies with /keyspub.txt and sq=1          true
proof verifies with /.well-known/keyspub.txt and sq=2 true
chain seq=1, embedded sq=2, accepted=true
```

These are API invariants and integration tests. They do not exercise a live GitHub or HTTPS site. The GitHub map selection, field ordering, packet versions, HTTP status and nonce dependency were established from pinned source code. Focused `go test` runs passed for `user`, `user/validate`, `noise`, `saltpack` and `http`. The full original-revision suite failed in tests that call live third-party or keys.pub endpoints, plus a time-dependent API fixture. Those failures were not used as evidence of a cryptographic defect. The remaining findings are protocol reasoning under the stated trust and delivery model. No fuzzing, formal proof, side-channel work or full dependency audit was performed.

## Priority for a successor design

1. Define the owner, authorized device keys, recovery authority and one-key starting state together. Decide what a lost or exposed owner key means before adding device workflows.
2. Specify freshness, rollback detection and fork presentation for contacts. Avoid implying that a valid signed prefix is the complete current history.
3. Version the signed envelope and specify independent migration to a new identity when an old algorithm or owner key can no longer authenticate a replacement.
4. Give direct messages, groups and durable archives explicit and separate compromise guarantees.
5. Make account proofs bind exact site resources and stable provider account identifiers where possible. Validate every relationship between outer and inner signed claims while reading. Bound network responses.
6. Publish exact vectors, rejection cases and required server behavior for signing, nonce storage and account verification.

The strongest part of Protocol 1 is its understandable first exchange. A better successor can keep that experience while adding authority and lifecycle rules only when the user adds a device, group, recovery method or trust introduction.
