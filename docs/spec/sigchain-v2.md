# Keys sigchain v2

**Proposed normative profile.** The words MUST, SHOULD and MAY have their [BCP 14 meanings](https://www.rfc-editor.org/rfc/rfc8174). See the [design review](README.md) for rationale. This protocol covers public identity history only. It provides no confidentiality.

## 1. One statement, one frame

The transport supplies exactly one finite byte string `F` per statement. No newline, length prefix, compression, JSON wrapper or text armor is part of `F`. All ranges are zero-based and half-open. All integers are unsigned big-endian. Octets below are hexadecimal. `||` concatenates bytes.

```
             signed prefix P
  ┌───────────────────────────────────────────────┐
  │ key (32) │ 02 │ seq (8) │ prev (32) │ op │ arg │ signature (64)
  └───────────────────────────────────────────────┘
  0          32   33        41          73   74    len(F)-64
```

| Field | Rule |
| --- | --- |
| `key` | The 32 raw Ed25519 public key bytes of a Keys `kex` identifier. No textual prefix, checksum, key hash or X25519 conversion. |
| `version` | One byte `02`. The key width and version position are invariant in this family. |
| `seq` | 1 through 2⁶⁴−1, consecutive per key. Never wrap. |
| `prev` | 32 zero bytes for sequence 1. Otherwise [SHA-256](https://www.rfc-editor.org/rfc/rfc6234) of the **entire previous frame**, including its signature. |
| `op`, `arg` | One opcode byte and all remaining prefix bytes as its argument. Section 3 defines the exhaustive grammar. |
| `signature` | Raw 64-byte Ed25519 signature. No DER, Base64 or embedded placeholder. |

The minimum is 138 bytes. The envelope limit is 512 bytes, enforced while reading. The largest current legal frame is 391 bytes. Extra space in the limit does not permit extensions or padding.

Text IDs use [Keys Bech32](https://keys.pub/docs/specs/keys.html) with lowercase `kex`, original Bech32 checksum, 8-to-5 bit conversion of the raw key with zero padding, and no witness version. Require exact re-encoding, correct prefix and exactly 32 decoded bytes. `kbx` IDs cannot sign. Use raw bytes for equality after decoding. A type cannot be inferred from 32 arbitrary bytes. The v2 profile assigns the signing type.

## 2. Authentication boundary

Use pure [Ed25519](https://www.rfc-editor.org/rfc/rfc8032#section-5.1) with its standard deterministic signing procedure. No prehash or Ed25519ctx. Require canonical encodings of the public key and signature point R, both nonidentity members of the prime-order subgroup, canonical scalar S below the group order, and the uncofactored verification equation in [§5.1.7](https://www.rfc-editor.org/rfc/rfc8032#section-5.1.7). Use maintained libraries with the specified checks. Do not assume every library's defaults agree.

```
D = ASCII("keys.pub/sigchain") || 00
P = key || 02 || u64(seq) || prev || op || arg
F = P || Ed25519.Sign(secret, D || P)
```

The final zero in `D` is a single NUL byte. `D` is implicit, never transmitted. The signer MUST derive `key` from the signing secret, validate the intended transition, and sign only for a confirmed chain action. Never expose a raw signing interface for arbitrary messages under this key.

**Receive in this order** using one immutable snapshot throughout.

```
authenticate(F, expectedKey?):
    require 138 <= len(F) <= 512
    key = first 32 bytes of F
    require F[32] == 0x02 else UnsupportedVersion
    if expectedKey supplied: require key == expectedKey else WrongKey
    (P, sig) = split off last 64 bytes of F
    require StrictEd25519Verify(key, D || P, sig) else BadSignature
    return AuthenticatedBytes(key, P[33:], F)
```

Before success the receiver MUST limit work to transport framing, bounds, fixed prefix and trailer extraction, comparison and cryptographic checks. No sequence or opcode reads, body decoding, reserialization, claims in UI, proof requests or cache writes. An unknown version is an unauthenticated routing failure. Never switch decoders on failure.

For a known chain, `expectedKey` is mandatory and comes from the requested ID or stored pin. For an offline standalone frame it may be absent. Success then means only “signed by this key.” Neither a signature nor a matching directory hint establishes membership in a chain or ownership of a name. After success, decode only the returned bytes, enforce grammar and transitions, then check external evidence separately.

## 3. Operations and chain validation

| Opcode | Meaning | Exact argument |
| --- | --- | --- |
| `01` | Claim GitHub account | 16 raw Gist ID bytes followed by 1–39 bytes of lowercase ASCII login. Display the ID as 32 lowercase hex digits in byte order, including leading zeros. |
| `02` | Claim HTTPS site | ASCII hostname, 1–253 bytes subject to the rules below. |
| `03` | Revoke claim | Exactly 8 bytes, the sequence of the active claim. |
| `04` | Retire key | Empty. Terminal even if no claim is active. |

A login consists of `[a-z0-9]` groups separated by single hyphens. A hostname has at least two labels separated by single dots. Each label is 1–63 bytes of `[a-z0-9-]` with alphanumeric ends. The last label contains a letter. Exclude IP literals, trailing dots and `xn--` labels in this profile. No case folding or Unicode normalization in signed bytes. User input may be lowercased in ASCII before review and signing. Reject unknown operations, nonconforming strings, wrong sizes and leftover bytes. There is no timestamp, nonce, arbitrary URL, duplicate key ID, optional field or generic data operation.

A chain starts empty for one fixed key. Store `head = (0, zero32)`, `active = none`, `retired = false`. Apply each authenticated statement in order to staged state.

1. Require the same key, a nonretired chain and the exact checked successor of the head sequence. Require `prev == head.hash`. A missing predecessor, repeated position or gap fails. A maximum sequence has no successor.
2. For `01` or `02`, require no active claim and set `active` to this sequence and frame. One key has at most one active claim across services. External availability never changes this state.
3. For `03`, require an active claim and its exact sequence as target, then clear it. This excludes self, future, zero, duplicate and revoke-of-revoke targets. No earlier claim becomes active again.
4. For `04`, clear any claim and mark retired. Stop new use for signing, publication and encryption to that identity. Preserve old verification, decryption and history. Retirement is a policy signal to readers who see it. It cannot erase a secret or force other clients to comply.
5. Advance the head to `(seq, SHA-256(F))`. Keep the frame bytes. Commit only after verifying the complete requested update as in section 5. A failed update MUST leave the prior verified state intact and mark the latest check unsuccessful.

For example, after claim 1 and revoke 2, the post for 1 can remain online forever without making the claim active at head 2. A fresh claim at 3 requires a new post containing frame 3. Retirement at 4 makes any frame 5 invalid.

## 4. Account control

A chain claim means the signer asserted a link. A live proof means the service also presented that exact claim when checked. Neither establishes a legal identity or guarantees future control.

The proof is exactly ASCII `keys.pub/v2`, one space, then [RFC 4648 §5](https://www.rfc-editor.org/rfc/rfc4648#section-5) Base64url of the full active frame, unpadded. Permit one optional final LF or CRLF only. Compare the service text to the locally encoded value byte for byte after removing that optional ending. No substring search, HTML rendering, inner JSON, or decoding a second untrusted statement.

- **GitHub.** Create a public placeholder Gist to obtain its ID before signing. Retrieve the current [Gist API resource](https://docs.github.com/en/rest/gists/gists#get-a-gist) at `https://api.github.com/gists/{hexID}`. Require matching ID, `public == true`, `owner.login` lowercased in ASCII equal to the claimed login, and a complete `files["keyspub.txt"].content` matching the proof. Reject truncation at either level, duplicate JSON keys, missing required fields or ambiguous responses. Never follow a returned URL. Cap the decoded response at 1 MiB and proof text at 1 KiB.
- **HTTPS.** Fetch exactly `https://{hostname}/.well-known/keyspub.txt` on port 443. Require a matching body of at most 1 KiB. Use a client that [restricts outgoing destinations](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html). Resolve the absolute name, reject nonpublic and special-use addresses including mapped forms, and bind the connection to a checked address while validating TLS for the original hostname. Repeat on reconnect. Disable this check if routing cannot be enforced, and report the service as unavailable in that case.

Require authenticated HTTPS, fresh requests with cache revalidation, HTTP 200, no redirects, no cookies or credentials, and a 10-second deadline per fetch. Apply byte limits during reads. Fetch only for the selected, active, fully validated claim and match the exact requested service and normalized name. A signer can still supply hostile input. A search result must never trigger arbitrary background requests.

**Publishing.** Preview the permanent public fields. Sign and append the claim, then let the user copy the proof into the Gist or site. Until rechecked, show “Awaiting proof.” If posting fails, resume with the same frame or revoke. Removing the post stops live verification but leaves the claim on-chain. To unlink permanently append a revoke and remove the post. Replacing a claim requires revocation first.

**Reading.** On a missing or mismatched post, withhold the identity. On timeout, rate limit, transport error or ambiguous evidence show “Could not check.” Never silently substitute an old success. Bind evidence to the exact key, active frame hash and observed head. Discard results if any of these change while the check is running.

## 5. Proposed directory contract

These are new HTTPS routes. The existing [JSON service](https://keys.pub/docs/webapi/sigchain.html) cannot serve them unchanged. `K` is the canonical text ID. `N` is a positive decimal sequence with no leading zeros. All frame bodies use `application/octet-stream`, identity content encoding and one bounded frame. Reject redirects, incomplete bodies and unexpected status or media types.

| Request | Result |
| --- | --- |
| `GET /v2/sigchain/K/head` | 200 with the latest signed frame, or 404 if absent. Treat as an untrusted hint until verified. |
| `GET /v2/sigchain/K/N` | 200 with the stored frame at N, or 404. Check key and position against the path. |
| `PUT /v2/sigchain/K/N` | Atomically validate the frame against path and current state. Return 201 for append, 200 for byte-identical retry at the same position, 409 for conflicting history, 400 for malformed or invalid statements, 413 for oversized input. Never overwrite. |
| `GET /v2/users/{service}/{name}` | Exact lookup for `github` or `https` using the canonical name. 200 with a JSON array of candidate K strings, empty for no match. Limit to 16 KiB and 100 distinct results. No trust in completeness, order or uniqueness of ownership. |

Search results are hints. Require explicit choice among candidates. Never automatically replace a locally pinned key for a name. Distinct keys can publish claims for the same name. Discovery leaks lookup metadata to the directory and proof hosts.

On refresh, authenticate the advertised head for K and validate its syntax. Start from the last durable head and state, or from empty on first use. Reject a lower sequence, a different hash at the saved sequence, or any extension that fails to connect. A matching head requires no replay. Fetch missing positions through the advertised position in ascending order, using the advertised frame itself for the last. Validate each step. Require exact arrival at the advertised hash. A 404 with a saved head, missing middle frame, invalid suffix or unavailable server never clears a pin. A 404 without history proves no absence.

Cap a refresh at 1,024 new frames, four concurrent requests and 60 seconds. Larger histories require explicit bounded catch-up in staged batches under the same target hash. Do not label a partial result current. Persist frames, head, active claim, retirement and version together in one transaction conditional on the starting head. Retry a lost local race from the newer state. Conflicts block name-based use. Never choose the longer fork automatically. A malicious directory can omit a suffix, freeze a head or present split views to different readers.

Serialize signing per key on **one designated writer**. Refresh before signing and record the intended successor durably before releasing any bytes. Journal the signed frame before upload. On crash or uncertain response, recover the same intent and retry only that exact frame. Confirm publication by verified read-back including that frame. On conflict stop signing, retain both records and require investigation. Never rebase or sign a replacement automatically. Treat pending revocations and retirements as locally blocking immediately. Writer transfer requires the latest checkpoint, resolution of pending writes and disabling the old writer. A restored secret alone grants no assurance about the latest head.

## 6. Version lifecycle and legacy readers

- The version selects one complete profile. No algorithm negotiation, implicit defaults or fallback. Reserve `00` and `01`. Unknown versions and operations stop processing and require an upgrade. Never skip a frame, including when a server suggests trying a legacy route.
- Editorial clarifications may keep `02`. Changing accepted wire bytes, operation semantics, signature input or algorithms requires a new signed version and test vectors. Reserve the first 33 bytes for this family. A different key size needs distinct transport identification. A successor spec must define how to authenticate migration and preserve existing pins before enabling writes. v2 admits no mixed-version chains.
- Legacy imports use explicitly selected read-only routes or files. For a known canonical `kex` ID, cap a legacy statement at 16 KiB, check the exact `{".sig":"` prefix, 88 canonical padded Base64 characters and closing quote, then verify the original bytes with just those characters removed using the expected key. Only then decode, require matching key, reject duplicate fields and demand exact legacy serialization on round trip. Validate sequence, links and revocations using the [legacy rules](../../sigchain.go). Isolate any outer JSON framing. Never claim the legacy API wrapper was authenticated. Without an expected key, require one separately before decoding a standalone legacy statement.
- Keep legacy history, proofs and checkpoints separate. No transcoding, implicit trust transfer or cross-format predecessor. An owner explicitly starts a fresh v2 chain, possibly with the same key, and republishes proof. Preserve old pins, flag differing keys and persist the v2 choice independently of server responses. Revoke legacy links using a legacy writer and remove old posts where possible. A v2 revoke or retirement does not update legacy clients.

## 7. Interoperability checks

[The fixtures](conformance/vectors.json) use a public **test-only** seed `00` through `1f`. Never use it for real keys. All binary values are lowercase hex. The proof field is literal ASCII. For the first frame the prefix is 85 bytes, the signature input is 103 bytes including the 18-byte domain, and the frame is 149 bytes. Its SHA-256 starts `c75267e7`. The second frame embeds all 32 digest bytes. The GitHub fixture uses Gist ID `000102030405060708090a0b0c0d0e0f`. No live requests are involved.

Run from the repository root with `cargo test --locked --manifest-path docs/spec/conformance/Cargo.toml`. The [test-only Rust code](conformance/vectors.rs) reproduces the deterministic libsodium frames and checks the authentication boundary. It is not a shipping parser.

The fixture also includes an alternate root signature produced by Apple CryptoKit over the same input. Replacing the last 64 bytes with it passes signature verification but changes the frame hash. The second frame then fails the predecessor check. A verifier cannot infer how a valid signature was generated. Persist and resend identical bytes even when signing the same intent would appear safe.

Implementations must also exercise the following acceptance cases.

| Input or event | Required result |
| --- | --- |
| Truncated, oversized, changed key, unsupported version, altered body or trailer, wrong domain | No body decoder call or other side effect |
| Correctly signed but unknown operation, malformed login, invalid hostname or surplus retire bytes | Reject after authentication, before state changes |
| Correctly signed gap, wrong predecessor, second active claim, duplicate revoke, successor to retirement | Reject transition and preserve checkpoint |
| Signed old prefix after revoke, divergent saved head, partial refresh, conflicting concurrent PUT | Block identity use and retain last verified history |
| Copied proof under another owner, old proof after re-link, redirected request, private destination, timed-out host | No verified identity |
| Legacy bytes on a v2 route, v2 unavailable after migration | No legacy retry or pin reset |
