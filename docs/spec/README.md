# Keys for macOS · design proposal

A person wants to encrypt a file to `alice@github`. A directory can return a key in milliseconds. Why should Keys use that key? The original design gives the user two pieces of evidence. The key holder signs a public claim, and the account holder publishes evidence at the named service. A signed history lets the key holder withdraw the claim later. The client can check both sources itself, even when it found the key through an untrusted index.

Keep that property. Change how Keys decides **which bytes were signed**, **which history it saw** and **what it tells the sender**. A signature alone answers none of the questions about account control or freshness.

- [Mac app requirements](macos.md) cover the released app, the Rust and Swift boundary, migration and acceptance criteria.
- [Sigchain v2](sigchain-v2.md) defines the proposed wire format, verification order, state transitions, proofs and directory interface.
- [Test vectors](conformance/vectors.json) and [Rust checks](conformance/vectors.rs) give implementers a common byte-level target.

This is a draft for review. No deployed format, app or service changes here. “Legacy” or “v1” below means the unversioned JSON protocol. The desktop release number, Saltpack versions, local storage schema and sigchain version evolve independently.

## What the current protocol does

1. [Keys](https://keys.pub/docs/specs/keys.html) uses a Bech32 identifier containing the public key. `kex` identifies Ed25519 signing material also convertible for X25519 encryption. `kbx` is encryption-only. A verifier with a `kex` ID already has the verification key.
2. A [user proof](https://keys.pub/docs/specs/user.html) signs the key, name and service for posting elsewhere. A second signature on the chain binds those details to a sequence number and URL. The client [checks the posted message](../../user/user.go) against the claim. A missing post removes evidence of control. Revocation changes the chain itself.
3. Each [sigchain](https://keys.pub/docs/specs/sigchain.html) starts at 1, omits the first predecessor and links subsequent statements with SHA-256 of the previous signed serialization. [The Go code](../../sigchain.go) checks the key, order and link and tracks revocations by sequence. The [directory](https://keys.pub/docs/webapi/sigchain.html) stores JSON by key and sequence.
4. [The serializer](../../statement.go) signs ordered, compact JSON with an empty `.sig` value. It then inserts a padded Base64 signature. The [published verification recipe](https://keys.pub/docs/specs/sigchain.html#verifying-the-signature) removes 88 bytes at `[9:97]`. The Go reader extracts those bytes, **decodes JSON to find the signer**, checks the extracted signature against the field, then reserializes, compares and verifies. The comparison protects the exact serialization. The body decoder still runs before authentication.

## Design review and revisions

| Question | Decision and consequence |
| --- | --- |
| Is an offset inherently wrong? | Fixed-width fields are useful. The old offset depends on JSON punctuation, field order and Base64 padding. Moving `kid` to the first JSON member would still couple verification to quoting and variable-length text. Use the 32 raw key bytes first, one version byte next and a detached signature at the end. The original signed region is contiguous. |
| Why include a key when the caller usually knows it? | A detached file can be checked offline. The extra 32 bytes buy that property. A directory lookup still has to match the requested key. Anyone can generate a self-consistent chain. |
| Why a new format? | A separate signature and an externally supplied key would also permit checking opaque JSON. It would leave standalone discovery, canonical JSON rules and evolution to another layer. A small binary grammar fits the four operations below. It costs human readability, so the app must offer a decoded view and export original bytes. Avoid an extensible map until there is a concrete need. |
| What can change safely? | Sign the version and a protocol-specific domain. Each version fixes its algorithms and payload rules. Reject unknown operations, which could otherwise hide revocations. A different key width needs a new envelope family. An upgrade needs explicit continuity rules. A version byte alone cannot migrate trust. |
| What happens after a valid signature? | A valid signer can send malformed fields. Bound input, consume one complete typed operation, then apply it to a verified predecessor. Enforce a single active claim, reject duplicate revocation and provide explicit terminal retirement. No timestamp determines order or freshness. |
| Do we need two signed representations for one identity? | Publish the exact signed claim at the service too. This binds proof to a specific chain position and eliminates duplicated key, sequence and name fields. A Gist now requires a placeholder first. Short-post services need separate designs. |
| Can a server hide a revocation? | A saved head catches regressions and divergent history visible to that device. A first-time reader can still be shown an old prefix, and a server can freeze a view. Show the observed head and time, recheck the service, and never advertise global freshness. Independent witnesses or transparency would require another protocol. |
| Can two Macs safely sign at once? | Conditional publication alone cannot undo two signed successors. Start with one writer per key, a durable pending record and exact retries. Conflicts require inspection. Defer multi-writer signing. |

## What still needs evidence

The proposal confines new cryptography-related work to framing and application policy. Keep [Saltpack](https://saltpack.org/) for messages and files. Retain existing identifiers for compatibility. The existing conversion couples signing and decryption to one secret. Independent encryption subkeys would require authenticated delegation, expiry and recovery rules before they could replace that model.

Before shipping, require interoperability with legacy exports and Saltpack fixtures, independent review of the signature and proof profiles, a second full implementation of chain validation, adversarial transport and parser tests, and a reviewed recovery design. A passing fixture test covers only the stated examples. It cannot establish security, service availability or parity with the old app.
