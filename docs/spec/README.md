# Keys Protocol 1

A person wants to encrypt a file to `alice@github`. A directory can return a key in milliseconds. Why should Keys use that key? The original design gives the user two pieces of evidence. The key holder signs a public claim, and the account holder publishes evidence at the named service. A signed history lets the key holder withdraw the claim later. The client can check both sources itself, even when it found the key through an untrusted index.

Keep that property. Change how Keys decides **which bytes were signed**, **which history it saw** and **what it tells the sender**. A signature alone answers none of the questions about account control or freshness.

- [Mac app requirements](macos.md) cover the released app, the Rust and Swift boundary, rotation and acceptance criteria.
- [Identity history](history.md) defines the proposed wire format, verification order, state transitions, proofs and directory interface.
- [Messages and files](messages.md) defines detached signatures and a multi-recipient encryption format.
- [Test vectors](conformance/vectors.json) and [Rust checks](conformance/vectors.rs) give implementers a common byte-level target.

**Draft for independent review.** Start with fresh identities. Reject previous identifiers, legacy key exports, Saltpack messages, proofs and vaults. Use separate endpoints and never carry over trust automatically. Version 1 is the first version of this family. Neither the desktop release number nor the legacy JSON format determines the version.

## Why change the existing design?

1. [Keys](https://keys.pub/docs/specs/keys.html) uses a Bech32 identifier containing the public key. `kex` identifies Ed25519 signing material also convertible for X25519 encryption. `kbx` is encryption-only. A verifier with a `kex` ID already has the verification key.
2. A [user proof](https://keys.pub/docs/specs/user.html) signs the key, name and service for posting elsewhere. A second signature on the chain binds those details to a sequence number and URL. The client [checks the posted message](../../user/user.go) against the claim. A missing post removes evidence of control. Revocation changes the chain itself.
3. Each [sigchain](https://keys.pub/docs/specs/sigchain.html) starts at 1, omits the first predecessor and links subsequent statements with SHA-256 of the previous signed serialization. [The Go code](../../sigchain.go) checks the key, order and link and tracks revocations by sequence. The [directory](https://keys.pub/docs/webapi/sigchain.html) stores JSON by key and sequence.
4. [The serializer](../../statement.go) signs ordered, compact JSON with an empty `.sig` value. It then inserts a padded Base64 signature. The [published verification recipe](https://keys.pub/docs/specs/sigchain.html#verifying-the-signature) removes 88 bytes at `[9:97]`. The Go reader extracts those bytes, **decodes JSON to find the signer**, checks the extracted signature against the field, then reserializes, compares and verifies. The comparison protects the exact serialization. The body decoder still runs before authentication.

## Design review and revisions

| Question | Decision and consequence |
| --- | --- |
| Is an offset inherently wrong? | Fixed-width fields are useful. The old offset depends on JSON punctuation, field order and Base64 padding. Moving `kid` to the first JSON member would still couple verification to quoting and variable-length text. Use the 32 raw key bytes first, one version byte next and a detached signature at the end. The original signed region is contiguous. |
| Why include a key when the caller usually knows it? | A detached file can be checked offline. The extra 32 bytes buy that property. A directory lookup still has to match the requested key. Anyone can generate a self-consistent chain. |
| Why a new format? | A separate signature and an externally supplied key would also permit checking opaque JSON. It would leave standalone discovery, canonical JSON rules and evolution to another layer. A small binary grammar fits the six history operations. It costs human readability, so the app must offer a decoded view and export original bytes. Avoid an extensible map until there is a concrete need. |
| What can change safely? | Sign the version and a protocol-specific domain. Each version fixes its algorithms and payload rules. Reject unknown operations, which could otherwise hide revocations. A different key width needs a new envelope family. An upgrade needs explicit continuity rules. A version byte alone cannot migrate trust. |
| What happens after a valid signature? | A valid signer can send malformed fields. Bound input, consume one complete typed operation, then apply it to a verified predecessor. Enforce a single active claim, reject duplicate revocation and provide explicit terminal retirement. No timestamp determines order or freshness. |
| Do we need two signed representations for one identity? | Publish the exact signed claim at the service too. This binds proof to a specific chain position and eliminates duplicated key, sequence and name fields. A Gist now requires a placeholder first. Short-post services need separate designs. |
| Can a server hide a revocation? | Local checkpoints detect regressions but cannot help a first-time reader. Require fresh matching reports from three of four independently pinned witnesses for public use. A directory alone cannot silently replay a superseded publication under the stated assumptions. Availability and query privacy are the costs. |
| Can two Macs safely sign at once? | Conditional publication alone cannot undo two signed successors. Start with one administrative writer per root, a durable pending record and exact retries. Conflicts require inspection. Defer multi-writer signing. |
| What if a laptop key leaks? | Separate root authority, content signing and decryption. A protected root can rotate the working pair. A signing-key leak alone cannot authorize identity changes or reveal the decryption secret. A lost root is a different incident. |
| Why change messages too? | A signed content record binds the signer to a root and key epoch. In signed encryption it also commits to the exact envelope. Standard HPKE wraps one random content key per file for multiple recipients. Independent review is required for how these components fit together. |

## Reading the guarantees

An ID pins **who can change an identity**. Its history identifies **which working keys are authorized**. A live post shows **which account presented the claim**. A witness quorum reports **what history was observed during a fresh check**. A content signature authenticates **which bytes the signing key endorsed**. Keep those results distinct.

For example, Alice rotates both working keys after losing her Mac. Bob already knows her root. He checks the witnessed history and the current post, sees the same root with a new recipient key and encrypts to that key. A directory replaying the old key cannot produce three fresh matching receipts for the stale view after a completed rotation, assuming at most one dishonest witness. If witnesses are unreachable, Bob can inspect his old records but cannot claim that key is current.

## Limits and release gates

No design can fix every failure mode. A lost or compromised root has no automatic recovery of public trust. A service may reassign an account. A published history can disclose former names and key changes. A compromised client can misuse unlocked secrets. Quorum loss can prevent publication. The proposed message format does not protect previously recorded ciphertext after recipient-key compromise.

Do not deploy this draft without independent review, a second full implementation, cross-language encryption and negative vectors, parser fuzzing, crash and split-view tests, a reviewed local backup format and an operational plan for independent witnesses. The executable examples check specific byte-level behavior. They do not establish security.
