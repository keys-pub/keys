# Keys Protocol 1 interoperability checks

Run the Rust tests from the repository root with a current stable toolchain.

```sh
cargo test --locked --manifest-path docs/spec/conformance/Cargo.toml
```

The [Swift generator](fixtures.swift) uses OpenSSL for pure ML-DSA-44 and CryptoKit for SHA-384, X-Wing HPKE and ChaCha20-Poly1305. [Rust](vectors.rs) independently derives the public keys, checks the signatures and opens the [stored examples](vectors.json) using the locked crates. These programs use **public test secrets**. Only regeneration needs Swift and OpenSSL.

## Reproduce on macOS 26 or newer

Use a Swift toolchain with the macOS 26 SDK or later. Put [OpenSSL 3.5 or later](https://docs.openssl.org/3.5/man1/openssl-genpkey/#ml-dsa-key-generation-options) with ML-DSA-44 on `PATH`. The generator passes published seeds on the command line and checks the exact [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html#section-4) public key wrapper before taking its raw bytes. Never substitute real keys. Generate a second set in a temporary directory to keep the checked-in examples stable.

```sh
cd docs/spec/conformance
tmp=$(mktemp -d)
cp Cargo.toml Cargo.lock vectors.rs chat.rs "$tmp/"
swift fixtures.swift > "$tmp/vectors.json" &&
  cargo test --locked --manifest-path "$tmp/Cargo.toml"
```

Signatures, encapsulations, file keys, descriptors and ciphertexts vary. The identity ID, signer ID, root hash and all seven history heads must stay the same. The JSON container uses standard padded Base64 for binary values. The sole text field, `message`, encodes `Hello, Keys!` followed by one LF, 13 UTF-8 bytes. The JSON is test data only.

## Inputs and expected results

Each decimal value n below means 32 repetitions of byte n, except that simulated root hash 34 fills 48 bytes. Use the raw seed for the indicated algorithm. Sort each administrator set by encoded public key before selecting slots. Only I and K take the first 32 bytes of a SHA-384 digest. Keep all 48 bytes elsewhere.

| Values | Role |
| --- | --- |
| 1–3, 4, 5 | Alice’s initial administrators, content signer and archive recipient |
| 6–8, 9, 10 | Alice’s replacements in event 5 |
| 11 | Witness signer |
| 14–16, 17, 18 | Bob’s administrators, content signer and archive recipient |
| 19, 20 | Alice’s working keys after ordinary rotation |
| 21, 22, 23 | Witness challenge, direct group policy randomness and attachment message ID |
| 24–27 | Boundary example message IDs in order of increasing file size |
| 33, 34, 35, 40–46 | ML-DSA-44 leaf seed, simulated third root hash, batch challenge and seven witness test signer seeds |

The two 63-character IDs have different roles. The full fingerprint uses unpadded Base64url in the app.

| Example | Bytes | Expected text |
| --- | ---: | --- |
| `identity` | 32 | `keys1gwduqw29hkax29c5ngs9krtlstdmg99mxp5f6epmknvt88s37cfqzklf6j` |
| `signerID` | 32 | `ksig15uvdufafyze4s6yd8exawks75e48atkhtep65xh7g9262yrzdf4qk03lwr` |
| `rootHash` | 48 | `Q5vAOUW9umUXFJogWw1_gtu0FLswaJ1kO7TYs54R9hJANjKUHgOsV2lR716l1pFL` |

The delivery and witness examples use the state immediately after creation. Bob’s creation is `bobCreate`. The rest of Alice’s history illustrates subsequent changes.

| Example | Bytes | Expected result |
| --- | --- | --- |
| `history`, `heads` | Frames of 7,459 / 4,942 / 4,939 / 4,952 / 11,395 / 7,459 / 4,931 bytes. Heads of 48 bytes. | Create, claim `example.org`, revoke 2, claim `alice` on GitHub, replace all keys and clear the claim, rotate working keys, retire. Every frame uses mask `03`. |
| `witness` | 2,559 | One signed response to a 67-byte request for Alice’s first head with challenge byte 21 repeated 32 times and count 1. Five distinct matching votes are required. |
| `credential` | 2,581 | Alice's content key authorizes a separate ML-DSA-44 leaf signing key. This is the opaque identity inside an MLS BasicCredential. |
| `detached` | 3,950 | Alice signs the exact text in standalone mode. |
| `attachment`, `blob` | 130 and 29 | MLS application payload and encrypted file for Alice’s 13-byte message in a two-person conversation with Bob, MLS epoch 7 |
| `boundaries` | Four 130-byte descriptors | Each covers a file filled with `0xA5` of length 0, 1,048,575, 1,048,576 or 1,048,577 bytes respectively. Rust regenerates each ciphertext and compares its digest with CryptoKit's. |
| `archive` | 6,330 | Bob and Alice can each open a signed, two-recipient archive. Alice can reopen it with her restored original key without MLS state. Neither replacement key works. |
| `emptyArchive` | 1,199 | Bob opens an unsigned, empty archive with one authenticated empty chunk. |

Rust checks both ID encodings and the 139-byte account proof. It rejects incorrect roles, noncanonical encodings and a saved fingerprint that differs only beyond byte 32. It also rejects correctly signed creation frames containing a zero or mismatched first predecessor. The roster checks reject conflicting full roots with the same ID, both for administrator authorization and admission. The fixtures simulate conflicting inputs without requiring a real hash collision.

The Rust suite constructs each possible pair of recovery approvals, checks that duplicate or superseded approvals fail, and uses a callback that panics if a damaged frame reaches the decoder. One [receipt verifier](../witnesses.md#one-request-for-one-or-more-identities) covers 1, 2 and 256 IDs. Tests check challenge, order, count, position, head, abstention encoding and signature domain. They enumerate all subsets of seven witnesses.

## Shared HPKE suite

CryptoKit selects all three [HPKE components](../messages.md#suite) explicitly. Rust checks the provider IDs against [MLS PQ draft 09, Table 2](https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-09#table-2) and opens both archives. Changed versions, counts, slot indices, encapsulations, wrapped keys, payloads, missing tags and trailing bytes fail. Changing a single slot also invalidates the file for the other recipient.

The raw X-Wing test seeds above represent serialized private keys. A separate test exercises HPKE `DeriveKeyPair` with the published `ikmR` and `skRm` from [HPKE PQ draft 05, Appendix A.5.1](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.html#appendix-A.5.1). Only that KEM derivation is used. The example's outer KDF differs from the Keys profile. Do not infer MLS interoperability or complete provider input validation from these tests.

[Attachment examples](../messages.md#descriptor-and-object) use the direct group policy with both administrators sorted by full root hash. The timestamp is 1,800,000,000 Unix seconds. Keys and digests are embedded in the test descriptors, which are **plaintext application inputs** to MLS. In production only an authenticated MLS PrivateMessage carries these bytes. The tests reject changed group, sender, epoch, length, ID, key, ciphertext, digest, reordering, truncation and expired downloads. Archive and attachment fixtures share a chunk decoder.

## Conversations

[MLS policy checks](chat.rs) model the [two-person expansion](../groups.md#expanding-a-direct-chat) after the provider has authenticated the MLS events. They require a referenced Add and a different founding committer. They reject substituted references, an older epoch, the wrong group and unexpected kind changes. The examples cover cancellation by a path refresh, the join history boundary, stale draft approval and a group shrinking to two. Other checks exercise a Keys authorization for an ML-DSA-44 leaf, an administrator removal decision, competing commits and per-identity quorum counting in a signed batch.

These are application checks. No MLS implementation is linked. Verify proposal references, extension processing, Welcome and prior-epoch isolation with independent implementations before enabling chat.

## Additional release tests

The fixtures cover selected bytes and quorum arithmetic. The following require a complete implementation and integration environment.

| Area | Required behavior |
| --- | --- |
| Signing providers | Verify that each production key generator meets the 192-bit strength requirement for ML-DSA-44. Test that random source failures stop key generation and hedged signing. Public seeds and deterministic Rust test signatures exercise encoding and verification only. |
| [History](../history.md) | Reject correctly signed invalid transitions, repeated key components, wrong predecessor, stale approvals and events after retirement. Preserve the prior checkpoint on failure. |
| [Witnesses](../witnesses.md) | Continue with the directory and two operators down. Block with three operators down. Reject duplicate votes, expired receipts and rollback. Relay partial writes after a crash and freeze on a verified fork. |
| [Attachments](../messages.md#mls-attachments) | Test a first contact offline, missing or reused KeyPackage, decline before download, stale descriptor after a roster change, interrupted uploads, quota limits, expiry across restart, failed save and key erasure. Do not block later messages on a missing file. |
| [Archive](../messages.md#archive-envelope) | Exercise 32 recipients and lengths one byte below, at and above 1 MiB including the signed trailer. Reject changed slots, reordered chunks, trailing data and missing final tags without releasing partial output. |
| [Direct and group MLS](../groups.md) | Run two interoperable providers for the pinned suite. Start with two, add a third by reference in the same commit as the kind change, and confirm the joiner cannot decrypt earlier messages. Test a lost proposal, simultaneous proposals, offline consent, a stale draft and a return to two members. Test joining, removal, competing commits, offline catch-up, forks, missing history, changing membership during composition and the proposed 256-member limit. |
| [macOS](../macos.md) | Exercise a real two-device recovery, stale restore, key retention choices and a failed send during an outage. Verify what the user can see and recover after each failure. |
