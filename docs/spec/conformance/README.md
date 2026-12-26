# Keys Protocol 1 interoperability checks

Run the Rust tests from the repository root with a current stable toolchain.

```sh
cargo test --locked --manifest-path docs/spec/conformance/Cargo.toml
```

[Swift and CryptoKit](fixtures.swift) produced the [binary examples in JSON](vectors.json). [Rust](vectors.rs) independently derives the public keys, checks the signatures and opens the envelopes using the locked crates. These programs use **public test secrets**. They exercise the wire profile and are unsuitable for handling real keys.

## Reproduce on macOS 26 or newer

Use a Swift toolchain with the macOS 26 SDK. Generate a second set in a temporary directory to keep the checked-in examples stable.

```sh
cd docs/spec/conformance
tmp=$(mktemp -d)
cp Cargo.toml Cargo.lock vectors.rs chat.rs "$tmp/"
swift fixtures.swift > "$tmp/vectors.json" &&
  cargo test --locked --manifest-path "$tmp/Cargo.toml"
```

Signatures, encapsulations, file keys, descriptors and ciphertexts vary. The identity and all seven history heads must stay the same. The JSON container uses standard padded Base64 for binary values. The sole text field, `message`, encodes `Hello, Keys!` followed by one LF, 13 UTF-8 bytes. The JSON is test data only.

## Inputs and expected results

Each decimal value n below means 32 repetitions of byte n. Use the raw seed for the indicated algorithm. Sort each administrator set by encoded public key before selecting slots.

| Values | Role |
| --- | --- |
| 1–3, 4, 5 | Alice’s initial administrators, content signer and archive recipient |
| 6–8, 9, 10 | Alice’s replacements in event 5 |
| 11 | Witness signer |
| 14–16, 17, 18 | Bob’s administrators, content signer and archive recipient |
| 19, 20 | Alice’s working keys after ordinary rotation |
| 21, 22, 23 | Witness challenge, direct group policy randomness and attachment message ID |
| 24–27 | Boundary example message IDs in order of increasing file size |
| 33, 34, 35, 40–46 | ML-DSA-44 leaf seed, simulated third ID, batch challenge and seven witness test signer seeds |

Alice’s permanent ID is `keys1qxwlfrrc77dxwv4jdmkyl7l2g52r3a8vcy7dhpu9plccsy0q4ljqlzrasn`. The delivery and witness examples use the state immediately after creation. Bob’s creation is `bobCreate`. The rest of Alice’s history illustrates subsequent changes.

| Example | Bytes | Expected result |
| --- | --- | --- |
| `history`, `heads` | Frames of 9,861 / 6,704 / 6,701 / 6,714 / 15,717 / 9,861 / 6,693 bytes. Heads of 32 bytes. | Create, claim `example.org`, revoke 2, claim `alice` on GitHub, replace all keys and clear the claim, rotate working keys, retire. Every frame uses mask `03`. |
| `witness` | 3,416 | One signed response to a 67-byte request for Alice’s first head with challenge byte 21 repeated 32 times and count 1. Five distinct matching votes are required. |
| `detached` | 5,431 | Alice signs the exact text in standalone mode. |
| `attachment`, `blob` | 114 and 29 | MLS application payload and encrypted file for Alice’s 13-byte message in a two-person conversation with Bob, MLS epoch 7 |
| `boundaries` | Four 114-byte descriptors | Each covers a file filled with `0xA5` of length 0, 1,048,575, 1,048,576 or 1,048,577 bytes respectively. Rust regenerates each ciphertext and compares its digest with CryptoKit's. |
| `archive` | 7,811 | Bob and Alice can each open a signed, two-recipient archive. Alice can reopen it with her restored original key without MLS state. Neither replacement key works. |
| `emptyArchive` | 1,199 | Bob opens an unsigned, empty archive with one authenticated empty chunk. |

The Rust suite constructs each possible pair of recovery approvals, checks that duplicate or superseded approvals fail, and uses a callback that panics if a damaged frame reaches the decoder. One [receipt verifier](../witnesses.md#one-request-for-one-or-more-identities) covers 1, 2 and 256 IDs. Tests check challenge, order, count, position, head, abstention encoding and signature domain. They enumerate all subsets of seven witnesses.

## Shared HPKE suite

CryptoKit selects all three [HPKE components](../messages.md#suite) explicitly. Rust checks the provider IDs against [MLS PQ draft 09, Table 2](https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-09#table-2) and opens both archives. Changed versions, counts, slot indices, encapsulations, wrapped keys, payloads, missing tags and trailing bytes fail. Changing a single slot also invalidates the file for the other recipient.

The raw X-Wing test seeds above represent serialized private keys. A separate test exercises HPKE `DeriveKeyPair` with the published `ikmR` and `skRm` from [HPKE PQ draft 05, Appendix A.5.1](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.html#appendix-A.5.1). Only that KEM derivation is used. The example's outer KDF differs from the Keys profile. Do not infer MLS interoperability or complete provider input validation from these tests.

[Attachment examples](../messages.md#descriptor-and-object) use the direct group policy with both administrators sorted by raw ID. The timestamp is 1,800,000,000 Unix seconds. Keys and digests are embedded in the test descriptors, which are **plaintext application inputs** to MLS. In production only an authenticated MLS PrivateMessage carries these bytes. The tests reject changed group, sender, epoch, length, ID, key, ciphertext, digest, reordering, truncation and expired downloads. Archive and attachment fixtures share a chunk decoder.

## Conversations

[MLS policy checks](chat.rs) model the [two-person expansion](../groups.md#expanding-a-direct-chat) after the provider has authenticated the MLS events. They require a referenced Add and a different founding committer. They reject substituted references, an older epoch, the wrong group and unexpected kind changes. The examples cover cancellation by a path refresh, the join history boundary, stale draft approval and a group shrinking to two. Other checks exercise a Keys authorization for an ML-DSA-44 leaf, an administrator removal decision, competing commits and per-identity quorum counting in a signed batch.

These are application checks. No MLS implementation is linked. Verify proposal references, extension processing, Welcome and prior-epoch isolation with independent implementations before enabling chat.

## Additional release tests

The fixtures cover selected bytes and quorum arithmetic. The following require a complete implementation and integration environment.

| Area | Required behavior |
| --- | --- |
| [History](../history.md) | Reject correctly signed invalid transitions, repeated key components, wrong predecessor, stale approvals and events after retirement. Preserve the prior checkpoint on failure. |
| [Witnesses](../witnesses.md) | Continue with the directory and two operators down. Block with three operators down. Reject duplicate votes, expired receipts and rollback. Relay partial writes after a crash and freeze on a verified fork. |
| [Attachments](../messages.md#mls-attachments) | Test a first contact offline, missing or reused KeyPackage, decline before download, stale descriptor after a roster change, interrupted uploads, quota limits, expiry across restart, failed save and key erasure. Do not block later messages on a missing file. |
| [Archive](../messages.md#archive-envelope) | Exercise 32 recipients and lengths one byte below, at and above 1 MiB including the signed trailer. Reject changed slots, reordered chunks, trailing data and missing final tags without releasing partial output. |
| [Direct and group MLS](../groups.md) | Run two interoperable providers for the pinned suite. Start with two, add a third by reference in the same commit as the kind change, and confirm the joiner cannot decrypt earlier messages. Test a lost proposal, simultaneous proposals, offline consent, a stale draft and a return to two members. Test joining, removal, competing commits, offline catch-up, forks, missing history, changing membership during composition and the proposed 256-member limit. |
| [macOS](../macos.md) | Exercise a real two-device recovery, stale restore, key retention choices and a failed send during an outage. Verify what the user can see and recover after each failure. |
