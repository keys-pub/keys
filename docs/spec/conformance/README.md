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
cp Cargo.toml Cargo.lock vectors.rs chat.rs transition.rs "$tmp/"
swift fixtures.swift > "$tmp/vectors.json" &&
  cargo test --locked --manifest-path "$tmp/Cargo.toml"
```

Signatures, encapsulations, file keys, descriptors and ciphertexts vary. The identity ID, signer ID, seven history heads and signed prefixes must stay the same for fixed inputs. The JSON container uses standard padded Base64 for binary values. The sole text field, `message`, encodes `Hello, Keys!` followed by one LF, 13 UTF-8 bytes. The JSON is test data only.

## Inputs and expected results

Each decimal value n below means 32 repetitions of byte n, except that simulated root hash 34 fills 48 bytes. Use the raw seed for the indicated algorithm. Sort each administrator set by encoded public key before selecting slots. All Keys digests, including I and K, use the complete 48 bytes of SHA-384.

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
| 53–55 | Test destination administrators |
| 56–58, 59–60, 61–62 | Local contact administrators, original content and Archive keys, then replacement content and Archive keys |

Both IDs contain the complete digest. Use the prefix for the expected role.

| Example | Bytes | Expected text |
| --- | ---: | --- |
| `identity` | 48 | `keys1gwduqw29hkax29c5ngs9krtlstdmg99mxp5f6epmknvt88s37cfyqd3jjs0q8tzhd9g77h4966g5k4yh3xw` |
| `signerID` | 48 | `ksig15uvdufafyze4s6yd8exawks75e48atkhtep65xh7g9262yrzdf4d3j7vaw38zv8yjtxu6pkrvrf72q9n0nf` |

The delivery and witness examples use the state immediately after creation. Bob’s creation is `bobCreate`. The rest of Alice’s history illustrates subsequent changes.

| Example | Bytes | Expected result |
| --- | --- | --- |
| `history`, `heads` | Frames of 7,475 / 4,958 / 4,955 / 4,968 / 11,411 / 7,475 / 4,947 bytes. Heads of 48 bytes. | Create, claim `example.org`, revoke 2, claim `alice` on GitHub, replace all keys and clear the claim, rotate working keys, retire. Every frame uses mask `03`. |
| `witness` | 2,575 | One signed response to an 83-byte request for Alice’s first head with challenge byte 21 repeated 32 times and count 1. Five distinct matching votes are required. |
| `credential` | 2,613 | Alice's content key authorizes a separate ML-DSA-44 leaf signing key. This is the opaque identity inside an MLS BasicCredential. |
| `detached` | 3,982 | Alice signs the exact text in standalone mode. |
| `attachment`, `blob` | 130 and 29 | MLS application payload and encrypted file for Alice’s 13-byte message in a two-person conversation with Bob, MLS epoch 7 |
| `boundaries` | Four 130-byte descriptors | Each covers a file filled with `0xA5` of length 0, 1,048,575, 1,048,576 or 1,048,577 bytes respectively. Rust regenerates each ciphertext and compares its digest with CryptoKit's. |
| `archive` | 6,362 | Bob and Alice can each open a signed, two-recipient archive. Alice can reopen it with her restored original key without MLS state. Neither replacement key works. |
| `emptyArchive` | 1,199 | Bob opens an unsigned, empty archive with one authenticated empty chunk. |

Rust checks both ID encodings and the 164-byte account proof. It rejects the 32-byte form, incorrect roles, noncanonical encodings, a mismatched pinned descriptor and signed creation frames with a zero or incorrect predecessor. Tests change the last byte to check that identities, permissions and attachment senders use all 48 bytes.

The Rust suite constructs each possible pair of recovery approvals, checks that duplicate or superseded approvals fail, and uses a callback that panics if a damaged frame reaches the decoder. One [receipt verifier](../witnesses.md#one-request-for-one-or-more-identities) covers 1, 2 and 256 IDs. Tests check challenge, order, count, position, head, abstention encoding and signature domain. They enumerate all subsets of seven witnesses.

## Profile transitions

The [transition checks](transition.rs) cover [independent local replacement](../transitions.md#offline-replacement) and a [planned public move](../transitions.md#planned-move-while-both-profiles-are-trustworthy). Only the public move has a special wire record. The Swift and OpenSSL examples use slots 0 and 1 for each pair.

| Example | Bytes | Expected result |
| --- | ---: | --- |
| `localContact` | 18,890 | A [local contact](../macos.md#manage-identities-and-rotate-keys) with a 3,936-byte descriptor and two 7,475-byte frames, each with a two-byte length. Creation followed by a working-key rotation. |
| `move` | 8,884 | Bob's second frame. Opcode 08, target byte FE, exact 3,936-byte destination descriptor. His first head is the predecessor. |
| `testApprovals` | 4,840 | Two destination signatures over `acceptInput` using test slots 0 and 1. Bob's initial descriptor and exact 4,044-byte Move prefix are covered. |

The first 11,413 bytes of `localContact` are a valid earlier export. Rust verifies both bundles and checks that only the complete one matches the owner's updated display. They share the same ID. Their respective history heads are `JUsiWie2YAg43ARSiRf4TSfCFwHnsaOnV9FAY91_pCi8vU1EhtllqUUyqaj_5vIH` and `mu3-dlu_HYC47NZtvCSw-UGxviLrw2uZC_Y4ibQ7jYiWzTmj2CE53zbUmSrVqo5V` in unpadded Base64url. The fixture reader recognizes these two histories only.

Rust disables the old application hash during a local block and direct replacement. Local policy has no time or network input. A block on one device leaves the other device and unrelated profiles alone. An earlier confirmation remains invalid even after explicit resumption. Direct comparison requires the exact destination profile, ID, sequence and head. Refuse missing confirmation, stale checkpoints, an approval for another entry, a repeated migration and attempts to turn a public contact into a local one.

Public checks distinguish terminal retirement from accepting a link. An untrusted source cannot introduce a replacement. A blocked or unsupported destination cannot inherit trust. A later local block suspends dependent pins across multiple moves. Independent comparison limits how far that suspension propagates. A changed destination or mask invalidates the prior acceptance. After recovery the current administrators approve the move, while the destination must still bind the original pinned descriptor.

FE and its two ML-DSA-44 approvals are **test inputs only**. The local example takes the successor reader's verified checkpoint and the independently observed display as inputs. The public example takes verified checkpoint evidence and local confirmation as inputs. Production must implement and review the successor, both history checks, comparison UI, software installation and rollback protection separately.

## Shared HPKE suite

CryptoKit selects all three [HPKE components](../messages.md#suite) explicitly. Rust checks the provider IDs against [MLS PQ draft 09, Table 2](https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-09#table-2) and opens both archives. Changed versions, counts, slot indices, encapsulations, wrapped keys, payloads, missing tags and trailing bytes fail. Changing a single slot also invalidates the file for the other recipient.

The raw X-Wing test seeds above represent serialized private keys. A separate test exercises HPKE `DeriveKeyPair` with the published `ikmR` and `skRm` from [HPKE PQ draft 05, Appendix A.5.1](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.html#appendix-A.5.1). Only that KEM derivation is used. The example's outer KDF differs from the Keys profile. Do not infer MLS interoperability or complete provider input validation from these tests.

[Attachment examples](../messages.md#descriptor-and-object) use the direct group policy with both administrators sorted by full ID. The timestamp is 1,800,000,000 Unix seconds. Keys and digests are embedded in the test descriptors, which are **plaintext application inputs** to MLS. In production only an authenticated MLS PrivateMessage carries these bytes. The tests reject changed group, sender, epoch, length, ID, key, ciphertext, digest, reordering, truncation and expired downloads. Archive and attachment fixtures share a chunk decoder.

## Conversations

[MLS policy checks](chat.rs) model the [two-person expansion](../groups.md#expanding-a-direct-chat) after the provider has authenticated the MLS events. They require a referenced Add and a different founding committer. They reject substituted references, an older epoch, the wrong group and unexpected kind changes. The examples cover cancellation by a path refresh, the join history boundary, stale draft approval and a group shrinking to two. Other checks exercise a Keys authorization for an ML-DSA-44 leaf, an administrator removal decision, competing commits and per-identity quorum counting in a signed batch.

These are application checks. No MLS implementation is linked. Verify proposal references, extension processing, Welcome and prior-epoch isolation with independent implementations before enabling chat.

## Additional release tests

The fixtures cover selected bytes and quorum arithmetic. The following require a complete implementation and integration environment.

| Area | Required behavior |
| --- | --- |
| [Profile replacement](../transitions.md#required-rehearsal-before-release) | Test an independently implemented successor and rollback-protected storage. Set up and replace a local identity on disconnected devices. Verify no network requests or elapsed-time lockout. Block during a send, a Move and a restore. Simulate compromised distribution and test old file recovery in isolation. |
| Signing providers | Verify that each production key generator meets the 192-bit strength requirement for ML-DSA-44. Test that random source failures stop key generation and hedged signing. Public seeds and deterministic Rust test signatures exercise encoding and verification only. |
| [History](../history.md) | Reject correctly signed invalid transitions, repeated key components, wrong predecessor, stale approvals and events after retirement. Preserve the prior checkpoint on failure. |
| [Witnesses](../witnesses.md) | Continue with the directory and two operators down. Block with three operators down. Reject duplicate votes, expired receipts and rollback. Relay partial writes after a crash and freeze on a verified fork. |
| [Attachments](../messages.md#mls-attachments) | Test a first contact offline, missing or reused KeyPackage, decline before download, stale descriptor after a roster change, interrupted uploads, quota limits, expiry across restart, failed save and key erasure. Do not block later messages on a missing file. |
| [Archive](../messages.md#archive-envelope) | Exercise 32 recipients and lengths one byte below, at and above 1 MiB including the signed trailer. Reject changed slots, reordered chunks, trailing data and missing final tags without releasing partial output. |
| [Direct and group MLS](../groups.md) | Run two interoperable providers for the pinned suite. Start with two, add a third by reference in the same commit as the kind change, and confirm the joiner cannot decrypt earlier messages. Test a lost proposal, simultaneous proposals, offline consent, a stale draft and a return to two members. Test joining, removal, competing commits, offline catch-up, forks, missing history, changing membership during composition and the proposed 256-member limit. |
| [macOS](../macos.md) | Exercise a real two-device recovery, stale restore, key retention choices and a failed send during an outage. Verify what the user can see and recover after each failure. |
