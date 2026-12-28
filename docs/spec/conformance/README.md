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
cp Cargo.toml Cargo.lock vectors.rs history.rs chat.rs ordering.rs transition.rs "$tmp/"
swift fixtures.swift > "$tmp/vectors.json" &&
  cargo test --locked --manifest-path "$tmp/Cargo.toml"
```

Signatures, encapsulations, file keys, attachment descriptors and ciphertexts vary. For a fixed seed set the IDs, history prefixes and heads stay the same. The JSON container uses standard padded Base64 for binary values. The only text value, `message`, is `Hello, Keys!` followed by one LF, 13 UTF-8 bytes. JSON is only a container for these examples.

## Inputs and expected results

Each decimal seed means 32 repetitions of that byte. Use each as the raw seed for the listed role. All Keys digests use the full 48 bytes of SHA-384.

| Values | Role |
| --- | --- |
| 1, 4, 5 | Alice's owner, first content signer and first Archive recipient |
| 14, 17, 18 | Bob's owner, content signer and Archive recipient |
| 19, 20 | Alice's working pair after rotation |
| 22, 23 | Direct group randomness and attachment message ID |
| 24–27 | Boundary example message IDs in increasing file size order |
| 33 | Alice's ML-DSA-44 leaf signing seed |
| 34, 35 | Carol's owner and the group invitation message ID |

### Single-owner contact

The [history reader](history.rs) verifies Alice's [complete bundle](../history.md#4-contact-exchange). Each signed prefix begins with the full identity ID and version. Each frame ends with one 2,420-byte signature. The header is followed by a two-byte length before each frame.

| Example | Bytes | Expected text |
| --- | ---: | --- |
| `identity` | 48 | `keys18mjgdjlhkhj6mqvvfqxy62l4dh99cxcxc7qga700cjy20mnansfqdm8w33jthphlem3ypxnurhpkumtllmv` |
| `signerID` | 48 | `ksig15uvdufafyze4s6yd8exawks75e48atkhtep65xh7g9262yrzdf4d3j7vaw38zv8yjtxu6pkrvrf72q9n0nf` |

| `history` action | Frame bytes | Cumulative `contact` bytes | `heads` as unpadded Base64url |
| --- | ---: | ---: | --- |
| Create | 5,054 | 6,417 | `jzTPU1hyxo9zhlVsSZOSioaDeTF8G22dYWvg8EqnKlSdlzDd8agjz0ZhE-pBGTBh` |
| Rotate | 5,054 | 11,473 | `z8bN6cI1urYzM77uRKFxzEcEJl9Pb6Krw25GMw-OrTP4qBJe53w7LSpn4Bq5l2Zw` |
| Retire | 2,526 | 14,001 | `ZmMEuWc8en51-Qk88uYremqodO2aCY4Tl2YFxzuBT-Kq_i4CLwyLe3PkZQJMe8ET` |

The two shorter files are valid earlier exports with the same owner ID. The complete file permanently retires the identity. Tests reject malformed framing, a changed owner, wrong predecessor, invalid order, key reuse, unauthorized roles and events after retirement. A deliberately failing callback checks that an unauthenticated body never reaches the decoder. Re-signing the same prefix preserves its head. A valid conflicting branch still conflicts when longer.

### Files and chat

These examples use Alice's first working epoch, before the later rotation and retirement.

| Example | Bytes | Expected result |
| --- | ---: | --- |
| `bobCreate` | 5,054 | Bob's creation frame signed by his owner key |
| `credential` | 2,613 | Alice's content key authorizes a separate ML-DSA-44 leaf key inside an MLS BasicCredential. |
| `invitation` | 361 | A type `05` [group invitation](../groups.md#content-and-limits) for Carol. In this example the lower founding ID invites her privately and names the higher ID as the expected GroupInfo signer. Either role assignment is allowed. |
| `detached` | 3,982 | Alice signs the exact text in standalone mode. |
| `attachment`, `blob` | 130 and 29 | Payload and encrypted object for her message in the two-person conversation at epoch 7 |
| `boundaries` | Four 130-byte descriptors | Each file contains `0xA5` repeated 0, 1,048,575, 1,048,576 or 1,048,577 times. Rust reproduces the ciphertext and checks its digest. |
| `archive` | 6,362 | Bob and Alice can each open a signed file. Alice's rotated key fails and restoring the original key works. |
| `emptyArchive` | 1,199 | Bob opens a single-recipient unsigned empty file with one authenticated empty chunk. |

## Profile transitions

The [local decisions](transition.rs) follow [independent replacement](../transitions.md#replacing-an-identity). The tests compare the owner display to the entire destination checkpoint. They reject a stale copy with the right ID, missing confirmation, a changed source entry, a downgrade and stale policy revisions. Blocking one profile on one device leaves other profiles and devices alone. Explicit resumption cannot restore an earlier approval.

The replacement check disables the old application hash. Profile FE is an opaque test input standing in for a future reader's verified result. No successor is implemented. Trusted display comparison, user authentication, protected storage and crash-safe commit remain integration requirements.

## Shared HPKE suite

CryptoKit selects all three [HPKE components](../messages.md#suite) explicitly. Rust checks the provider IDs against [MLS PQ draft 09, Table 2](https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-09#table-2) and opens both archives. Changed versions, counts, slot indices, encapsulations, wrapped keys, payloads, missing tags and trailing bytes fail. Changing a single slot also invalidates the file for the other recipient.

The raw X-Wing test seeds above represent serialized private keys. A separate test exercises HPKE `DeriveKeyPair` with the published `ikmR` and `skRm` from [HPKE PQ draft 05, Appendix A.5.1](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.html#appendix-A.5.1). Only that KEM derivation is used. The example's outer KDF differs from the Keys profile. Do not infer MLS interoperability or complete provider input validation from these tests.

[Attachment examples](../messages.md#descriptor-and-object) use the direct group policy with both administrators sorted by full ID. The timestamp is 1,800,000,000 Unix seconds. Keys and digests are embedded in the test descriptors, which are **plaintext application inputs** to MLS. In production only an authenticated MLS PrivateMessage carries these bytes. The tests reject changes to group, sender, epoch, length, ID, key, ciphertext or digest. They also reject reordering, truncation and expired transfers. Archive and attachment fixtures share a chunk decoder.

## Conversations

The [chat tests](chat.rs) model policy after MLS provider verification. They cover role permissions, invitation consent, single-use packages, either founder proposing expansion, the exact Add reference, invalidation of old drafts and the join history boundary. A group that shrinks to two stays a group.

The [ordering model](ordering.rs) exercises [concurrent changes](../groups.md#concurrent-group-changes) with simulated local arrival times. It checks administrator eligibility across all 255 nonempty subsets of eight administrators, a silent administrator, conflicting changes in different orders, duplicate input and suppression of losing Welcomes. It also demonstrates a split when two peers receive different candidates and checks that a known split stays frozen after comparison. The local timer cannot guarantee agreement.

The fixtures do not implement MLS, a network or durable storage. Candidate validity and completeness are inputs. Testing selection alone cannot establish interoperability, agreement during a partition, peer delivery, crash safety or erasure.

## Additional release tests

| Area | Required behavior |
| --- | --- |
| [Identity](../history.md) | Verify the full history with an independent implementation. Reject noncanonical provider inputs. Exercise longest bundles, owner loss, cloned or stale writers, interrupted rotation and withheld retirement. |
| [Migration](../transitions.md#required-rehearsal-before-release) | Rehearse real independent profiles, an unavailable old provider, offline replacement, trusted software installation and stale backup refusal. |
| Signing providers | Validate the required generator strength, hedged signing and failure on unavailable entropy. Test seeds and deterministic Rust signatures cover encoding and verification only. |
| [Files](../messages.md) | Check up to 32 recipients, multi-chunk files, signed length boundaries, duplicate slots, wrong audience, missing blobs, expiry, interruption and key deletion. |
| [MLS](../groups.md) | Run two interoperating implementations. Test direct package reuse, group expansion, reordered deliveries, partitions, unavailable administrators, simultaneous changes, crashes, fork detection and recovery, credential changes and the proposed 256-member limit. |
| [macOS](../macos.md) | Exercise clean offline first use, peer and file handoff, owner recovery, comparison UI, interrupted sends, full queues, clipboard expiry, locking and restore. |
