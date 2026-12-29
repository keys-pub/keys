# Keys.pub Protocol 2 interoperability checks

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
cp Cargo.toml Cargo.lock vectors.rs history.rs claims.rs chat.rs ordering.rs reconnect.rs transition.rs "$tmp/"
swift fixtures.swift > "$tmp/vectors.json" &&
  cargo test --locked --manifest-path "$tmp/Cargo.toml"
```

Signatures, encapsulations, file keys, attachment descriptors and ciphertexts vary. For a fixed seed set the IDs, history prefixes and heads stay the same. The JSON container uses standard padded Base64 for binary values. The only text value, `message`, is `Hello, Keys!` followed by one LF, 13 UTF-8 bytes. JSON is only a container for these examples.

## Inputs and expected results

Each decimal seed means 32 repetitions of that byte unless another length is given. Use each as the raw seed for the listed role. All Protocol 2 digests use the full 48 bytes of SHA-384.

| Values | Role |
| --- | --- |
| 1, 4, 5 | Alice's owner, first content signer and first Archive recipient |
| 14, 17, 18 | Bob's owner, content signer and Archive recipient |
| 19, 20 | Alice's working pair after rotation |
| 22, 23 | Direct group randomness and attachment message ID |
| 24–27 | Boundary example message IDs in increasing file size order |
| 33 | Alice's ML-DSA-44 leaf signing seed |
| 34, 35 | Carol's owner and the group invitation message ID |
| 36, 37, 38 | Repeated bytes for the 48-byte example transcript hash, 32-byte exchange ID and 32-byte probe message ID |
| 40, 41, 42 | Separate claim example owner, first content signer and first Archive recipient |
| 43, 44 | Claim example working pair after rotation |
| 45–48 | Test salts for GitHub, GitLab, HTTPS and a new GitHub claim |
| 49 | Fresh leaf signer for the same-device rotation in the claim example |
| 60, 61, 62, 63 | One-key owner, later content signer and Archive recipient, HTTPS opening salt |
| 64, 65, 66, 67 | One-key Bob and Carol, then Bob's first delegated signer and Archive key |
| 68–73 | Alice and Bob's direct leaf signers, Alice and Carol's separate direct leaf signers, Carol's new group leaf and Bob's successor leaf |
| 74, 75, 76 | Direct founding policy randomness, expansion invitation ID and group text ID |
| 77, 78, 79 | Separate group policy randomness and distinct invitations for Bob and Carol |
| 80, 81, 82 | Fresh leaves for Alice, Bob and Carol in the separate group |

### One key and one history

`oneKey.contact` contains four [events](../history.md#start-with-one-key) in one bundle. Slice it at each cumulative size. The 88-character ID stays fixed.

| Event | Contact bytes | Full ID characters | What changes |
| --- | ---: | ---: | --- |
| Create with empty argument | 3,889 | 5,211 | Owner signs documents under the content domain |
| Claim for `example.net` | 6,465 | 8,645 | The opening in `oneKey.opening` can be shared |
| Install both working keys with `02` | 11,521 | 15,387 | Compare the new checkpoint before use. Direct signing ends |
| RevokeClaim | 14,097 | 18,821 | A known withdrawal takes precedence over the earlier post |

`oneKey.detached` signs the same `message` at the initial Create head. [Rust](claims.rs) checks its current authorization at the first two checkpoints and rejects it for new use at the last two. Historical verification still uses the first epoch. [Replay tests](history.rs) also cover retirement without installing keys, invalid first rotations, conflicting successors and attempts to return to a single key.

### From three keys to a group

[Follow the conversation](../groups.md#alice-bob-and-carol) with `oneKey.group` in the Swift output. Alice uses the 6,465-byte prefix of `oneKey.contact` through Claim. Bob uses the first 3,889 bytes of `bob`. Carol uses all 3,889 bytes of `carol`. The three histories authorize three independent owners. None carries an Archive key yet.

| Input | Expected result |
| --- | --- |
| `aliceAB`, `bobAB` | Valid 2,613-byte credentials for leaves 68 and 69. Alice's issuer epoch is the Create head, even after her claim. |
| `aliceAC`, `carolAC` | Separate credentials for another direct chat. Use this chat to carry the invitation to Carol. |
| `invitation`, `groupID` | The 361-byte invitation binds the two-founder policy, Bob as committer and the three sorted IDs. Recompute the 48-byte group ID and keep it after expansion. |
| `carolABC` | Carol certifies fresh leaf 72. Her existing direct leaf 71 cannot substitute for it. |
| `text` | The 47-byte application frame contains `01 01`, the 32-byte message ID and `Hello, group!` with no newline. |
| Complete `bob` and `bobSuccessor` | The 8,945-byte history includes Bob's first delegation via `06`. Signer 66 certifies leaf 73. Require the separate MLS handoff and approval. His ID and administrator status stay fixed. |
| Complete `oneKey.contact` | Alice's later `02` prevents a handoff, even though the final event only revokes a claim. |

The [Rust checks](chat.rs) replay these histories, verify the six leaf credentials in this example and compare the invitation, message bytes and expected roster. They reject a former identity signer as a leaf and check sender membership, transcript selection, message-ID deduplication and UTF-8 limits on text. They use a stand-in for the MLS provider's authenticated ProposalRef. They exercise application decisions and cryptographic bindings outside MLS. No encrypted MLS transcript, group secret or private chat history is present in these public examples.

### A separate group with the same people

Use `oneKey.group.separate` for [the other choice](../groups.md#starting-a-separate-group). Keep the same three public histories. Compare `inviteBob` and `inviteCarol`. Each is 361 bytes. Only bytes 2 through 33 inclusive differ, giving each invitation a fresh ID. The policy starts with `01 01`, yields a distinct `groupID` and names the same two administrators. Alice is the expected committer. The `alice`, `bob` and `carol` credentials authorize three new group leaves. The first group message can use the same frame format at epoch 1.

Rust checks the two invitations and new credentials. A separate policy test takes verified package references as inputs. Both valid responses can arrive in either order. One missing response, a reused package reference or an acceptance for a cancelled roster cannot complete the founding set.

### Contact starting with working keys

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

### Self-contained IDs and public claims

The [claim checks](claims.rs) reconstruct the two public keys from a pasted [full ID](../history.md#one-id-for-both-roles). For Alice's first export the text is 8,581 characters. Only the 88-character prefix stays constant through changes. The first working key checks the original document signature. The rotated key does not.

`claims.contact` is a separate 26,881-byte Swift example. Take the first N bytes to reproduce a particular export. For a [site post](../claims.md#public-post) use the numbered `claims.openings` element, decoded from the JSON container and re-encoded as unpadded Base64url. All resources and users here are fictitious test inputs. Do not post them.

| Event | N | Opening index | Result |
| --- | ---: | ---: | --- |
| 1. Create | 6,417 | — | First public keys |
| 2. Claim | 8,993 | 0 | GitHub `alice`, user 9007199254740993, Gist ID `ab` repeated 16 times |
| 3. Claim | 11,569 | 1 | GitLab `alice.dev`, user 42, personal snippet 7 |
| 4. Claim | 14,145 | 2 | `example.org` at the fixed HTTPS path |
| 5. RotateInPlace | 19,201 | — | Same claims, new working keys pending review, eligible for a checked MLS credential change |
| 6. RevokeClaim | 21,777 | 0 | The post from event 2 cannot revive the withdrawn link |
| 7. Claim | 24,353 | 3 | Same GitHub account and post with a new salt and commitment |
| 8. Retire | 26,881 | — | No live claims or working keys |

The event 2 commitment in unpadded Base64url is `RwKvTbqDj5yASupZr8KMESoul2I__ZHMaYhtewWxu_Mnoi2vv7y4r7m-Ce3eAydg`. The full ID is 12,016 characters and its site line is 12,141 bytes without a newline. Rust checks the framing, signatures, commitment, subject, account number, visibility, location, changed metadata, stale copies, withdrawal, reissue and capacity for future withdrawals. The API responses are synthetic. The checks exercise decoded fields only and make no network calls.

### Planned rotation and replacement

`claims.successor` is a 2,613-byte credential signed by the new content signer (43) for a new leaf signer (49). It binds the owner to the working epoch from event 5. The later withdrawal and reissue leave it unchanged. Rust verifies these bytes and rejects a different leaf, owner, signer, a claim head in place of the working epoch, or a retired identity. Alice's separate `contact` fixture uses Rotate (`02`) at event 2. A later RotateInPlace (`06`) cannot authorize a handoff from her pre-replacement device.

The [ordering model](ordering.rs) gives an ordinary member permission to commit a verified change of their own credential with no proposals, even with administrators offline. It checks that a concurrent removal wins in either order and [after reconnection](reconnect.rs). A provider must still verify the real parent signature, LeafNode signature, path, transcript and confirmation. See [same-device rotation](../groups.md#rotating-on-the-same-device).

### Files and chat

These examples use Alice's first working epoch, before the later rotation and retirement.

| Example | Bytes | Expected result |
| --- | ---: | --- |
| `bobCreate` | 5,054 | Bob's creation frame signed by his owner key |
| `credential` | 2,613 | Alice's content key authorizes a separate ML-DSA-44 leaf key inside an MLS BasicCredential. |
| `invitation` | 361 | A type `05` [group invitation](../groups.md#content-and-limits) for Carol. In this example the lower founding ID invites her privately and names the higher ID as the expected GroupInfo signer. Either role assignment is allowed. |
| `probe` | 123 | An empty [reconnect probe](../reconnect.md#peer-exchange) with the outer application prefix, group ID, exchange ID and part header. |
| `repair` | 185 | The `0xF102` extension data for Bob to rejoin at Alice's invitation. The target is the direct group at epoch 7 with a simulated confirmed transcript hash. |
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

The raw X-Wing test seeds above represent serialized private keys. A separate test exercises HPKE `DeriveKeyPair` with the published `ikmR` and `skRm` from [HPKE PQ draft 05, Appendix A.5.1](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.html#appendix-A.5.1). Only that KEM derivation is used. The example's outer KDF differs from this profile. Do not infer MLS interoperability or complete provider input validation from these tests.

[Attachment examples](../messages.md#descriptor-and-object) use the direct group policy with both administrators sorted by full ID. The timestamp is 1,800,000,000 Unix seconds. Keys and digests are embedded in the test descriptors, which are **plaintext application inputs** to MLS. In production only an authenticated MLS PrivateMessage carries these bytes. The tests reject changes to group, sender, epoch, length, ID, key, ciphertext or digest. They also reject reordering, truncation and expired transfers. Archive and attachment fixtures share a chunk decoder.

## Conversations

The [chat tests](chat.rs) model policy after MLS provider verification. They cover role permissions, invitation consent, single-use packages, either founder proposing expansion, the exact Add reference, invalidation of old drafts and the join history boundary. A group that shrinks to two stays a group.

The [ordering model](ordering.rs) exercises [concurrent changes](../groups.md#concurrent-group-changes) without time input. It checks administrator eligibility across all 255 nonempty subsets of eight administrators, a silent administrator, conflicting changes in different orders, duplicate input and suppression of losing Welcomes.

The [reconnection model](reconnect.rs) starts from locally established membership and provider-checked transitions. It distinguishes catch-up from a split. It tests two independent removals, a longer losing path, withheld additions, all six orders of three paths, ambiguous readmission, missing evidence and a same-group leaf repair. A returning member can join a fresh successor at a lower numeric epoch. A stale reply or a consumed package cannot install state. The Swift examples exercise the application bytes of the probe and the binding inside the KeyPackage signature.

These checks assume a trusted common checkpoint, working credentials and verified MLS evidence. The fixtures contain no real MLS transcript, KeyPackage or Welcome. They do not implement a network, prove convergence or establish provider interoperability, crash safety or erasure. Run the [recovery release tests](../reconnect.md#limits-and-release-tests) with real providers.

## Additional release tests

| Area | Required behavior |
| --- | --- |
| [Identity](../history.md) | Verify the full history with an independent implementation. Reject noncanonical provider inputs. Exercise longest bundles, owner loss, cloned or stale writers, interrupted rotation and withheld retirement. |
| [Public claims](../claims.md) | Use disposable resources with permission. Check anonymous access, account reassignment, missing posts, stale caches, JSON limits and duplicate fields, TLS errors, address filtering, redirects, timeouts, concurrent edits, site loss and offline withdrawal. Verify restoration preserves withdrawals and pending rotations. |
| [Migration](../transitions.md#required-rehearsal-before-release) | Rehearse real independent profiles, an unavailable old provider, offline replacement, trusted software installation and stale backup refusal. |
| Signing providers | Validate the required generator strength, hedged signing and failure on unavailable entropy. Test seeds and deterministic Rust signatures cover encoding and verification only. |
| [Files](../messages.md) | Check up to 32 recipients, multi-chunk files, signed length boundaries, duplicate slots, wrong audience, missing blobs, expiry, interruption and key deletion. |
| [MLS](../groups.md) | Run two interoperating implementations. Test direct package reuse, group expansion, working-key rotation with another peer offline, a lost device, simultaneous rotations, reordered deliveries, partitions, unavailable administrators, simultaneous changes, crashes, fork detection and recovery, credential changes and the proposed 256-member limit. |
| [macOS](../macos.md) | Exercise clean offline first use, peer and file handoff, owner recovery, comparison UI, interrupted sends, full queues, clipboard expiry, locking and restore. |
