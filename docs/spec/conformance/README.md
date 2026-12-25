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
cp Cargo.toml Cargo.lock vectors.rs chat.rs spqr.json "$tmp/"
swift fixtures.swift > "$tmp/vectors.json" &&
  cargo test --locked --manifest-path "$tmp/Cargo.toml"
```

Signatures, encapsulations and ciphertexts vary. The identity and all seven history heads must stay the same. The JSON container uses standard padded Base64 for binary values. The sole text field, `message`, encodes `Hello, Keys!` followed by one LF, 13 UTF-8 bytes. The JSON is test data only.

## Inputs and expected results

Each decimal value n below means 32 repetitions of byte n unless a shorter field is indicated. Use the raw seed for the indicated algorithm. Sort each administrator set by encoded public key before selecting slots.

| Values | Role |
| --- | --- |
| 1–3, 4, 5 | Alice’s initial administrators, content signer and archive recipient |
| 6–8, 9, 10 | Alice’s replacements in event 5 |
| 11 | Witness signer |
| 12, 13 | One-use X-Wing recipients for Bob and Alice respectively |
| 14–16, 17, 18 | Bob’s administrators, content signer and archive recipient |
| 19, 20 | Alice’s working keys after ordinary rotation |
| 21, 22, 23, 24 | Witness challenge, Bob’s and Alice’s live challenges, archive handle |
| 25, 26 | Bob’s Queued X-Wing key and Alice’s allocation request ID |
| 27, 28, 29 | Invitation seed Z, inviter X25519 scalar input and invitee X-Wing prekey |
| 30, 31, 32 | SPQR test RNG seed, invitee X25519 scalar input and 12-byte acceptance nonce |
| 33, 34, 35, 40–46 | ML-DSA-44 leaf seed, simulated third ID, batch challenge and seven witness test signer seeds |

Alice’s permanent ID is `keys1qxwlfrrc77dxwv4jdmkyl7l2g52r3a8vcy7dhpu9plccsy0q4ljqlzrasn`. The delivery and witness examples use the state immediately after creation. Bob’s creation is `bobCreate`. The rest of Alice’s history illustrates subsequent changes.

| Example | Bytes | Expected result |
| --- | --- | --- |
| `history`, `heads` | Frames of 9,861 / 6,704 / 6,701 / 6,714 / 15,717 / 9,861 / 6,693 bytes. Heads of 32 bytes. | Create, claim `example.org`, revoke 2, claim `alice` on GitHub, replace all keys and clear the claim, rotate working keys, retire. Every frame uses mask `03`. |
| `witness` | 3,446 | One vote for Alice’s first head with challenge byte 21 repeated 32 times. Five distinct matching votes are required. |
| `detached` | 5,431 | Alice signs the exact text in standalone mode. |
| `offers` | 4,718 each | Bob and Alice each offer one key to Alice. |
| `live` | 7,875 | Both one-use keys open the signed transfer. Neither archive key opens its corresponding slot. |
| `archive` | 6,675 | Bob’s archive key opens a signed file. |
| `prekey` | 4,630 | Bob publishes a signed prekey at Unix time 1,800,000,000. |
| `take` | 3,510 | Alice requests a prekey for Bob 60 seconds later. |
| `queued` | 6,675 | Alice encrypts to Bob’s prekey. Bob opens once, even one second after the seven-day allocation window closes. |

The Rust suite also constructs each possible pair of recovery approvals, checks that duplicate or superseded approvals fail, and uses a callback that panics if a damaged frame reaches the decoder. It checks mismatched challenges, positions, heads and signature domains, enumerates all subsets of seven witnesses, and rejects incorrect wrap indices and truncated payloads.

[Queued delivery](../queued.md) checks cover both time windows, changed recipient or epoch, tampered prekeys, allocation retries, an empty pool followed by refill and conflicting requests. A single-slot receiver model checks the actual ciphertext, tag and signed binding. Incorrect keys and damaged objects fail without consuming the pending key. An accepted object consumes it and a second open fails. These tests simulate a clock and in-memory state. They cannot verify durable erasure, cross-process locking or service behavior.

## Conversations

[MLS policy checks](chat.rs) model the [two-person expansion](../groups.md#expanding-a-direct-chat) after the provider has authenticated the MLS events. They require a referenced Add and a different founding committer. They reject substituted references, an older epoch, the wrong group and unexpected kind changes. The examples cover cancellation by a path refresh, the join history boundary, stale draft approval and a group shrinking to two. Other checks exercise a Keys authorization for an ML-DSA-44 leaf, an administrator removal decision, competing commits and per-identity quorum counting in a signed batch.

These are application checks. No MLS implementation is linked. Verify proposal references, extension processing, Welcome and prior-epoch isolation with independent implementations before enabling chat.

The [Triple Ratchet experiment](../sessions.md) retains its own fixtures for comparison. Rust verifies the separate `sessionPrekey` and 6,887-byte `invite`, rejects ordinary Queued interpretation and independently computes `sessionID` and `sessionRoots` from CryptoKit's example. It tests the encrypted acceptance with the [first SPQR message and key](spqr.json), including incorrect components, modified headers and duplicate delivery. Running these tests does not enable Triple Ratchet in the proposed app.

### Optional SPQR cross-check

The separate [reference probe](spqr-reference.rs) exchanges 128 SPQR messages using the public test roots with directions A, B, B, A repeated, and records the first three outputs. Each peer must obtain the same 32-byte message key on every turn. This checks Signal's SPQR component only. The default Rust tests read its output without importing Signal's code. Reproduce from the repository root with Git, Rust and `protoc` installed. Use an isolated temporary project and the [pinned upstream source](https://github.com/signalapp/SparsePostQuantumRatchet/tree/9b848ebbdc8d27571859806d2d55a56206d95dd3).

```sh
set -eu
cd docs/spec/conformance
tmp=$(mktemp -d)
git clone --quiet --depth 1 --branch v1.7.1 https://github.com/signalapp/SparsePostQuantumRatchet.git "$tmp/spqr"
test "$(git -C "$tmp/spqr" rev-parse HEAD)" = 9b848ebbdc8d27571859806d2d55a56206d95dd3
mkdir -p "$tmp/probe/src"
cp spqr-reference.rs "$tmp/probe/src/main.rs"
cat > "$tmp/probe/Cargo.toml" <<'EOF'
[package]
name = "reference-check"
version = "0.0.0"
edition = "2021"
publish = false

[dependencies]
spqr = { path = "../spqr" }
rand = "=0.9.5"
base64 = "0.22"
serde_json = "1"
EOF
cargo run --quiet --manifest-path "$tmp/probe/Cargo.toml" < vectors.json > "$tmp/result.json"
cmp spqr.json "$tmp/result.json"
```

## Additional release tests

The fixtures cover selected bytes and quorum arithmetic. The following require a complete implementation and integration environment.

| Area | Required behavior |
| --- | --- |
| [History](../history.md) | Reject correctly signed invalid transitions, repeated key components, wrong predecessor, stale approvals and events after retirement. Preserve the prior checkpoint on failure. |
| [Witnesses](../witnesses.md) | Continue with the directory and two operators down. Block with three operators down. Reject duplicate votes, expired receipts and rollback. Relay partial writes after a crash and freeze on a verified fork. |
| [Queued delivery](../queued.md) | Race two allocators, two local openers and a refill. Crash before and after the durable consume marker. Test clock rollback, duplicate allocation to different senders, mode substitution, both parties rotating keys, offline expiry, quorum loss and attempted recovery from an old backup. Ensure no prekey resurrection or double release. |
| [Live delivery](../messages.md#live-delivery) | Reject changed epochs, swapped handles, concurrent replay and an unsolicited offer. Cancel on restart, lock or timeout. Verify secret deletion and absence from backups. No Archive fallback. |
| [Envelope](../messages.md#envelope) | Exercise unsigned empty input, 32 recipients and lengths one byte below, at and above 1 MiB including the signed trailer. Reject changed slots, reordered chunks, trailing data and missing final tags without releasing partial output. |
| [Triple Ratchet comparison](../sessions.md) | Exercise crossed invitations, repeated acceptance, simultaneous sends, lost frames, conflicting sequence numbers, both ratchets advancing, clock rollback and a crash on each side of an outbox commit. |
| [Direct and group MLS](../groups.md) | Run two interoperable providers for the pinned suite. Start with two, add a third by reference in the same commit as the kind change, and confirm the joiner cannot decrypt earlier messages. Test a lost proposal, simultaneous proposals, offline consent, a stale draft and a return to two members. Test joining, removal, competing commits, offline catch-up, forks, missing history, changing membership during composition and the proposed 256-member limit. |
| [macOS](../macos.md) | Exercise a real two-device recovery, stale restore, key retention choices and a failed send during an outage. Verify what the user can see and recover after each failure. |
