# Keys Protocol 1 · messages and files

**Draft wire profile.** One binary object carries either a signed byte string or an encrypted byte string. Text is UTF-8 without normalization. Files are opaque. No filename, path, MIME type or timestamp is inferred or trusted. All size checks use checked arithmetic, including before allocation. Integers are unsigned big-endian. Single-byte constants are hexadecimal. `H` means SHA-256, `||` means concatenation and `D(label)` is ASCII `keys.pub/` followed by the ASCII label and one NUL byte. Use the [history profile](history.md) for keys, strict Ed25519 validation and version policy.

## Signed bytes

Let `M` be the exact content, at most 2³⁶ bytes (64 GiB). The content signing key is independent of the root. The epoch is the 32-byte hash of the create or rotate frame that installed it.

```
P = signingPublicKey[32] || 01 || root[32] || epoch[32] ||
    mode[1] || binding[32] || u64(len(M)) || H(M)
S = P || Ed25519.Sign(signingSecret, D("content") || P)
```

`S` is exactly 234 bytes. Modes are closed.

| Context selected by caller | Object | Mode | Binding |
| --- | --- | --- | --- |
| Detached signature with separate original | `S` | `00` | 32 zero bytes |
| Attached signature | `M || S` | `00` | 32 zero bytes |
| Signed encryption, inside the ciphertext only | `M || S` | `01` | `H(header)` defined below |

For an attached object, split off the final 234 bytes after bounding the stream. Read only the key, version and signature trailer of `S` before authenticating its prefix. Compare any expected signing key. Verify the signature under the content domain. Then require the expected mode and binding, exact length and digest of the same immutable content. A streaming implementation may hash opaque bytes on arrival. It must not parse, render, execute, persist to the final destination or release any content until all checks finish.

Match the signed root to any expected identity. Check its authenticated history for an epoch installing exactly this signing key. A valid signature from an unknown key gives no root attribution. A retired or superseded key may have made the signature after it lost authority. Report the mathematical result and historical authorization separately. Without an independent timestamp no signing date can be proved. A current identity label also needs current history and account evidence. Never initiate unsolicited lookups on file open.

## Encrypted object

Choose either unsigned encryption or signed encryption explicitly. Use [RFC 9180 HPKE](https://www.rfc-editor.org/rfc/rfc9180#section-6.1) Base mode with DHKEM(X25519, HKDF-SHA256) `0020`, HKDF-SHA256 `0001` and ChaCha20Poly1305 `0003`. Use [RFC 8439 ChaCha20-Poly1305](https://www.rfc-editor.org/rfc/rfc8439#section-2.8) with a 96-bit nonce for payload chunks. These are fixed suite choices. No fallback. The proposed composition needs independent review before deployment.

1. Resolve 1–32 distinct authorized recipient public keys. A sender who wants to decrypt later must be included explicitly. Deduplicate by public key and randomly permute the final list. For public identities check the [witnessed head](history.md#independent-head-checks) before sending. A manually exchanged local history has only the assurance of the user's independent comparison.
2. Generate a fresh random 32-byte content key `K` for **each** envelope, including every restart. Generate a fresh HPKE encapsulation per recipient. Do not derive encryption secrets from signing keys. Abort on randomness, public-key, DH or encapsulation error.
3. Let `flags` be `00` for unsigned or `01` for signed. Let `L` be the length of M alone. Build `A = ASCII("KEYS") || 01 || flags || u8(count) || u64(L)` (15 bytes). For zero-based slot `i`, use the recipient's X25519 public key and a one-shot HPKE seal.

```
info    = D("wrap") || A || u8(i)
enc, ct = HPKE.SealBase(recipientPublicKey, info, aad=A, plaintext=K)
slot[i] = enc[32] || ct[48]
header  = A || slot[0] || ... || slot[count-1]
B       = H(header)
```

4. For signed encryption, create `S` in mode `01` with binding `B`. Let `T = M || S` if signed, otherwise `T = M`. This commits the signature to the exact recipient slots, flags and original length. The per-recipient wraps depend only on `K` and A, so there is no circular dependency.
5. Divide T into consecutive 1,048,576-byte chunks. The last contains the remainder, or a full chunk at an exact positive multiple. Empty T has one empty chunk. For each zero-based index `j` set `final` to `01` only for the last chunk and `00` otherwise. Emit each ciphertext followed by its 16-byte tag.

```
nonce[j] = 00000000 || u64(j)                 # four zero bytes, then eight bytes
aad[j]   = D("chunk") || B || u64(j) || final
C[j]     = ChaCha20Poly1305.Seal(K, nonce[j], T[j], aad[j])
object   = header || C[0] || ... || C[last]
```

Only copy a complete, immutable object on transport retry. Never reuse K to modify or resume a partially encrypted object. Erase temporary key material when possible.

## Opening and failure behavior

- Only the fixed 15-byte routing fields, bounded opaque slots and ciphertext boundaries are needed before authentication. Enforce magic, version, flags, count, `L <= 2^36`, and exact total length. With `n = L + (signed ? 234 : 0)` and `q = max(1, ceil(n / 1048576))`, accept exactly `15 + 80*count + n + 16*q` bytes. No trailing bytes or implicit EOF success.
- With a selected local recipient key, try the slots with the corresponding HPKE open inputs, rejecting malformed encapsulations and all-zero DH results. Require exactly one successful slot and a 32-byte K. Bound attempts to the declared count per selected key. Use a generic external decryption error. Never transmit which slot opened. A device may need an archived recipient key.
- Recompute B over the received header. Check every chunk at its expected index, length and final flag. Stage only authenticated chunks privately. Reject short reads, extra data, cancellation, invalid tags and failed finalization. For signed mode verify the inner record against B and M before release. Never retry invalid signed input as unsigned. An operation expecting a particular signer must fail closed on unsigned, unknown or mismatched senders.
- Only after success may the receiver expose bytes. Preserve the distinction between “decrypted” and “signed by.” HPKE Base mode alone provides no sender identity. A recipient can share plaintext, replace an unsigned message or create a new unsigned envelope. Application policy must require a signature when authorship matters.

Binary is canonical. For text transfer use exactly one of the ASCII prefixes `keys.pub/1/signed `, `keys.pub/1/signature `, `keys.pub/1/encrypted ` (each ends in one space), followed by unpadded canonical Base64url of the whole object. Allow one optional ending LF or CRLF. Reject noncanonical re-encoding. Treat the prefix solely as a routing hint. Validate against the operation chosen by the caller. Limit pasted armor to 16 MiB and use binary file streams for larger inputs.

## Review and acceptance

- An empty unsigned single-recipient object is 111 bytes. Empty signed content for two recipients is 425 bytes. Exercise these cases and chunk boundaries at minus one, exact and plus one for both modes. Confirm byte-identical text including CRLF, non-ASCII and a terminal NUL.
- Reject swapped, removed or added slots, a changed flag or length, wrong recipient, reordered chunks, extra or missing final tags, or a copied encrypted signature presented as standalone. Verify the [fixed content signature](conformance/vectors.json) and reject a one-byte change to the input.
- Count and length are public. The header omits recipient names but offers no anonymity guarantee. A copied object can be replayed. Treat messages as data, never as commands. Decryption after recipient-key compromise is possible for recorded traffic. Rotation limits future exposure after senders learn the new epoch. This file protocol does not provide forward secrecy, group membership consensus or post-quantum protection.
- Require independent implementations to agree on HPKE and full multi-chunk ciphertext vectors before freezing this profile. The [encrypted fixture](conformance/vectors.json) contains one signed chunk with the 13-byte message and two HPKE slots. The recipient private keys are consecutive 32-byte runs starting at hex `40` and `e0`. The second key models a second recipient. The header is 175 bytes, the encrypted chunk including tag is 263 bytes and the full object is 438 bytes. The test opens the same CryptoKit example in Rust with each key. Randomized encapsulations will differ on fresh encryption.
