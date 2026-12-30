# Signed introductions

**A small web of trust.** Bob has directly compared Alice's owner key and trusts her to check contributors to the Orchard project. Carol gives him her contact and an introduction from Alice. He can verify both offline. His UI can now say “Alice checked Carol’s key for Orchard”. This is different from “I compared Carol’s key”, “GitHub served a claim” and “I approved Carol's phone for this group”.

Anyone can introduce a contact they have directly checked. Each reader chooses whom to trust for each purpose. There is no required directory, social graph, global score, permanent chain of delegated trust or witness quorum. A one-key owner can issue or withdraw an introduction without enrolling a device.

Track signed introductions and site claims in the same [typed history table](history.md#state-transitions). An introduction requires its own type, opening, subject and review. A claim or its withdrawal cannot satisfy any of these checks.

## What the owner attests

Alice has personally compared the exact [owner checkpoint](history.md#comparing-checkpoints) with Carol, has agreed a local handle for that binding in a particular scope, and has Carol's permission to disclose it for that purpose. Show Alice and Carol the handle, scope, identity, checkpoint, intended recipient and forwarding risk before disclosure. Require affirmative consent over a private authenticated route. The signature attests to Alice's check. It supplies no cryptographic proof of consent, legal identity or exclusive account ownership. Neither side may substitute a claim, another introduction or a matching label for direct comparison.

This design borrows the [OpenPGP distinction between certification and introducer trust](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.3.21). An edge in the graph does not convey the right to issue another edge on Bob's behalf. Bob may separately compare Carol and add his own trust rule later.

## Private opening

Use [I3 binary conventions](history.md#binary-conventions). Issuer and subject are distinct I3 owners. `s(x)` is one length octet followed by exact lowercase ASCII. Each scope and handle is 1–64 bytes of `a-z`, digits or interior hyphens, beginning and ending with a letter or digit. No display-name normalization or hierarchical scope matching. Compare bytes exactly. Treat these as opaque labels meaningful in the issuer's namespace. Never interpret them as URLs, account names or application commands.

```
opening = salt[32] || subjectI[48] || u64(subjectSequence) || subjectHead[48]
          || s(scope) || s(handle)
T       = H(D("introduction") || issuerI[48] || 03 || opening)
```

Generate a fresh random salt per introduction. Bound the opening to 140–266 bytes. Alice writes a single Introduce (`09`) with T in her [owner journal](devices.md#one-writer). Her contact file discloses activity and a commitment. Send the exact opening, current issuer bundle and subject bundle privately as three selected objects. For a single portable object use the following canonical binary framing.

```
introduction = 03 || u32(issuerBytes) || issuerBundle ||
                    u32(subjectBytes) || subjectBundle || u16(openingBytes) || opening
```

Require each [contact bound](history.md#contact-exchange), the opening bound and exact EOF. At most 7,952,375 bytes. Retain both complete signed snapshots in their histories. Include no private device or Archive evidence for either person. An envelope needs no additional signature. Its outer lengths and version are routing hints. Never fetch an implicit dependency. A recipient can forward the opening. Transport privacy is a separate responsibility. The public history cannot hide event counts or the link between an introduction and withdrawal. Keep contact labels, reliance choices and lists of readers off the chain.

## Bob's decision

1. Validate framing and both histories privately. Compute T over the **opaque bytes**. Require the matching Introduce in the verified issuer prefix before reading any opening field. Parse exactly, compare the expected subjects, require distinct owners, an existing nonzero subject sequence and the exact authenticated subject head at that position. Check both pinned public keys where known. A site commitment can never satisfy this test.
2. Apply [prefix comparison](history.md#comparing-checkpoints) for both owners against what Bob already knows. Do not let a stale export reverse a withdrawal, retirement, conflict or local block. Preserve valid later closures even when reliance is denied. Reject a malformed composite as a unit. Independently received valid bundles always remain usable for withdrawals.
3. Keep the signed statement as evidence of the **exact prefix only**. Apply all verified registry updates independently. Show both observed heads, the certified checkpoint and the latest known withdrawal status. An extension can preserve evidence of Carol's owner at that earlier point. It cannot make Alice's assertion cover any device, Archive key, changed label, history fork or replacement identity. Without reliable signing time there is no proof of when Alice checked.
4. For the label “introduced”, require live, undisputed histories, active T, a directly compared issuer, a local explicit trust entry matching the exact issuer key and scope, and the exact requested handle. Never treat an introduced issuer as directly compared. If two owners claim the same handle, show the separate bindings and require review. Never pick by popularity, recency or path count.
5. Bob can review a document with this qualified attribution. Keep signature validity and the signer's grant status separate. No introduction can pin a contact automatically, grant issuer authority, approve a device, choose an Archive recipient, admit a member, authorize a direct chat, change an administrator or repair ownership. Require the ordinary decision for each. A later direct comparison is independent evidence.

## Withdrawal

Alice appends WithdrawIntroduction (`0a`) naming the active T, even if the opening is lost. Share the new history privately. No site or other signer is required. Bob suppresses current reliance on learning of withdrawal, either retirement, conflict, a relevant block or removing his own trust rule. Preserve prior evidence with its status. Withdrawal changes neither a direct comparison nor a separately obtained introduction. A stale offline reader may miss it indefinitely. Carol can stop sharing or request withdrawal. Only Alice can edit her history. For a different handle, purpose or successor identity use a new comparison and fresh commitment.

For higher-risk decisions compare directly again. Never require a global clock or a periodic account login. See [synthetic examples and checks](conformance/README.md).
