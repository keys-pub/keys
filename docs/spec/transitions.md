# Changing algorithms without a central switch

A broken chat implementation, a lost device and a loss of confidence in the identity hash call for different responses. First identify which checks can still be trusted. Stop affected operations locally. Preserve independent evidence and require fresh verification at the boundary that failed. This applies equally to a conventional result, AI-assisted research, a bad provider or a compromised update.

## Format registry

The protocol family is **Keys.pub Protocol 2**. It has five independent one-byte registries. I3 and S3 use `03`. C2, A2 and D2 use `02` in their own contexts. Equality of those numbers has no meaning. Codes `00` and `01` never select earlier readers. Reserved absent values in a specific field, such as the unsigned Archive marker, have only their stated meaning.

| Family | Draft entry | Authenticated selection | Other inputs required |
| --- | --- | --- | --- |
| Identity I3 | `03` | ID derivation, public history with mandatory registry, commitments, private permissions and pairing | SHA-384, HMAC-SHA-384 and ML-DSA-65 |
| Document S3 | `03` | Signed header after K, followed by I3 | I3 for authority, ML-DSA-65 and SHA-384 |
| Archive A2 | `02` | Private recipient certificate and Archive header after magic, followed in the header by `00` or S3 | Hybrid HPKE, SHA-384 and chunk AEAD. I3 for new recipients. S3 for signed contents. |
| Chat C2 | `02` | Policy, credential, signed package extensions, GroupContext, application payload and Commit class | I3, MLS 1.0 with proposed suite `0x0020`, SHA-384 and attachment AEAD |
| [Delivery D2](delivery.md) | `02` | Per-hop signed request and authenticated channel exchange | Private route, ML-DSA-65, SHA-384, replay-protected channel and applicable object checks |

Reject I2 contacts, grants, signatures, credentials and policy selectors. I3 binds the padded registry into every signed prefix and head. Never synthesize padding, translate a pin or strip the registry. An emergency block on HMAC-SHA-384 disables I3 and its dependent authorizations. An opaque D2 route checks its own dependencies separately. Reject the earlier S2 suffix format, including an A2 signature selector of `02`. S3 changes the document layout. A2 already has a field for selecting its signed interior. The unsigned Archive layout is unchanged. D2 only controls network admission. Its cutoff must never prevent opening an independently safe saved file.

Implement only these reviewed combinations. The registry identity is part of each typed dispatch. The document and credential each carry their own format followed by the issuer format. The content domain and signed mode distinguish documents from Archive interiors. The authenticated Archive header and slot context cover its exact selection. The policy hash pins the chat format into the group ID. An MLS or HPKE algorithm code is never an application format. Never infer a combination from similar key sizes, a text marker, a peer preference or which verification succeeds.

A future change to parsing, cryptographic inputs, authority or acceptance rules needs a new entry in the affected registry and an explicit review of every cross-format combination. No arbitrary algorithm lists, peer negotiation, dual interpretation or trial decryption. Unknown formats are unavailable. Reject unknown identity operations and permission kinds. A bounded Archive public key in an understood [private Archive certificate](devices.md#private-permissions) is opaque to an I3 reader. Recording a grant or revocation never requires invoking an unavailable KEM. No assumption that a future algorithm will fit an existing envelope.

### Dependency inventory

Track dependencies by operation, including shared libraries, hardware providers, storage, software signatures, transport authentication and recovery media. Maintain the mapping locally so it can be used without loading suspect code. Follow [NIST's crypto agility guidance](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final).

| Concern | Minimum affected work |
| --- | --- |
| D2 or channel-only failure | Cancel affected tickets, reservations, transfers and network retries. Restore only with new authorization and fresh session state. Keep independent offline actions available. |
| A C2-only implementation or framing defect | Stop C2 and related transfers. Preserve independently safe I3 contacts, documents and Archives. |
| A2-only wrapping defect | Stop A2 recipient selection, sealing and ordinary opening. Preserve unaffected identity and chat operations. |
| ML-DSA-44-specific issue | Reassess C2 leaf authentication. Distinguish a particular parameter set from a shared algorithm or implementation. |
| ML-DSA-65 or a shared signing component | Stop affected grants, documents, claims, introductions, upload routes and dependent conversations. Evaluate the whole signature family and software trust path. |
| X-Wing, its components, shared HPKE or chunk provider | Review both C2 and A2. A hybrid construction does not obviate that review. Do not silently remove a component. |
| HMAC-SHA-384 | Stop I3 authorization and issuance. Assess privacy of past snapshots, the PRF provider, HKDF consumers and the application and transport implementations that share it. |
| SHA-384 | IDs, contact links, registry tags, commitment openings, fingerprints, signed document digests, credential bindings, policy IDs, MLS hashes, HKDF-SHA384, file bindings and delivery commitments all require assessment. If their safety is uncertain stop all five. |

Changing a parameter set alone cannot solve a family-wide failure. Even a distinct provider can share compromised update or hardware dependencies. Never rely on an affected digest to authenticate its own replacement.

## Local policy

Each installed format and dependency has a local permission and monotonically increasing revision. Effective permission is the intersection of supported reviewed combinations, allowed dependencies, operation-specific rules and contact decisions. An unavailable provider never triggers fallback. Offline duration cannot expire permission. Package lifetimes and attachment retention are object-specific.

- **Advisories are information.** Review evidence from independent sources. A file, signed announcement, website, update notice, owner or contact cannot change this decision on a peer. No kill switch, polling service, standing witnesses, clock lease or required connectivity.
- **Block on this device.** Explicit authenticated local action by registry and version, dependency or affected identity. It must work with the old provider absent, without recomputing a fingerprint or consulting a remote authority. Suppress trusted results. Cancel dependent operations and retry handles. Mark blocked conversations closed to new traffic, remove queued releases and pending attachment secrets. Keep independent capabilities available. Notify other devices through user-selected routes. They can miss a warning indefinitely.
- **Undo requires review.** An authenticated false-alarm decision can re-enable a reviewed component. It cannot resume abandoned live secrets, roll back an owner, erase tombstones, unsupersede contacts or revive stale approvals. For actual loss of trust leave it blocked.

### Commit and restore

1. Every preparation captures revisions of **all** dependencies, session generation, exact identity and grant selections, input, audience, public checkpoint and applicable protected private revisions. Recheck under the same serialization as policy changes before private-key use, commit, output, display and retry. A block followed by re-enable still invalidates prior work. A failed write, uncertain state or saturated revision denies affected operations. Bytes already released remain outside control.
2. Persist blocks, supersession and retired records, exact key pins, fork evidence, credentials, verification secrets, registration decisions and approvals, observed heads, withdrawals, owner journal and completed migrations against rollback separately from ordinary restorable vault contents. For each purpose persist accepted successor bindings and explicit exclusions. Never order versions by numeric comparison alone. An earlier file cannot silently reinstall an excluded format or key.
3. If state cannot be proven current after restore, hold affected decisions. Re-establish policy locally, compare again, rebuild applicable trust and follow [writer recovery](devices.md#one-writer). Never restore MLS secrets, upload tickets, reservations, pending attachments or a stale writer as live. Reinstallation is no evidence of freshness. New unrelated identities can be created on a clean device.

### One release check

Use one local decision for a history export, private permission or handoff, document, disclosure, Archive, membership change, Welcome, message or file handoff. Record exactly the required facts at approval. Include the action and mode, immutable input and output references, session, authority and dependency revisions, exact signer, grant, destination and reviewed audience as applicable. For chat include the group ID, kind, parent or installed result point as appropriate, endpoint memberships and any one-use reservation. Ignore unrelated changes only when they cannot change the decision.

For [network uploads](delivery.md#exchange) bind the route, session, direction, destination, exact object, grant, limits and deadline. Reserve and recheck independently at each hop. Repeat the applicable application decision before sending the request, before body bytes and before final use. A Ready proves capacity was granted at one instant. A later block, withdrawal, dispute or audience change still stops dependent work. A spool can only recheck its own authority.

Immediately before private use, installation, release, display or retry, under the relevant lock, require all of the following.

1. The expected phase, operation and approved bytes match. Initial authorization is consumed once. A retry identifies a previously committed output and the same authorized destination. Recheck current session authorization after lock or restart.
2. Every dependency is permitted at its recorded revision. Every required **current** permission, membership and local decision still holds. Recompute from durable state including the exact private certificates, continuous registration through the checked contact, dependencies and withdrawals. A matching public checkpoint alone is insufficient. Apply the action’s own time, fork, withdrawal, audience, completeness and evidence rules. For an authorized transition check its parent at installation and bind any subsequent output to its accepted result. Never let a transition invalidate its own required removal.
3. Commit state, consumed handle and immutable output or its protected reference before handoff. A competing block or change must be serialized before or after this decision. On doubt stop, retain obligations and report why. Reapproval cannot revive an expired package, abandoned secret or discarded branch.

For a conversation, persist or reconstruct a **decision revision** for each relevant change to the verified removal and return journal, private permission and public contact views, missing proofs, active holds and audience. Serialize it with the group and outbox. The installed MLS point alone cannot identify these facts. A change that invalidates an approval cannot make it valid again by later disappearing. After a lock or restart require a fresh local session authorization for the exact committed bytes.

For each individual Welcome slot, message, attachment descriptor, encrypted object, proof response or retry, reload the current facts inside that same decision. Resolve the applicable removals and any outstanding proof requests. Check the original lineage and membership instances, current recipient, author, kind, policy and reservation. A newly verified expulsion can block an otherwise unchanged installed result. Apply the operation's own permission to cleanup, bounded proof exchange and catch-up so that a hold on content cannot block its remedy. No retry may select a new audience. Keep the durable decision and irreversible handoff ordered with incoming changes. A background queue capable of sending later must run the check again immediately before it releases bytes.

These are local checks. They neither prove a remote recipient has accepted an item nor require an online freshness service. An older signed history may still be examined as evidence. Historical verification does not authorize a new use.

## Changing one purpose

Install an independently reviewed implementation with authenticated distribution and rollback prevention. Removable media is sufficient. Check the actual software and provider through a route independent of any weakened primitive. If those dependencies are uncertain, use a clean device. Software availability never repins a contact.

- **Document only.** A future signer format explicitly compatible with an unaffected identity and grant can be used after local approval. Keep historical signatures in their own format. Recompute a signature only from verified originals with deliberate new intent.
- **Archive only.** Generate fresh recipient material, privately certify it under the new selector if supported by the identity format, compare the new grant and retire affected grants for future use. Re-encrypt only independently trusted originals to selected recipients. Earlier ciphertext retains its earlier exposure. Do not auto-wrap an existing file key.
- **Chat only.** Verify unaffected owners and device grants. Agree the new format and exact audience over an independent route. Create a fresh MLS group ID with new device packages, consents and keys under the new rules. Confirm the outcome, close the old group to sends and record a local boundary. Do not export ratchets, propagate old messages or reopen the old format. Retaining the owner pins is safe only when their dependencies are unaffected. Ordinary device change and partition repair within C2 do not require this migration.

No successor format is allocated by these procedures. A future policy that cannot preserve a boundary must replace the larger affected unit. A contact's ID survives a chat or file change only when the identity contract remains safe and supported.

## Replacing an identity

A changed owner, owner compromise, unresolved history conflict or loss of trust in I3 requires a new identity. This works even with the old cryptographic code completely disabled.

1. Quarantine the old record by opaque local handle and previously stored display data. Never require an old signature, key conversion, recovery message from an affected account, proof posted at a website or computation under the old provider.
2. On a clean device create a fresh owner using independent trusted software and keys. Establish a fresh contact over a channel whose authentication does not depend on the old trust. Compare the full new key, format, ID, sequence and head on both trusted displays. Explicitly decide which person to associate. Unknown or ambiguous identity stays unconfirmed.
3. Commit the exact new binding and permanent supersession of the old record atomically. Revoke old handles. A signature by an older, still trusted owner can supply context but cannot replace the comparison. Retire old credentials if safe. Their cooperation is optional.
4. Repeat per device and contact. Reissue desired site claims with new openings. Reconfirm introductions, device grants, Archive recipients and group memberships independently. Do not transfer an administrator seat, trust rule, badge or a direct thread. Establish fresh conversations when their authentication was affected. Keep the old evidence visibly separate.

### Existing files and signatures

An allowed format and retained recipient secret may open an earlier Archive offline, even when its grant was later withdrawn. Enforce original tags, bounds and required signatures. Report historical authority separately. A known I3 failure can invalidate attribution even where independent file decryption is still possible. If a required check is unsafe or blocked, ordinary opening is unavailable. Isolate affected objects. Only a separately reviewed recovery reader may attempt safe local extraction. Never bypass a failed check, auto-render, sign or import recovered data. Some objects can become unrecoverable. No migration retracts a compromised copy.

## Required rehearsal before release

Run a planned chat-only change with the existing owner pin, then an Archive-only change with fresh grants. Exercise a real shared-dependency block across families, a prepared operation racing with a policy change, offline devices, conflicting notices, revision overflow, interrupted replacement, a stale backup and reinstallation. Physically disable the old provider. Verify independent replacement without touching the disabled code, old credentials or a network. Confirm that retired, withdrawn and blocked authorities remain unusable after restore. The [policy tests](conformance/README.md) model these decisions. They are not a second live format or a proof that a future algorithm will be adequate.
