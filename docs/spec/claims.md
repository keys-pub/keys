# Keys.pub Protocol 2 · public claims

Alice can link her Protocol 2 identity to a public GitHub Gist, a GitLab personal snippet or a page on her own HTTPS host. Bob can check the post directly with that site. To withdraw the link Alice signs one more history event. Bob can learn of the withdrawal from a contact file even if the site has disappeared.

Three questions have independent answers.

| Question | Evidence | Limit |
| --- | --- | --- |
| Did this owner sign the link? | A valid Claim and its matching disclosure | The account could belong to someone else. |
| Did the named site serve it? | A direct check of the exact public resource, its account metadata where applicable and its contents | This records one observation through the site and HTTPS. An operator, collaborator or compromised account may also be able to post. |
| Have I verified this person? | My own [comparison with the owner](history.md#comparing-checkpoints) | Neither a site nor a signature can perform this step for me. |

A [one-key identity](history.md#start-with-one-key) can publish, verify and withdraw claims. Only the owner signs claim events. A private [introduction](introductions.md) is a different operation. The public snapshots travel with the contact. Never attach private permissions or disclose V in a site proof. An old post can still prove the original association against a later compatible history. Never let that post restore an earlier signer or approve a newly installed key.

Claims are optional and public by choice. No keys.pub account, central registry, verifier service, witness or scheduled refresh is involved. Users can exchange IDs, contacts and evidence directly. Only checking a site's current response requires reaching it. A file or screenshot alone cannot establish what that site served.

## Signed commitment

Use the [history conventions](history.md#binary-conventions), including big-endian integers, domain separation and the full 48-byte digest. The owner signs one ordinary [Claim frame](history.md#state-transitions) with argument C. The frame binds C to the identity, version, event position and predecessor. There is no second signature over the post.

```
s(x)    = u8(byteLength(x)) || ASCII(x)
opening = salt[32] || site[1] || fields
C       = H(D("claim") || I[48] || 03 || opening)
```

Generate a fresh independent random salt for every new Claim. Keep the opening for later publication. Only C is the event argument. Refresh the registry for this event too. Someone with the file can see claim activity and link a withdrawal to it. The salt helps keep undisclosed names and locations from being easily guessed from that file. Posting discloses this opening, the full ID, owner public key and entire public history to anyone who can copy it. Multiple posts with the same I are linkable. Never include private permissions, device or Archive keys, withdrawal notices for those keys, other openings, local labels or secrets.

| Site byte | Subject and location | Exact fields |
| --- | --- | --- |
| `01` | GitHub.com user and Gist | `u64(userID) \|\| s(login) \|\| s(gistID)` |
| `02` | GitLab.com user and personal snippet | `u64(userID) \|\| s(username) \|\| u64(snippetID)` |
| `03` | HTTPS host serving one fixed path | `s(host)` |

- Numeric IDs are positive unsigned 64-bit integers. Read exact decimal digits, including values above 2⁵³. Reject signs, fractions, exponent notation, overflow and leading zeros. Never pass them through floating point.
- GitHub logins have 1–39 lowercase ASCII letters, digits or single interior hyphens. A Gist ID is 1–64 lowercase hexadecimal digits with any leading zeros preserved. GitLab usernames have 1–64 lowercase ASCII letters, digits or interior `.`, `-`, `_` with alphanumeric ends.
- A host is a public ASCII DNS name with at least two labels, at most 253 bytes overall and 1–63 bytes per label. Allow lowercase letters, digits and interior hyphens. Require a final label of letters only. Exclude `xn--` labels, literal addresses, trailing dots, ports, credentials and URL syntax. The claim describes the ability to publish at this host and path only. It confers no authority over other paths, subdomains or DNS.
- Fold ASCII A–Z to lowercase for entered and observed account names and host names only. Restrict this profile to the forms above. Never normalize signed bytes. Require exact lengths, a known site byte, no extra fields and EOF. The maximum opening is 287 bytes. Reject unsupported inputs instead of guessing a service.

## Public post

Write exactly the following ASCII line. The spaces are single bytes `20` hex. Allow no line ending or one final LF or CRLF. Base64url is canonical and unpadded. The middle field is the complete [self-contained ID](history.md#contact-exchange), containing the Claim and every event through the current head at the time of export.

```
keys.pub/2/claim <full> <Base64url(opening)>
```

The angle brackets are placeholders. No BOM, padding, comments, extra lines, embedded whitespace or markup. Bound the logical post to 5,301,827 bytes including any line ending. A proof contains everything needed for offline signature verification. Its location comes from the authenticated opening. No address in the data triggers an automatic fetch.

### One Gist, one proof

[GitHub limits content per file](https://docs.github.com/en/rest/gists/gists#get-a-gist). Keep one Gist and one logical proof even for a long history. Only the file layout changes. The signed data, offline checks and withdrawal stay the same.

1. Compute the exact ASCII line without a final newline. Its size is `17 + fullBytes + 1 + ceil(4 × openingBytes / 3)`. Include the proposed record in `fullBytes`. Show total bytes, file count, remaining space and the complete disclosure **before signing**. Require room for CRLF within the post bound. With one Create followed by claim-sized events the full ID grows from 996,165 bytes at entry 192 to 1,001,340 at 193. Shorter Update events can shift the boundary. Measure exact bytes.
2. Split from byte zero into consecutive **999,998-byte** pieces. Only the final piece may be shorter. It must be nonempty. For one piece keep `keys-pub.txt`. Otherwise use exactly `keys-pub-01-of-02.txt`, `keys-pub-02-of-02.txt` and so on, with one-based index and total as two decimal digits. Require 2–6 pieces. The [largest full ID](history.md#contact-exchange) with the largest opening still fits in six. Allow one additional LF or CRLF per file, at most 1,000,000 bytes including that ending.
3. Use one complete response for the selected Gist. Require exactly the names implied by the actual file count, matching object keys and embedded filenames. Reject missing, duplicate, surplus, truncated, empty or wrongly sized pieces. Check original UTF-8 byte size before stripping at most one allowed ending per file. Require ASCII with no remaining CR or LF. Check the running total before allocation. Concatenate by numeric index, ignoring JSON order. Never mix revisions or follow a raw or continuation URL.
4. Run the ordinary single-line verifier once on the entire result, including its signed opening, expected locator and local withdrawal checks. A fragment conveys no status. Offline readers can accept all the named files or the assembled line. A valid older prefix may still omit a later withdrawal.

### Publish

1. Choose the identity and site. For GitHub create a public Gist in the site's own UI with one file named `keys-pub.txt` containing temporary text. For GitLab create a public personal snippet the same way. Obtain the final resource ID first. For HTTPS choose the exact host and path below.
2. Read the public account and resource metadata using the selected adapter. Show the normalized handle, numeric user ID, site, exact locator, identity ID and disclosure warning for explicit review. Apply the [size and disclosure check](#one-gist-one-proof), allowing for CRLF and the new record. GitLab and HTTPS always use one file. If a service cannot carry a complete post, share contact updates directly. For an offline owner transfer only public inputs and compare them on trusted displays.
3. Generate the opening. Use the [single owner journal](history.md#state-transitions) to commit the exact Claim and opening before export. After an interruption resume that event. Never sign a competing successor. A signed event is independent of whether posting succeeds.
4. Export the line or the complete set of named Gist files. Replace the placeholder and any old parts together in one revision of that resource using the site's own publishing tools. Re-fetch it as a public reader and require a match to this exact I, R and C. If posting fails, retry at the same location with the same opening and a complete current history. For a new location issue a new Claim. The client never needs site credentials.

### Check a site

The user selects a service and resource ID or host, or reviews a verified disclosure and explicitly approves its exact destination. Construct only the requests below from validated fields. Never infer an account from a URL, search result, display name, comment, fork source or local label. Check any separately expected owner, handle, account number, resource and C. Show differences explicitly. A reissued name or a renamed account requires a new claim.

| Service | Anonymous HTTPS GET | Required observation |
| --- | --- | --- |
| [GitHub Gist](https://docs.github.com/en/rest/gists/gists#get-a-gist) | `https://api.github.com/gists/{gistID}` with `Accept: application/vnd.github+json` and an identifying User-Agent | Exact `id`, `public == true`, `owner.type == "User"`, exact [`owner.id`](https://docs.github.com/en/rest/users/users#get-a-user-using-their-id) and normalized `owner.login`. Require the [complete file set](#one-gist-one-proof), each with `truncated == false`, matching `filename`, string `content` and integer `size` equal to its byte count. Reject top-level truncation. |
| [GitLab personal snippet](https://docs.gitlab.com/api/snippets/) | `https://gitlab.com/api/v4/snippets/{snippetID}`, then the same URL plus `/raw`, then the metadata again | Require matching numeric `id`, [public visibility](https://docs.gitlab.com/user/snippets/#snippet-visibility), explicit `project_id == null`, `imported == false`, active `author.state`, exact `author.id`, normalized `author.username` and `file_name == "keys-pub.txt"`. Require identical checked fields and `updated_at` across the two reads. Use the raw body only. Reject ambiguous file selection. |
| HTTPS host | `https://{host}/keys-pub-claim.txt` | Exact host, port 443, exact path and raw body. No query or fragment. No other host or alternate path is equivalent. |

Use normal HTTPS certificate and hostname validation. Require a fresh request with cache revalidation, HTTP 200, no redirects, no credentials, cookies, client certificates, scripts, remote includes or response-supplied URLs. Check resolved addresses and the actual connected peer. Allow only public unicast destinations, never loopback, private, link-local or special-use networks. Reject unsafe address changes, including after DNS resolution. Fail closed if the network stack cannot enforce these rules. Bound the entire check to 30 seconds, each decoded GitHub response including JSON metadata to 8 MiB, other metadata responses to 7 MiB and each logical post as above. Enforce bounds while streaming, including after decompression. Stop on timeout or rate limits. Do not log post contents or identifiers to telemetry.

Treat API JSON as untrusted transport. Require valid UTF-8, correct types, no duplicate object keys and at most 32 nested containers. Require every listed field except the top-level GitHub truncation flag, which must be false if present. Discard unrelated fields. If a site changes its API or denies anonymous access, report an unavailable check. Do not fall back to scraping pages or requesting credentials.

## Verification and revocation

1. **Authenticate first.** Check [local policy](transitions.md#local-policy), bound the transport and split the exact line. Decode the full ID with the ordinary bundle reader. Verify every frame before interpreting its body. Decode at most 287 opaque opening bytes. Compute C using the verified I and require an exact `04` for C in the supplied history **before** interpreting the opening. Parse the authenticated fields, consuming all bytes. No claim text, contact update or network action follows from a malformed envelope.
2. **Compare histories.** Use the [same prefix rules](history.md#comparing-checkpoints) for all valid evidence, including contacts learned through files. Keep the longest verified extension for the same profile, I and exact R, with durable withdrawal and conflict records even for an unconfirmed contact whose evidence has been saved. Preserve both sides of a fork and freeze. A different identity cannot update a pin. Recheck registered devices against every accepted snapshot. Apply a valid history independently of whether its site still matches. Never apply a partial bundle. Check the starting snapshot and local policy again at commit and display.
3. **Decide using all known events.** Blocked profiles, unresolved forks, retirement and known withdrawal preclude a positive current result. For an active C, require every signed field to match the direct observation and requested location. An older post may still match if it is an authenticated prefix of the latest known history and C remains active there. A positive result applies only to the owner and the account or site checked. A change in a claim never approves a new grant or binds a replacement identity.
4. **Present separate results.** Show the signed status and its sequence and head, the site observation with exact account, resource and local check time, and the independent contact status. Distinguish a live match, a missing or mismatched post, and an unavailable or unperformed check. A previously cached match is historical. If offline, show the last observation as such. Offer an explicit recheck. No guarantee of freshness, exclusivity, ongoing control or real-world identity follows. Several identities may claim the same account. Never auto-pin, merge contacts, change a recipient, grant group access or accept migration on this basis.

**Withdraw.** Select C from the verified owner's history and append `05 || C` as opcode and argument. Only an active C in that history is eligible. No opening, site access or site consent is required. Persist first, then share the updated file or full ID directly with peers. If possible, replace the post with the same opening and a current history that includes the withdrawal, or remove it. A copy of the old post cannot revive a known withdrawal. Reclaiming even the same account and location needs a new salt, C and signature. Keep a separate status per C. Retirement closes every claim.

**If something goes wrong.** Deletion, account loss, an HTTP error and a bad response never create or undo a signed withdrawal. Anyone who sees only an old prefix can miss a withdrawal indefinitely. Exchange the latest history independently when it matters. On owner loss or compromise follow [owner recovery](devices.md#losing-a-device). Site access cannot replace a lost signing key. A [replacement identity](transitions.md#replacing-an-identity) must make fresh claims. Never restore trust or a withdrawn claim from an older backup.

See the [macOS workflow](macos.md#public-claims) and [offline conformance checks](conformance/README.md).
