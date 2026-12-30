// Independent interoperability fixture writer for macOS 26+. All secrets are public test data.
// ML-DSA signatures and HPKE ciphertexts vary across runs. Never use these seeds in an app.
import CryptoKit
import Foundation

func seed(_ n: UInt8) -> Data { Data(repeating: n, count: 32) }
func domain(_ label: String) -> Data { Data(("keys.pub/2/" + label + "\0").utf8) }
func hash(_ data: Data) -> Data { Data(SHA384.hash(data: data)) }
func number(_ n: Int) -> Data { withUnsafeBytes(of: UInt64(n).bigEndian) { Data($0) } }
func word(_ n: UInt32) -> Data { withUnsafeBytes(of: n.bigEndian) { Data($0) } }
func shortNumber(_ n: Int) -> Data { withUnsafeBytes(of: UInt16(n).bigEndian) { Data($0) } }

// CryptoKit exposes X-Wing and the file primitives. Use OpenSSL for ML-DSA-65
// so the fixture writer and Rust verifier have independent implementations.
// All temporary keys come from published test seeds.
let scratch = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: false,
                                        attributes: [.posixPermissions: 0o700])
defer { try? FileManager.default.removeItem(at: scratch) }

func openssl(_ arguments: String...) throws {
    let tool = Process()
    tool.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    tool.arguments = ["openssl"] + arguments
    tool.currentDirectoryURL = scratch
    try tool.run()
    tool.waitUntilExit()
    guard tool.terminationStatus == 0 else {
        fatalError("The fixture generator requires OpenSSL 3.5+ with ML-DSA-65 on PATH")
    }
}

struct TestSigner {
    let keyFile: String
    let publicKey: Data

    init(_ n: UInt8, leaf: Bool = false) throws {
        keyFile = "test-\(n)-\(leaf).der"
        let hex = String(repeating: String(format: "%02x", n), count: 32)
        try openssl("genpkey", "-algorithm", leaf ? "ML-DSA-44" : "ML-DSA-65", "-pkeyopt", "hexseed:" + hex,
                    "-outform", "DER", "-out", keyFile, "-outpubkey", "public.der")
        let der = try Data(contentsOf: scratch.appendingPathComponent("public.der"))
        // RFC 9881 ML-DSA SubjectPublicKeyInfo. Only raw pkEncode bytes go on wire.
        let prefix = leaf ? Data([
            0x30, 0x82, 0x05, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
            0x01, 0x65, 0x03, 0x04, 0x03, 0x11, 0x03, 0x82, 0x05, 0x21, 0x00
        ]) : Data([
            0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
            0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00
        ])
        precondition(der.count == prefix.count + (leaf ? 1312 : 1952) && der.starts(with: prefix))
        publicKey = Data(der.dropFirst(prefix.count))
    }

    func signature(for input: Data) throws -> Data {
        try input.write(to: scratch.appendingPathComponent("message"))
        try openssl("pkeyutl", "-sign", "-rawin", "-inkey", keyFile, "-keyform", "DER",
                    "-in", "message", "-out", "signature")
        let sig = try Data(contentsOf: scratch.appendingPathComponent("signature"))
        precondition(sig.count == 3309)
        return sig
    }
}

func recipient(_ n: UInt8) throws -> XWingMLKEM768X25519.PublicKey {
    try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed(n), publicKey: nil).publicKey
}

// The selectors have separate registries. Only this combination is allowed.
let i3: UInt8 = 3, s3: UInt8 = 3, a2: UInt8 = 2, c2: UInt8 = 2, d2: UInt8 = 2
func pack(_ fields: Data...) -> Data { fields.reduce(into: Data()) { $0.append($1) } }
func field(_ text: String) -> Data { Data([UInt8(text.utf8.count)]) + Data(text.utf8) }
func size(_ n: Int) -> Data { withUnsafeBytes(of: UInt32(n).bigEndian) { Data($0) } }
func identity(_ key: TestSigner) -> Data { hash(domain("identity") + Data([i3]) + key.publicKey) }
func keyID(_ key: TestSigner) -> Data { hash(domain("signer") + Data([i3]) + key.publicKey) }
func sign(_ role: String, _ key: TestSigner, _ prefix: Data) throws -> Data {
    try prefix + key.signature(for: domain(role) + prefix)
}

// Fixture-only deterministic private keys, nonces and fillers. An application
// generates all three independently with a CSPRNG. Only the HMAC layout is wire format.
func checkSecret(_ n: UInt8) -> Data { hash(domain("example-secret") + seed(n)) }
func registry(_ context: Data, devices: [Data]) -> Data {
    precondition(devices.count <= 8)
    let nonce = Data(hash(domain("example-nonce") + context).prefix(32))
    var slots = devices.map { cert -> Data in
        precondition(cert.count == 5360 && cert[49] == 1 && cert.prefix(48) == context.prefix(48))
        let key = SymmetricKey(data: cert.dropLast(3309).suffix(48))
        let input = pack(domain("device-slot"), context, nonce, grant(cert))
        return Data(HMAC<SHA384>.authenticationCode(for: input, using: key))
    }
    for i in slots.count..<8 {
        slots.append(hash(pack(domain("example-padding"), context, nonce, number(i))))
    }
    precondition(Set(slots).count == 8)
    return slots.sorted { $0.lexicographicallyPrecedes($1) }.reduce(into: nonce) { $0.append($1) }
}

struct Chain {
    let owner: TestSigner
    var contact: Data
    var heads: [Data] = []
    var previous: Data { heads.last ?? identity(owner) }
    init(_ key: TestSigner, devices: [Data] = []) throws {
        owner = key
        contact = identity(key) + Data([i3]) + key.publicKey
        try issue(1, Data(), devices: devices)
    }
    @discardableResult
    mutating func issue(_ op: UInt8, _ arg: Data, devices: [Data] = []) throws -> Data {
        let context = pack(identity(owner), Data([i3]), number(heads.count+1), previous)
        let p = pack(context, Data([op]), arg, registry(context, devices: devices))
        let frame = try sign("history", owner, p)
        contact += shortNumber(frame.count) + frame
        heads.append(hash(domain("head") + p))
        return previous
    }
}

let owner = try TestSigner(1), mac = try TestSigner(4), phone = try TestSigner(19)
let alice = identity(owner)
var a = try Chain(owner)
let g0 = a.previous
// Private statements are never appended to a contact. The grant reference
// covers the signed input, so a second valid signature has the same meaning.
func permission(_ owner: TestSigner, _ kind: UInt8, _ arg: Data) throws -> Data {
    try sign("permission", owner, pack(identity(owner), Data([i3, kind]), arg))
}
func grant(_ signed: Data) -> Data { hash(domain("grant") + signed.dropLast(3309)) }
func device(_ owner: TestSigner, _ key: TestSigner, _ rights: UInt8, _ check: UInt8) throws -> Data {
    try permission(owner, 1, pack(Data([rights]), key.publicKey, checkSecret(check)))
}
func archiveGrant(_ owner: TestSigner, _ custodian: Data, _ keySeed: UInt8) throws -> Data {
    try permission(owner, 2, Data([a2]) + custodian + recipient(keySeed).rawRepresentation)
}
let challenge = pack(keyID(mac), Data([i3]), alice, number(1), g0, Data([3]), seed(3))
let proof = try sign("enroll", mac, challenge)
let macGrant = try device(owner, mac, 3, 101), phoneGrant = try device(owner, phone, 2, 102)
let gm = grant(macGrant), gp = grant(phoneGrant)
let linked = try archiveGrant(owner, gm, 5)
let recovery = try archiveGrant(owner, g0, 20)

let bobOwner = try TestSigner(14), bobDevice = try TestSigner(17)
let bob = identity(bobOwner)
let bobGrant = try device(bobOwner, bobDevice, 3, 103)
let b = try Chain(bobOwner, devices: [bobGrant])
let gb = grant(bobGrant)
let carolOwner = try TestSigner(30), tablet = try TestSigner(31)
let carol = identity(carolOwner)
let tabletGrant = try device(carolOwner, tablet, 2, 104)
let c = try Chain(carolOwner, devices: [tabletGrant])
let replacement = try device(owner, TestSigner(21), 1, 105)
let gc = grant(tabletGrant)
let privateExamples: [String: Data] = try [
    "mac": macGrant, "phone": phoneGrant, "linked": linked, "recovery": recovery,
    "withdrawMac": permission(owner, 3, gm), "replacement": replacement,
    "withdrawRecovery": permission(owner, 3, grant(recovery)), "bob": bobGrant,
    "bobArchive": archiveGrant(bobOwner, gb, 18), "tablet": tabletGrant
]

let opening = pack(seed(44), carol, number(1), c.previous, field("orchard"), field("carol"))
let endorsement = hash(pack(domain("introduction"), alice, Data([i3]), opening))
try a.issue(9, endorsement, devices: [macGrant, phoneGrant])
let intro = pack(Data([i3]), size(a.contact.count), a.contact, size(c.contact.count), c.contact,
                 shortNumber(opening.count), opening)
try a.issue(10, endorsement, devices: [macGrant, phoneGrant])
try a.issue(11, Data(), devices: [phoneGrant, replacement])
try a.issue(3, Data())

// A separate owner history with synthetic accounts and no network I/O.
func claimExamples() throws -> [String: Any] {
    let signer = try TestSigner(40)
    let id = identity(signer)
    let gist = field(String(repeating: "ab", count: 16))
    let github = Data([1]) + number(9_007_199_254_740_993) + field("alice") + gist
    let gitlab = Data([2]) + number(42) + field("alice.dev") + number(7)
    let host = Data([3]) + field("example.org")
    let openings = [seed(45) + github, seed(46) + gitlab, seed(47) + host, seed(48) + github]
    let commits = openings.map { hash(domain("claim") + id + Data([i3]) + $0) }
    var chain = try Chain(signer)
    for entry in commits.prefix(3) { try chain.issue(4, entry) }
    try chain.issue(5, commits[0])
    try chain.issue(4, commits[3])
    try chain.issue(3, Data())
    return [
        "contact": chain.contact.base64EncodedString(),
        "openings": openings.map { $0.base64EncodedString() }
    ]
}

let message = Data("Hello, Keys!\n".utf8)
func signature(_ key: TestSigner, _ grant: Data, _ text: Data, archive: Data? = nil) throws -> Data {
    let binding = archive ?? Data(repeating: 0, count: 48)
    let p = pack(keyID(key), Data([s3, i3]), key.publicKey, alice, grant,
                 Data([archive == nil ? 0 : 1]), binding, number(text.count), hash(text))
    return try sign("content", key, p)
}
let chunkSize = 1_048_576
func chunks(_ input: Data, key: SymmetricKey, binding: Data, signedHeader: Data? = nil) throws -> Data {
    var out = Data()
    func seal(_ part: Data, index: Int, final: Bool) throws {
        let aad = domain("chunk") + binding + number(index) + Data([final ? 1 : 0])
        let nonce = try ChaChaPoly.Nonce(data: Data(repeating: 0, count: 4) + number(index))
        let box = try ChaChaPoly.seal(part, using: key, nonce: nonce, authenticating: aad)
        out += box.ciphertext + box.tag
    }
    // A signed Archive has one private header record before any original bytes.
    if let signedHeader {
        precondition(signedHeader.count == 5512)
        try seal(signedHeader, index: 0, final: false)
    }
    let start = signedHeader == nil ? 0 : 1
    let count = max(1, (input.count + chunkSize - 1) / chunkSize)
    for i in 0..<count {
        let end = min(input.count, (i + 1) * chunkSize)
        try seal(input[(i * chunkSize)..<end], index: start + i, final: i + 1 == count)
    }
    return out
}


// C2 application data and inputs to MLS. The transcript hashes are stand-ins.
func credential(_ issuer: TestSigner, _ endpoint: Data, leaf: UInt8) throws -> String {
    let publicKey = try TestSigner(leaf, leaf: true).publicKey
    let p = pack(keyID(issuer), Data([c2, i3]), endpoint, hash(publicKey))
    return try sign("mls-leaf", issuer, p).base64EncodedString()
}
let am = alice + gm, ap = alice + gp, bl = bob + gb, ct = carol + gc
let founders = [alice, bob].sorted { $0.lexicographicallyPrecedes($1) }
func policy(_ kind: UInt8, _ salt: UInt8) -> Data {
    pack(Data([c2, i3, kind]), seed(salt), Data([2]), founders[0], founders[1])
}
let direct = policy(0, 22), separate = policy(1, 24)
let group = hash(domain("mls-group") + direct)
let emptyPoint = Data(repeating: 0, count: 56)
func point(_ n: Int) -> Data { number(n) + Data(repeating: UInt8(80+n), count: 48) }
func offer(_ intent: UInt8, _ nonce: UInt8, _ rules: Data, _ base: Data,
           _ from: Data, _ by: Data, _ to: Data, _ audience: [Data],
           kind: UInt8? = nil, replacing: [Data] = []) -> [String: String] {
    let start = Data([c2, intent]) + seed(nonce)
    let resultKind: UInt8 = kind ?? (intent == 4 ? 1 : rules[2])
    var raw = pack(start, shortNumber(rules.count), rules, base, Data([resultKind]), from, by, to, shortNumber(audience.count))
    for e in audience.sorted(by: { $0.lexicographicallyPrecedes($1) }) { raw += e }
    precondition((intent == 5) == !replacing.isEmpty)
    if intent == 5 {
        raw += shortNumber(replacing.count)
        for e in replacing.sorted(by: { $0.lexicographicallyPrecedes($1) }) { raw += e }
    }
    let bound = start + hash(domain("invite") + raw)
    return ["offer": raw.base64EncodedString(), "binding": bound.base64EncodedString()]
}
let invites = [
    offer(0, 91, direct, emptyPoint, am, am, bl, [am, bl]),
    offer(3, 92, direct, point(1), am, am, ap, [am, bl, ap]),
    offer(4, 93, direct, point(3), ap, bl, ct, [ap, bl, ct]),
    offer(1, 94, separate, emptyPoint, ap, ap, bl, [ap, bl, ct]),
    offer(1, 95, separate, emptyPoint, ap, ap, ct, [ap, bl, ct])
]
let exchange = seed(37)
// Expanded direct conversation, now in group mode. Independent reservations.
let repairs = [
    offer(5, 37, direct, point(7), ap, ap, bl, [ap, bl, ct], kind: 1, replacing: [bl]),
    offer(5, 96, direct, point(7), ap, ap, bl, [ap, bl, ct], kind: 1, replacing: [bl, ct]),
    offer(5, 97, direct, point(7), ap, ap, ct, [ap, bl, ct], kind: 1, replacing: [bl, ct])
]
// Logical control payloads with synthetic ref and tag. No MLS secrets or keys.
let evictRef = Data(repeating: 98, count: 48), confirmation = Data(repeating: 99, count: 48)
let heads = pack(shortNumber(1), point(7), shortNumber(1), evictRef, confirmation)
let fetch = pack(point(7), point(7), shortNumber(1), evictRef)
let probe = pack(Data([c2, 7]), seed(38), group, ap, exchange, Data([1]), word(56), word(0), point(7))

func attachment(_ data: Data, id: UInt8) throws -> (Data, Data) {
    let prefix = Data([c2, 4]) + seed(id) + number(data.count) + number(1_800_000_000)
    let binding = hash(pack(domain("attachment"), group, point(7), ap, prefix))
    let key = SymmetricKey(size: .bits256)
    let blob = try chunks(data, key: key, binding: binding)
    let descriptor = prefix + key.withUnsafeBytes { Data($0) } + hash(blob)
    return (descriptor, blob)
}
let (descriptorBytes, blob) = try attachment(message, id: 23)
let boundaries = try [0, chunkSize-1, chunkSize, chunkSize+1].enumerated().map { i, size in
    try attachment(Data(repeating: 0xA5, count: size), id: UInt8(24+i)).0.base64EncodedString()
}

// The HPKE parameters in draft-ietf-mls-pq-ciphersuites-09, Table 2, row 0x0020.
let hpkeSuite = HPKE.Ciphersuite(kem: .XWingMLKEM768X25519, kdf: .HKDF_SHA384, aead: .chaChaPoly)

func archive(_ data: Data, signed: Bool, recipients: [UInt8]) throws -> Data {
    let key = SymmetricKey(size: .bits256)
    let a = Data("KEYS".utf8) + Data([a2, signed ? s3 : 0, UInt8(recipients.count)]) + number(data.count)
    var header = a
    for (i,n) in recipients.enumerated() {
        let info = domain("wrap") + a + Data([UInt8(i)])
        var wrapper = try HPKE.Sender(recipientKey: recipient(n), ciphersuite: hpkeSuite, info: info)
        header += wrapper.encapsulatedKey
        header += try wrapper.seal(key.withUnsafeBytes { Data($0) }, authenticating: a)
    }
    let binding = hash(domain("archive") + header)
    let signedHeader = try signed ? signature(mac, gm, data, archive: binding) : nil
    return try header + chunks(data, key: key, binding: binding, signedHeader: signedHeader)
}
// A private upload route, independent of all owner, device and MLS keys.
// The relay gets the opaque blob commitment, never the MLS descriptor.
func delivery(_ body: Data) throws -> [String: String] {
    let uploader = try TestSigner(91)
    let grant = pack(Data([d2, 3]), seed(92), seed(93), number(1_800_000_120))
    let challenge = grant + number(4096)
    let prefix = pack(grant, number(body.count), hash(body))
    let request = try sign("delivery", uploader, prefix)
    let ready = pack(Data([d2, 1]), seed(93), hash(domain("ready") + prefix))
    return ["publicKey": uploader.publicKey, "challenge": challenge, "request": request,
            "ready": ready].mapValues { $0.base64EncodedString() }
}
let examples: [String:Any] = try [
    "delivery": delivery(blob),
    "claims": claimExamples(),
    "signerID": keyID(mac).base64EncodedString(),
    "identity": alice.base64EncodedString(),
    "contact": a.contact.base64EncodedString(),
    "permissions": privateExamples.mapValues { $0.base64EncodedString() },
    "heads": a.heads.map { $0.base64EncodedString() },
    "bob": b.contact.base64EncodedString(), "carol": c.contact.base64EncodedString(),
    "proof": proof.base64EncodedString(),
    "pair": hash(domain("pair") + challenge + mac.publicKey).base64EncodedString(),
    "introduction": intro.base64EncodedString(),
    "message": String(decoding: message, as: UTF8.self),
    "firstSignature": signature(owner, g0, message).base64EncodedString(),
    "detached": signature(mac, gm, message).base64EncodedString(),
    "groupID": group.base64EncodedString(),
    "credentials": [
        credential(mac, am, leaf: 64), credential(bobDevice, bl, leaf: 65),
        credential(phone, ap, leaf: 66), credential(tablet, ct, leaf: 67),
        credential(phone, ap, leaf: 68), credential(bobDevice, bl, leaf: 69),
        credential(tablet, ct, leaf: 70)
    ],
    "invitations": invites,
    "text": (Data([c2, 1]) + seed(76) + Data("Hello, group!".utf8)).base64EncodedString(),
    "repairs": repairs, "probe": probe.base64EncodedString(),
    "sync": ["heads": heads.base64EncodedString(), "fetch": fetch.base64EncodedString()],
    "attachment": descriptorBytes.base64EncodedString(), "blob": blob.base64EncodedString(),
    "boundaries": boundaries,
    "archive": archive(message, signed: true, recipients: [18,5,20]).base64EncodedString(),
    "signedEmpty": archive(Data(), signed: true, recipients: [18]).base64EncodedString(),
    "emptyArchive": archive(Data(), signed: false, recipients: [18]).base64EncodedString()
]
let json = try JSONSerialization.data(withJSONObject: examples, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
print(String(decoding: json, as: UTF8.self))
