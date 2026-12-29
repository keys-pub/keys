// Independent interoperability fixture writer for macOS 26+. All secrets are public test data.
// ML-DSA signatures and HPKE ciphertexts vary across runs. Never use these seeds in an app.
import CryptoKit
import Foundation

func seed(_ n: UInt8) -> Data { Data(repeating: n, count: 32) }
func domain(_ label: String) -> Data { Data(("keys.pub/" + label + "\0").utf8) }
func hash(_ data: Data) -> Data { Data(SHA384.hash(data: data)) }
func number(_ n: Int) -> Data { withUnsafeBytes(of: UInt64(n).bigEndian) { Data($0) } }
func shortNumber(_ n: Int) -> Data { withUnsafeBytes(of: UInt16(n).bigEndian) { Data($0) } }

// CryptoKit exposes X-Wing and the file primitives. Use OpenSSL for ML-DSA-44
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
        fatalError("The fixture generator requires OpenSSL 3.5+ with ML-DSA-44 on PATH")
    }
}

struct TestSigner {
    let keyFile: String
    let publicKey: Data

    init(_ n: UInt8) throws {
        keyFile = "test-\(n).der"
        let hex = String(repeating: String(format: "%02x", n), count: 32)
        try openssl("genpkey", "-algorithm", "ML-DSA-44", "-pkeyopt", "hexseed:" + hex,
                    "-outform", "DER", "-out", keyFile, "-outpubkey", "public.der")
        let der = try Data(contentsOf: scratch.appendingPathComponent("public.der"))
        // RFC 9881 ML-DSA-44 SubjectPublicKeyInfo. Only raw pkEncode bytes go on wire.
        let prefix = Data([
            0x30, 0x82, 0x05, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
            0x01, 0x65, 0x03, 0x04, 0x03, 0x11, 0x03, 0x82, 0x05, 0x21, 0x00
        ])
        precondition(der.count == prefix.count + 1312 && der.starts(with: prefix))
        publicKey = Data(der.dropFirst(prefix.count))
    }

    func signature(for input: Data) throws -> Data {
        try input.write(to: scratch.appendingPathComponent("message"))
        try openssl("pkeyutl", "-sign", "-rawin", "-inkey", keyFile, "-keyform", "DER",
                    "-in", "message", "-out", "signature")
        let sig = try Data(contentsOf: scratch.appendingPathComponent("signature"))
        precondition(sig.count == 2420)
        return sig
    }
}

func recipient(_ n: UInt8) throws -> XWingMLKEM768X25519.PublicKey {
    try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed(n), publicKey: nil).publicKey
}
func identity(_ owner: TestSigner) -> Data {
    hash(domain("identity") + Data([1]) + owner.publicKey)
}
func working(_ n: UInt8) throws -> Data {
    try TestSigner(n).publicKey + recipient(n+1).rawRepresentation
}
func keyID(_ sk: TestSigner) -> Data {
    hash(domain("signer") + sk.publicKey)
}
func record(_ role: String, _ sk: TestSigner, _ body: Data) throws -> Data {
    let p = keyID(sk) + Data([1]) + body
    return try p + sk.signature(for: domain(role) + p)
}

let zeroDigest = Data(repeating: 0, count: 48)
let owner = try TestSigner(1)
let alice = identity(owner)
let bobOwner = try TestSigner(14)
let bob = identity(bobOwner)
func history(_ owner: TestSigner, _ seq: Int, _ prev: Data,
             _ op: UInt8, _ arg: Data) throws -> Data {
    let p = identity(owner) + Data([1]) + number(seq) + prev + Data([op]) + arg
    return try p + owner.signature(for: domain("history") + p)
}
func head(_ frame: Data) -> Data { hash(domain("head") + frame.dropLast(2420)) }
let created = try history(owner, 1, alice, 1, working(4))
let rotated = try history(owner, 2, head(created), 2, working(19))
let retired = try history(owner, 3, head(rotated), 3, Data())
let chain = [created, rotated, retired]
let epoch = head(created)
let leafKey = try TestSigner(33).publicKey
let credential = try record("mls-leaf", TestSigner(4), alice + epoch + hash(leafKey))
let bobCreate = try history(bobOwner, 1, bob, 1, working(17))

// Every frame has one owner signature. Prefixes ending at a frame boundary
// are valid historical copies, including the one before the rotation.
var contact = alice + Data([1]) + owner.publicKey
for frame in chain {
    contact += shortNumber(frame.count)
    contact += frame
}

// A separate owner history, with synthetic public accounts and no network I/O.
func claimExamples() throws -> [String: Any] {
    func field(_ value: String) -> Data { Data([UInt8(value.utf8.count)]) + Data(value.utf8) }
    let signer = try TestSigner(40)
    let id = identity(signer)
    let gist = field(String(repeating: "ab", count: 16))
    let github = Data([1]) + number(9_007_199_254_740_993) + field("alice") + gist
    let gitlab = Data([2]) + number(42) + field("alice.dev") + number(7)
    let host = Data([3]) + field("example.org")
    let openings = [seed(45) + github, seed(46) + gitlab, seed(47) + host, seed(48) + github]
    let commitments = openings.map { hash(domain("claim") + id + Data([1]) + $0) }
    let events: [(UInt8, Data)] = [
        (1, try working(41)), (4, commitments[0]), (4, commitments[1]), (4, commitments[2]),
        (6, try working(43)), (5, commitments[0]), (4, commitments[3]), (3, Data())
    ]
    var bundle = id + Data([1]) + signer.publicKey
    var prev = id
    var nextEpoch = Data()
    for (i, event) in events.enumerated() {
        let frame = try history(signer, i+1, prev, event.0, event.1)
        bundle += shortNumber(frame.count) + frame
        prev = head(frame)
        if event.0 == 6 { nextEpoch = prev }
    }
    let leaf = try TestSigner(49).publicKey
    let successor = try record("mls-leaf", TestSigner(43), id + nextEpoch + hash(leaf))
    return [
        "contact": bundle.base64EncodedString(),
        "successor": successor.base64EncodedString(),
        "openings": openings.map { $0.base64EncodedString() }
    ]
}

let message = Data("Hello, Keys!\n".utf8)

// One ML-DSA key signs the initial history, a document and a site link.
// Installing an independent working pair preserves the original identity.
func oneKeyExamples() throws -> [String: Any] {
    let signer = try TestSigner(60)
    let id = identity(signer)
    let first = try history(signer, 1, id, 1, Data())
    let opening = seed(63) + Data([3, 11]) + Data("example.net".utf8)
    let c = hash(domain("claim") + id + Data([1]) + opening)
    let claim = try history(signer, 2, head(first), 4, c)
    let extended = try history(signer, 3, head(claim), 2, working(61))
    let withdrawal = try history(signer, 4, head(extended), 5, c)
    var bundle = id + Data([1]) + signer.publicKey
    for frame in [first, claim, extended, withdrawal] {
        bundle += shortNumber(frame.count) + frame
    }
    var body = signer.publicKey + id + head(first) + Data([0])
    body += zeroDigest + number(message.count) + hash(message)
    let signed = try record("content", signer, body)
    return [
        "contact": bundle.base64EncodedString(),
        "detached": signed.base64EncodedString(),
        "group": try oneKeyGroup(signer, head(first)),
        "opening": opening.base64EncodedString()
    ]
}

// Three one-key identities. These are Keys inputs to MLS, not an MLS transcript.
func oneKeyGroup(_ a: TestSigner, _ firstEpoch: Data) throws -> [String: Any] {
    let b = try TestSigner(64)
    let c = try TestSigner(65)
    let b1 = try history(b, 1, identity(b), 1, Data())
    let c1 = try history(c, 1, identity(c), 1, Data())
    let b2 = try history(b, 2, head(b1), 6, working(66))
    func bundle(_ owner: TestSigner, _ frames: [Data]) -> String {
        var contact = identity(owner) + Data([1]) + owner.publicKey
        for frame in frames { contact += shortNumber(frame.count) + frame }
        return contact.base64EncodedString()
    }
    func certify(_ owner: TestSigner, _ issuer: TestSigner, _ epoch: Data, _ leaf: UInt8) throws -> String {
        let key = try TestSigner(leaf).publicKey
        return try record("mls-leaf", issuer, identity(owner) + epoch + hash(key)).base64EncodedString()
    }
    let founders = [identity(a), identity(b)].sorted { $0.lexicographicallyPrecedes($1) }
    let policy = Data([1, 0]) + seed(74) + Data([2]) + founders[0] + founders[1]
    let groupID = hash(domain("mls-group") + policy)
    let roster = (founders + [identity(c)]).sorted { $0.lexicographicallyPrecedes($1) }
    func invitation(_ id: UInt8, _ rules: Data, _ author: TestSigner) -> String {
        var invite = Data([1, 5]) + seed(id) + shortNumber(rules.count) + rules
        invite += identity(author) + shortNumber(roster.count)
        for member in roster { invite += member }
        return invite.base64EncodedString()
    }
    // A different choice with the same people. Use fresh leaves for all three.
    let separate = Data([1, 1]) + seed(77) + Data([2]) + founders[0] + founders[1]
    let text = Data([1, 1]) + seed(76) + Data("Hello, group!".utf8)
    return try [
        "bob": bundle(b, [b1, b2]), "carol": bundle(c, [c1]),
        "aliceAB": certify(a, a, firstEpoch, 68),
        "bobAB": certify(b, b, head(b1), 69),
        "aliceAC": certify(a, a, firstEpoch, 70),
        "carolAC": certify(c, c, head(c1), 71),
        "carolABC": certify(c, c, head(c1), 72),
        "bobSuccessor": certify(b, TestSigner(66), head(b2), 73),
        "groupID": groupID.base64EncodedString(),
        "invitation": invitation(75, policy, b),
        "separate": [
            "groupID": hash(domain("mls-group") + separate).base64EncodedString(),
            "inviteBob": invitation(78, separate, a),
            "inviteCarol": invitation(79, separate, a),
            "alice": certify(a, a, firstEpoch, 80),
            "bob": certify(b, b, head(b1), 81),
            "carol": certify(c, c, head(c1), 82)
        ],
        "text": text.base64EncodedString()
    ]
}

func signature(_ binding: Data?, _ mode: UInt8, over data: Data = message) throws -> Data {
    let sk = try TestSigner(4)
    var body = sk.publicKey + alice + epoch
    body += Data([mode]) + (binding ?? zeroDigest) + number(data.count) + hash(data)
    return try record("content", sk, body)
}

let chunkSize = 1_048_576
func chunks(_ input: Data, key: SymmetricKey, binding: Data) throws -> Data {
    var out = Data()
    let count = max(1, (input.count + chunkSize - 1) / chunkSize)
    for i in 0..<count {
        let end = min(input.count, (i + 1) * chunkSize)
        let part = input[(i * chunkSize)..<end]
        let aad = domain("chunk") + binding + number(i) + Data([i + 1 == count ? 1 : 0])
        let nonce = try ChaChaPoly.Nonce(data: Data(repeating: 0, count: 4) + number(i))
        let box = try ChaChaPoly.seal(part, using: key, nonce: nonce, authenticating: aad)
        out += box.ciphertext + box.tag
    }
    return out
}

// Model the application bytes inside MLS. These fixtures do not encode MLS frames.
let founders = [alice, bob].sorted { $0.lexicographicallyPrecedes($1) }
let policy = Data([1, 0]) + seed(22) + Data([2]) + founders[0] + founders[1]
let group = hash(domain("mls-group") + policy)

// In this example the first founder invites Carol and names the second as committer.
let carol = try identity(TestSigner(34))
let roster = (founders + [carol]).sorted { $0.lexicographicallyPrecedes($1) }
var invitation = Data([1, 5]) + seed(35) + shortNumber(policy.count) + policy
invitation += founders[1] + shortNumber(roster.count)
for id in roster { invitation += id }

// Keys extension_data on a replacement KeyPackage. The transcript hash is a stand-in.
let target = number(7) + Data(repeating: 36, count: 48)
let exchange = seed(37)
let repair = Data([1]) + group + target + alice + exchange
let probe = Data([1, 7]) + seed(38) + group + exchange + Data([1]) + number(0)

func attachment(_ data: Data, id: UInt8) throws -> (Data, Data) {
    let prefix = Data([1, 4]) + seed(id) + number(data.count) + number(1_800_000_000)
    let binding = hash(domain("attachment") + group + number(7) + alice + prefix)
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
    let a = Data("KEYS".utf8) + Data([1, signed ? 1 : 0, UInt8(recipients.count)]) + number(data.count)
    var header = a
    for (i,n) in recipients.enumerated() {
        let info = domain("wrap") + a + Data([UInt8(i)])
        var wrapper = try HPKE.Sender(recipientKey: recipient(n), ciphersuite: hpkeSuite, info: info)
        header += wrapper.encapsulatedKey
        header += try wrapper.seal(key.withUnsafeBytes { Data($0) }, authenticating: a)
    }
    let binding = hash(header)
    let plaintext = try signed ? data + signature(binding, 1, over: data) : data
    return try header + chunks(plaintext, key: key, binding: binding)
}
let examples: [String:Any] = try [
    "oneKey": oneKeyExamples(),
    "claims": claimExamples(),
    "signerID": keyID(TestSigner(4)).base64EncodedString(),
    "contact": contact.base64EncodedString(),
    "identity": alice.base64EncodedString(), "history": chain.map { $0.base64EncodedString() },
    "heads": chain.map { head($0).base64EncodedString() }, "bobCreate": bobCreate.base64EncodedString(),
    "credential": credential.base64EncodedString(),
    "invitation": invitation.base64EncodedString(),
    "repair": repair.base64EncodedString(), "probe": probe.base64EncodedString(),
    "message": String(decoding: message, as: UTF8.self),
    "detached": signature(nil, 0).base64EncodedString(),
    "attachment": descriptorBytes.base64EncodedString(), "blob": blob.base64EncodedString(),
    "boundaries": boundaries,
    "archive": archive(message, signed: true, recipients: [18,5]).base64EncodedString(),
    "emptyArchive": archive(Data(), signed: false, recipients: [18]).base64EncodedString()
]
let json = try JSONSerialization.data(withJSONObject: examples, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
print(String(decoding: json, as: UTF8.self))
