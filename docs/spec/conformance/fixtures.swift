// Independent interoperability fixture writer for macOS 26+. All secrets are public test data.
// ML-DSA signatures and HPKE ciphertexts vary across runs. Never use these seeds in an app.
import CryptoKit
import Foundation

func seed(_ n: UInt8) -> Data { Data(repeating: n, count: 32) }
func domain(_ label: String) -> Data { Data(("keys.pub/" + label + "\0").utf8) }
func hash(_ data: Data) -> Data { Data(SHA384.hash(data: data)) }
func number(_ n: Int) -> Data { withUnsafeBytes(of: UInt64(n).bigEndian) { Data($0) } }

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
func authorities(_ start: UInt8) throws -> [TestSigner] {
    try (start...start+2).map(TestSigner.init).sorted {
        $0.publicKey.lexicographicallyPrecedes($1.publicKey)
    }
}
func descriptor(_ keys: [TestSigner]) -> Data {
    keys.reduce(Data()) { $0 + $1.publicKey }
}
func identity(_ keys: [TestSigner]) -> Data {
    hash(domain("identity") + Data([1]) + descriptor(keys))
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
let original = try authorities(1)
let replacement = try authorities(6)
let alice = identity(original)
let bobRoots = try authorities(14)
let bob = identity(bobRoots)
func approvals(_ signers: [TestSigner], _ label: String, _ prefix: Data) throws -> Data {
    let input = domain(label) + prefix
    return try signers[0].signature(for: input) + signers[1].signature(for: input)
}
func history(_ id: Data, _ keys: [TestSigner], _ seq: Int, _ prev: Data,
             _ op: UInt8, _ arg: Data) throws -> Data {
    let p = id + Data([1, 3]) + number(seq) + prev + Data([op]) + arg
    return try p + approvals(keys, "history", p)
}
func head(_ frame: Data) -> Data { hash(domain("head") + frame.dropLast(2 * 2420)) }
let events: [(UInt8, Data)] = try [
    (5, working(4)), (2, Data("example.org".utf8)), (3, number(2)),
    (1, Data(0..<16) + Data("alice".utf8)), (7, descriptor(replacement) + working(9)),
    (6, working(19)), (4, Data())
]
var chain = [Data]()
for (i, event) in events.enumerated() {
    let prev = chain.last.map(head) ?? alice
    chain.append(try history(alice, i < 5 ? original : replacement, i+1, prev, event.0, event.1))
}
let epoch = head(chain[0])
let leafKey = try TestSigner(33).publicKey
let credential = try record("mls-leaf", TestSigner(4), alice + epoch + hash(leafKey))
let bobCreate = try history(bob, bobRoots, 1, bob, 5, working(17))

// These status signatures use only fixed release key slots and the exact bytes.
let releaseKeys = try authorities(50)
func status(_ serial: Int, _ issued: Int, _ migrate: Int, _ stop: Int) throws -> Data {
    var q = Data([3, 1, 1]) + number(serial) + number(issued)
    q += number(migrate) + number(stop)
    return try q + approvals(releaseKeys, "profile-status", q)
}
let scheduled = try status(7, 1_800_000_000, 1_800_086_400, 1_800_172_800)
let emergency = try status(8, 1_800_003_600, 0, 0)

// FE is a test double for the future profile. No production successor is assigned.
let successor = try authorities(53)
let moveFrame = try history(bob, bobRoots, 2, head(bobCreate), 8, Data([0xfe]) + descriptor(successor))
let acceptance = Data([1]) + descriptor(bobRoots) + moveFrame.dropLast(2 * 2420)
let testApprovals = try approvals(successor, "accept-move", acceptance)
let countOne = Data([0, 1])
let request = Data([1]) + seed(21) + countOne + alice
let requestHash = hash(domain("batch-request") + request)
let receipt = try record("witness-batch", TestSigner(11), requestHash + countOne + number(1) + epoch)
let message = Data("Hello, Keys!\n".utf8)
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
    "signerID": keyID(TestSigner(4)).base64EncodedString(),
    "scheduled": scheduled.base64EncodedString(), "emergency": emergency.base64EncodedString(),
    "move": moveFrame.base64EncodedString(), "testApprovals": testApprovals.base64EncodedString(),
    "identity": alice.base64EncodedString(), "history": chain.map { $0.base64EncodedString() },
    "heads": chain.map { head($0).base64EncodedString() }, "bobCreate": bobCreate.base64EncodedString(),
    "witness": receipt.base64EncodedString(), "credential": credential.base64EncodedString(),
    "message": String(decoding: message, as: UTF8.self),
    "detached": signature(nil, 0).base64EncodedString(),
    "attachment": descriptorBytes.base64EncodedString(), "blob": blob.base64EncodedString(),
    "boundaries": boundaries,
    "archive": archive(message, signed: true, recipients: [18,5]).base64EncodedString(),
    "emptyArchive": archive(Data(), signed: false, recipients: [18]).base64EncodedString()
]
let json = try JSONSerialization.data(withJSONObject: examples, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
print(String(decoding: json, as: UTF8.self))
