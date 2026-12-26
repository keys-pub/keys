// Independent interoperability fixture writer for macOS 26+. All secrets are public test data.
// ML-DSA signatures and HPKE ciphertexts vary across runs. Never use these seeds in an app.
import CryptoKit
import Foundation

func seed(_ n: UInt8) -> Data { Data(repeating: n, count: 32) }
func domain(_ label: String) -> Data { Data(("keys.pub/" + label + "\0").utf8) }
func hash(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }
func number(_ n: Int) -> Data { withUnsafeBytes(of: UInt64(n).bigEndian) { Data($0) } }
func signing(_ n: UInt8) throws -> MLDSA65.PrivateKey {
    try MLDSA65.PrivateKey(seedRepresentation: seed(n), publicKey: nil)
}
func recipient(_ n: UInt8) throws -> XWingMLKEM768X25519.PublicKey {
    try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed(n), publicKey: nil).publicKey
}
func authorities(_ start: UInt8) throws -> [MLDSA65.PrivateKey] {
    try (start...start+2).map(signing).sorted {
        $0.publicKey.rawRepresentation.lexicographicallyPrecedes($1.publicKey.rawRepresentation)
    }
}
func descriptor(_ keys: [MLDSA65.PrivateKey]) -> Data {
    keys.reduce(Data()) { $0 + $1.publicKey.rawRepresentation }
}
func identity(_ keys: [MLDSA65.PrivateKey]) -> Data {
    hash(domain("identity") + Data([1]) + descriptor(keys))
}
func working(_ n: UInt8) throws -> Data {
    try signing(n).publicKey.rawRepresentation + recipient(n+1).rawRepresentation
}
func keyID(_ sk: MLDSA65.PrivateKey) -> Data {
    hash(domain("signer") + sk.publicKey.rawRepresentation)
}
func record(_ role: String, _ sk: MLDSA65.PrivateKey, _ body: Data) throws -> Data {
    let p = keyID(sk) + Data([1]) + body
    return try p + sk.signature(for: domain(role) + p)
}

let original = try authorities(1)
let replacement = try authorities(6)
let alice = identity(original)
let bobRoots = try authorities(14)
let bob = identity(bobRoots)
func history(_ id: Data, _ keys: [MLDSA65.PrivateKey], _ seq: Int, _ prev: Data,
             _ op: UInt8, _ arg: Data) throws -> Data {
    let p = id + Data([1, 3]) + number(seq) + prev + Data([op]) + arg
    let input = domain("history") + p
    return try p + keys[0].signature(for: input) + keys[1].signature(for: input)
}
func head(_ frame: Data) -> Data { hash(domain("head") + frame.dropLast(2 * 3309)) }
let events: [(UInt8, Data)] = try [
    (5, working(4)), (2, Data("example.org".utf8)), (3, number(2)),
    (1, Data(0..<16) + Data("alice".utf8)), (7, descriptor(replacement) + working(9)),
    (6, working(19)), (4, Data())
]
var chain = [Data]()
for (i, event) in events.enumerated() {
    let prev = chain.last.map(head) ?? seed(0)
    chain.append(try history(alice, i < 5 ? original : replacement, i+1, prev, event.0, event.1))
}
let epoch = head(chain[0])
let bobCreate = try history(bob, bobRoots, 1, seed(0), 5, working(17))
let countOne = Data([0, 1])
let request = Data([1]) + seed(21) + countOne + alice
let requestHash = hash(domain("batch-request") + request)
let receipt = try record("witness-batch", signing(11), requestHash + countOne + number(1) + epoch)
let message = Data("Hello, Keys!\n".utf8)
func signature(_ binding: Data?, _ mode: UInt8, over data: Data = message) throws -> Data {
    let sk = try signing(4)
    var body = sk.publicKey.rawRepresentation + alice + epoch
    body += Data([mode]) + (binding ?? seed(0)) + number(data.count) + hash(data)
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
    "identity": alice.base64EncodedString(), "history": chain.map { $0.base64EncodedString() },
    "heads": chain.map { head($0).base64EncodedString() }, "bobCreate": bobCreate.base64EncodedString(),
    "witness": receipt.base64EncodedString(), "message": String(decoding: message, as: UTF8.self),
    "detached": signature(nil, 0).base64EncodedString(),
    "attachment": descriptorBytes.base64EncodedString(), "blob": blob.base64EncodedString(),
    "boundaries": boundaries,
    "archive": archive(message, signed: true, recipients: [18,5]).base64EncodedString(),
    "emptyArchive": archive(Data(), signed: false, recipients: [18]).base64EncodedString()
]
let json = try JSONSerialization.data(withJSONObject: examples, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
print(String(decoding: json, as: UTF8.self))
