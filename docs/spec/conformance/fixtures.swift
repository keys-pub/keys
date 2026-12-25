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
let bobEpoch = head(bobCreate)
let receipt = try record("witness", signing(11), alice + seed(21) + number(1) + epoch)
let message = Data("Hello, Keys!\n".utf8)
func signature(_ binding: Data?, _ mode: UInt8, over data: Data = message) throws -> Data {
    let sk = try signing(4)
    var body = sk.publicKey.rawRepresentation + alice + epoch
    body += Data([mode]) + (binding ?? seed(0)) + number(data.count) + hash(data)
    return try record("content", sk, body)
}
func offer(_ owner: Data, _ ownerEpoch: Data, _ signer: UInt8, _ ephemeral: UInt8,
           _ challenge: UInt8) throws -> Data {
    var body = owner + ownerEpoch + alice + epoch + seed(challenge)
    body += try recipient(ephemeral).rawRepresentation
    return try record("offer", signing(signer), body)
}
let offers = try [offer(bob, bobEpoch, 17, 12, 22), offer(alice, epoch, 4, 13, 23)]
let issued = 1_800_000_000
let prekeyBody = try bob + bobEpoch + number(issued) + recipient(25).rawRepresentation
let prekey = try record("prekey", signing(17), prekeyBody)
let request = alice + epoch + bob + bobEpoch + seed(26) + number(issued + 60)
let take = try record("take", signing(4), request)
let sessionPrekey = try record("prekey", signing(17),
    bob + bobEpoch + number(issued) + recipient(29).rawRepresentation)
let sessionHandle = hash(domain("prekey-handle") + sessionPrekey.dropLast(3309))
let initialDH = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: seed(28))
let parties = alice + epoch + bob + bobEpoch
let transcript = Data([1]) + parties + initialDH.publicKey.rawRepresentation + sessionHandle
let sessionID = hash(domain("session-id") + transcript)
let roots = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: seed(27)),
    salt: sessionID, info: domain("session-init"), outputByteCount: 64)

enum Delivery: UInt8 {
    case archive = 1, live = 3, queued = 5, invite = 9
}
func envelope(_ delivery: Delivery) throws -> Data {
    let key = SymmetricKey(size: .bits256)
    let recipients: [UInt8]
    let mode: UInt8
    let data = delivery == .invite ? transcript + seed(27) : message
    switch delivery {
    case .archive: recipients = [18]; mode = 1
    case .live: recipients = [12, 13]; mode = 2
    case .queued: recipients = [25]; mode = 3
    case .invite: recipients = [29]; mode = 4
    }
    let a = Data("KEYS".utf8) + Data([1, delivery.rawValue, UInt8(recipients.count)]) + number(data.count)
    var header = a
    for (i,n) in recipients.enumerated() {
        let handle: Data
        switch delivery {
        case .archive: handle = seed(24)
        case .live: handle = hash(domain("handle") + offers[i].dropLast(3309))
        case .queued: handle = hash(domain("prekey-handle") + prekey.dropLast(3309))
        case .invite: handle = sessionHandle
        }
        let info = domain("wrap") + a + Data([UInt8(i)]) + handle
        var wrapper = try HPKE.Sender(recipientKey: recipient(n),
            ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, info: info)
        header += handle + wrapper.encapsulatedKey
        header += try wrapper.seal(key.withUnsafeBytes { Data($0) }, authenticating: a)
    }
    let binding = hash(header)
    let plaintext = try data + signature(binding, mode, over: data)
    let aad = domain("chunk") + binding + number(0) + Data([1])
    let box = try ChaChaPoly.seal(plaintext, using: key,
        nonce: ChaChaPoly.Nonce(data: Data(repeating: 0, count: 12)), authenticating: aad)
    return header + box.ciphertext + box.tag
}
let examples: [String:Any] = try [
    "identity": alice.base64EncodedString(), "history": chain.map { $0.base64EncodedString() },
    "heads": chain.map { head($0).base64EncodedString() }, "bobCreate": bobCreate.base64EncodedString(),
    "witness": receipt.base64EncodedString(), "message": String(decoding: message, as: UTF8.self),
    "detached": signature(nil, 0).base64EncodedString(), "offers": offers.map { $0.base64EncodedString() },
    "live": envelope(.live).base64EncodedString(), "archive": envelope(.archive).base64EncodedString(),
    "prekey": prekey.base64EncodedString(), "take": take.base64EncodedString(),
    "queued": envelope(.queued).base64EncodedString(),
    "sessionPrekey": sessionPrekey.base64EncodedString(), "sessionID": sessionID.base64EncodedString(),
    "sessionRoots": roots.withUnsafeBytes { Data($0).base64EncodedString() },
    "invite": envelope(.invite).base64EncodedString()
]
let json = try JSONSerialization.data(withJSONObject: examples, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
print(String(decoding: json, as: UTF8.self))
