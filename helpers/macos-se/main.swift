// vault-se-helper: the macOS agent's Secure Enclave keys (docs/m7-plan.md).
//
//   vault-se-helper create DIR   enrollment: read the KEM seed (1–64 bytes) on
//                                stdin, create the SE identity key and the SE
//                                key-agreement key, seal the seed to the latter
//                                with HPKE (RFC 9180), write the three files
//                                (0600) to DIR, print the identity point (65
//                                bytes) on stdout. Refuses if DIR has keys.
//   vault-se-helper serve DIR    the agent's runtime: frames on stdin/stdout,
//                                the TPM broker's format (crates/agent/src/
//                                broker.rs): request `op u8 ‖ len u32 ‖ body`,
//                                response `status u8 ‖ len u32 ‖ body`.
//                                POINT (1, empty) → 65-byte point
//                                SEED (2, empty, once) → the seed
//                                SIGN_MSG (7, 1..64 KiB) → DER ECDSA-P256-SHA256
//                                over the message, which must be one of the two
//                                things the agent signs (signable()); anything
//                                else is refused, so the pipe is no general
//                                signing oracle
//                                Anything else ends the session (exit 3).
//
// Runs as root under launchd: a user with no console session can't create
// SE keys (the M7 probe). It never prints key material; errors name a code.
import CryptoKit
import Foundation

let identFile = "se-ident.blob"
let kemFile = "se-kem.blob"
let seedFile = "se-seed.hpke"
let hpkeInfo = Data("openvault vault-se-helper kem seed v1".utf8)
let suite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256
let maxFrame = 64 * 1024

let opPoint: UInt8 = 1
let opSeed: UInt8 = 2
let opSignMsg: UInt8 = 7
let statusOK: UInt8 = 0
let statusFailed: UInt8 = 3

func fail(_ msg: String, _ code: Int32 = 2) -> Never {
    FileHandle.standardError.write(Data("vault-se-helper: \(msg)\n".utf8))
    exit(code)
}

func accessControl() -> SecAccessControl {
    var err: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, &err)
    else { fail("access control") }
    return ac
}

func writePrivate(_ dir: String, _ name: String, _ data: Data) {
    let tmp = dir + "/" + name + ".tmp"
    let fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0o600)
    if fd < 0 { fail("\(tmp): cannot create (errno \(errno))") }
    let ok = data.withUnsafeBytes { p in write(fd, p.baseAddress, p.count) == p.count }
    if !ok || fsync(fd) != 0 { close(fd); unlink(tmp); fail("\(tmp): write failed") }
    close(fd)
    if rename(tmp, dir + "/" + name) != 0 { unlink(tmp); fail("\(name): rename failed") }
}

func readAll(_ h: FileHandle, max: Int) -> Data {
    var out = Data()
    while true {
        let chunk = h.availableData
        if chunk.isEmpty { break }
        out.append(chunk)
        if out.count > max { fail("input too long") }
    }
    return out
}

func create(_ dir: String) {
    for f in [identFile, kemFile, seedFile] where FileManager.default.fileExists(atPath: dir + "/" + f) {
        fail("\(dir) already holds Secure Enclave keys")
    }
    var seed = readAll(FileHandle.standardInput, max: 64)
    defer { seed.resetBytes(in: 0..<seed.count) }
    if seed.isEmpty { fail("no seed on stdin") }
    do {
        let ident = try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl())
        let kem = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: accessControl())
        var sender = try HPKE.Sender(recipientKey: kem.publicKey, ciphersuite: suite, info: hpkeInfo)
        let sealed = try sender.seal(seed)
        writePrivate(dir, identFile, ident.dataRepresentation)
        writePrivate(dir, kemFile, kem.dataRepresentation)
        writePrivate(dir, seedFile, sender.encapsulatedKey + sealed)
        FileHandle.standardOutput.write(ident.publicKey.x963Representation)
    } catch {
        fail("create: Secure Enclave error", 3)
    }
}

struct Keys {
    let ident: SecureEnclave.P256.Signing.PrivateKey
    let kem: SecureEnclave.P256.KeyAgreement.PrivateKey
    let sealed: Data
}

func load(_ dir: String) -> Keys {
    func read(_ f: String) -> Data {
        guard let d = FileManager.default.contents(atPath: dir + "/" + f) else { fail("\(f): missing") }
        return d
    }
    do {
        return Keys(
            ident: try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: read(identFile)),
            kem: try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: read(kemFile)),
            sealed: read(seedFile))
    } catch {
        fail("load: Secure Enclave error", 3)
    }
}

func readExact(_ n: Int) -> Data? {
    var out = Data()
    while out.count < n {
        let chunk = FileHandle.standardInput.readData(ofLength: n - out.count)
        if chunk.isEmpty { return nil }
        out.append(chunk)
    }
    return out
}

func reply(_ status: UInt8, _ body: Data) {
    var out = Data([status])
    var len = UInt32(body.count).bigEndian
    out.append(Data(bytes: &len, count: 4))
    out.append(body)
    FileHandle.standardOutput.write(out)
}

// What the agent signs, and nothing else: its own messages
// (`crypto::ident::signing_input`: "openvault/ident/v1" ‖ u16 label length ‖
// label ‖ message, label non-empty), and the TLS 1.3 client CertificateVerify
// content (RFC 8446 §4.4.3: 64 × 0x20 ‖ context string ‖ 0 ‖ the transcript
// hash, 32 or 48 bytes; the vault speaks TLS 1.3 only).
let identDomain = Data("openvault/ident/v1".utf8)
let tlsPrefix = Data(repeating: 0x20, count: 64) + Data("TLS 1.3, client CertificateVerify".utf8) + Data([0])

func signable(_ m: Data) -> Bool {
    if m.starts(with: identDomain) {
        let rest = m.dropFirst(identDomain.count)
        guard rest.count >= 2 else { return false }
        let n = Int(rest[rest.startIndex]) << 8 | Int(rest[rest.startIndex + 1])
        return n > 0 && rest.count >= 2 + n
    }
    if m.starts(with: tlsPrefix) {
        let h = m.count - tlsPrefix.count
        return h == 32 || h == 48
    }
    return false
}

func serve(_ dir: String) {
    let k = load(dir)
    var seedGiven = false
    while true {
        guard let head = readExact(5) else { exit(0) }  // clean end of stream
        let op = head[head.startIndex]
        let len = head.dropFirst().reduce(0) { ($0 << 8) | Int($1) }
        if len > maxFrame { fail("frame too long", 3) }
        guard let body = len == 0 ? Data() : readExact(len) else { fail("short frame", 3) }
        switch op {
        case opPoint where body.isEmpty:
            reply(statusOK, k.ident.publicKey.x963Representation)
        case opSeed where body.isEmpty && !seedGiven:
            seedGiven = true
            let encLen = 65  // uncompressed P-256 point
            guard k.sealed.count > encLen else { reply(statusFailed, Data()); continue }
            let enc = k.sealed.prefix(encLen)
            let ct = k.sealed.dropFirst(encLen)
            do {
                var r = try HPKE.Recipient(
                    privateKey: k.kem, ciphersuite: suite, info: hpkeInfo, encapsulatedKey: Data(enc))
                var seed = try r.open(Data(ct))
                reply(statusOK, seed)
                seed.resetBytes(in: 0..<seed.count)
            } catch {
                reply(statusFailed, Data())
            }
        case opSignMsg where !body.isEmpty && !signable(body):
            reply(statusFailed, Data())
        case opSignMsg where !body.isEmpty:
            do {
                reply(statusOK, try k.ident.signature(for: body).derRepresentation)
            } catch {
                reply(statusFailed, Data())
            }
        default:
            fail("protocol violation (op \(op))", 3)
        }
    }
}

let args = CommandLine.arguments
guard args.count == 3, ["create", "serve"].contains(args[1]) else {
    fail("usage: vault-se-helper create|serve DIR")
}
if !SecureEnclave.isAvailable { fail("no Secure Enclave on this Mac", 3) }
if args[1] == "create" { create(args[2]) } else { serve(args[2]) }
