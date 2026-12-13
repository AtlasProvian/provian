/// provian-se-sign - Secure Enclave P-256 key generation and signing CLI
///
/// Usage:
///   provian-se-sign --generate --key-alias <alias>
///     → Generates a P-256 key in the Mac Secure Enclave
///     → Outputs: { "publicKeyX": "<hex>", "publicKeyY": "<hex>" }
///
///   provian-se-sign --sign --hash <hex> --key-alias <alias>
///     → Signs a 32-byte hash with the SE key (Touch ID / password auth)
///     → Outputs: { "r": "<hex>", "s": "<hex>" }
///
/// The generated key is non-exportable - the private key never leaves
/// the Secure Enclave hardware. The public key coordinates can be used
/// to register a supported human-owned Mac as a PE signer. The relay caps
/// this signing path at hardware_partial until macOS platform attestation is
/// verifiable. Agent-owned devices remain software regardless of this key.
///
/// DEVICE REGISTRATION:
/// After generating a key, use the current human-device registration flow to
/// register the public key. Key possession proves signing capability only;
/// evidence verified by the relay determines the recorded attestation tier.

import Foundation
import Security
import LocalAuthentication
import CryptoKit

// MARK: - Helpers

func hexString(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

func dataFromHex(_ hex: String) -> Data? {
    let cleaned = hex.hasPrefix("0x") ? String(hex.dropFirst(2)) : hex
    guard cleaned.count % 2 == 0 else { return nil }
    var data = Data()
    var index = cleaned.startIndex
    while index < cleaned.endIndex {
        let nextIndex = cleaned.index(index, offsetBy: 2)
        guard let byte = UInt8(cleaned[index..<nextIndex], radix: 16) else { return nil }
        data.append(byte)
        index = nextIndex
    }
    return data
}

/// Extract raw X and Y coordinates from a SecKey P-256 public key.
/// The external representation is 04 || X (32 bytes) || Y (32 bytes).
func extractP256Coordinates(_ publicKey: SecKey) -> (x: Data, y: Data)? {
    var error: Unmanaged<CFError>?
    guard let data = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
        return nil
    }
    // Uncompressed point: 0x04 + 32 bytes X + 32 bytes Y = 65 bytes
    guard data.count == 65, data[0] == 0x04 else { return nil }
    let x = data[1..<33]
    let y = data[33..<65]
    return (x: Data(x), y: Data(y))
}

// MARK: - Key Tag

func keyTag(for alias: String) -> String {
    "ai.provian.se.\(alias)"
}

// MARK: - File-backed Secure Enclave keys (CryptoKit)
//
// A command-line tool without a keychain-access-groups entitlement cannot store a permanent
// Secure Enclave key in the keychain (errSecMissingEntitlement, -34018). CryptoKit can still create
// the key in the Secure Enclave; only its `dataRepresentation` — a blob wrapped by this Mac's Secure
// Enclave, useless on any other device and never the private key — is kept, in a 0600 file under
// ~/.provian/se-keys/ (0700). Keys already in the keychain keep working.

func aliasIsSafe(_ alias: String) -> Bool {
    !alias.isEmpty && alias.count <= 128 && alias.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" || $0 == "." }
        && alias != "." && alias != ".."
}

func keyFileURL(for alias: String) -> URL {
    // HOME first, as the SDK and observer resolve ~/.provian.
    let home = ProcessInfo.processInfo.environment["HOME"].flatMap { $0.isEmpty ? nil : URL(fileURLWithPath: $0, isDirectory: true) }
        ?? FileManager.default.homeDirectoryForCurrentUser
    return home
        .appendingPathComponent(".provian", isDirectory: true)
        .appendingPathComponent("se-keys", isDirectory: true)
        .appendingPathComponent("\(alias).key")
}

/// A 32-byte digest supplied by the caller, signed as-is by CryptoKit.
struct RawSHA256Digest: Digest {
    static var byteCount: Int { 32 }
    let bytes: [UInt8]
    func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R { try bytes.withUnsafeBytes(body) }
    func makeIterator() -> IndexingIterator<[UInt8]> { bytes.makeIterator() }
    var description: String { "RawSHA256Digest" }
}

func generateFileKey(alias: String, access: SecAccessControl) throws -> Data {
    let url = keyFileURL(for: alias)
    let fm = FileManager.default
    if fm.fileExists(atPath: url.path) {
        fputs("Error: Key with alias '\(alias)' already exists. Delete it first or use a different alias.\n", stderr)
        exit(1)
    }
    try fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
    guard fm.createFile(atPath: url.path, contents: key.dataRepresentation, attributes: [.posixPermissions: 0o600]) else {
        fputs("Error: Failed to write the key file\n", stderr)
        exit(1)
    }
    return key.publicKey.x963Representation
}

func signWithFileKey(alias: String, digest: Data) throws -> Data? {
    let url = keyFileURL(for: alias)
    guard let blob = try? Data(contentsOf: url) else { return nil }
    let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob)
    let signature = try key.signature(for: RawSHA256Digest(bytes: [UInt8](digest)))
    return signature.rawRepresentation
}

// MARK: - Generate

func generateKey(alias: String, requireUserPresence: Bool) throws {
    let tag = keyTag(for: alias).data(using: .utf8)!

    // Check if key already exists
    let checkQuery: [String: Any] = [
        kSecClass as String: kSecClassKey,
        kSecAttrApplicationTag as String: tag,
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecReturnRef as String: true,
    ]
    var existing: CFTypeRef?
    if SecItemCopyMatching(checkQuery as CFDictionary, &existing) == errSecSuccess {
        fputs("Error: Key with alias '\(alias)' already exists. Delete it first or use a different alias.\n", stderr)
        exit(1)
    }

    // Create access control.
    //   - Default: privateKeyUsage + userPresence (mobile-like - biometric/password per signature).
    //   - --no-user-presence: privateKeyUsage only. The key is still non-extractable and
    //     hardware-bound in the Secure Enclave; signatures just don't prompt Touch ID.
    //     This is the daemon-signing path - background PE emitters can sign without
    //     prompting the user every few minutes. Device-level identity (DeviceKey/DeviceSignature
    //     auth) plus SE key non-extractability remain the trust anchors.
    let flags: SecAccessControlCreateFlags = requireUserPresence
        ? [.privateKeyUsage, .userPresence]
        : [.privateKeyUsage]
    var accessError: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        flags,
        &accessError
    ) else {
        fputs("Error: Failed to create access control: \(accessError?.takeRetainedValue().localizedDescription ?? "unknown")\n", stderr)
        exit(1)
    }

    // The key is created in the Secure Enclave by CryptoKit; only its wrapped blob is kept on disk.
    let point: Data
    do {
        point = try generateFileKey(alias: alias, access: access)
    } catch {
        fputs("Error: Key generation failed: \(error.localizedDescription)\n", stderr)
        exit(1)
    }
    guard point.count == 65, point[0] == 0x04 else {
        fputs("Error: Failed to extract P-256 coordinates\n", stderr)
        exit(1)
    }
    let x = Data(point[1..<33])
    let y = Data(point[33..<65])

    // Output JSON
    let output: [String: String] = [
        "publicKeyX": hexString(x),
        "publicKeyY": hexString(y),
    ]
    let jsonData = try JSONSerialization.data(withJSONObject: output, options: .prettyPrinted)
    print(String(data: jsonData, encoding: .utf8)!)
}

// MARK: - Sign

func signHash(alias: String, hashHex: String) throws {
    let tag = keyTag(for: alias).data(using: .utf8)!

    guard let hashData = dataFromHex(hashHex), hashData.count == 32 else {
        fputs("Error: Hash must be exactly 32 bytes (64 hex characters)\n", stderr)
        exit(1)
    }

    // A file-backed key (CryptoKit) signs first; a key stored in the keychain by an earlier release
    // is looked up below.
    if let raw = try signWithFileKey(alias: alias, digest: hashData) {
        guard raw.count == 64 else {
            fputs("Error: Unexpected signature length\n", stderr)
            exit(1)
        }
        let output: [String: String] = ["r": hexString(raw[0..<32]), "s": hexString(raw[32..<64])]
        let jsonData = try JSONSerialization.data(withJSONObject: output, options: .prettyPrinted)
        print(String(data: jsonData, encoding: .utf8)!)
        return
    }

    // Retrieve the private key from Secure Enclave
    let query: [String: Any] = [
        kSecClass as String: kSecClassKey,
        kSecAttrApplicationTag as String: tag,
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecReturnRef as String: true,
    ]

    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess else {
        fputs("Error: Key '\(alias)' not found (status: \(status)). Generate it first with --generate.\n", stderr)
        exit(1)
    }
    let privateKey = item as! SecKey

    // Sign with ECDSA - Touch ID / password prompt will appear
    var signError: Unmanaged<CFError>?
    guard let signatureData = SecKeyCreateSignature(
        privateKey,
        // --hash is already the 32-byte digest: sign it as a digest (the message variant would hash it again).
        .ecdsaSignatureDigestX962SHA256,
        hashData as CFData,
        &signError
    ) as Data? else {
        fputs("Error: Signing failed: \(signError?.takeRetainedValue().localizedDescription ?? "unknown")\n", stderr)
        exit(1)
    }

    // Parse DER-encoded ECDSA signature to extract r and s
    guard let (r, s) = parseDERSignature(signatureData) else {
        fputs("Error: Failed to parse DER signature\n", stderr)
        exit(1)
    }

    let output: [String: String] = [
        "r": hexString(r),
        "s": hexString(s),
    ]
    let jsonData = try JSONSerialization.data(withJSONObject: output, options: .prettyPrinted)
    print(String(data: jsonData, encoding: .utf8)!)
}

/// Parse a DER-encoded ECDSA signature into r and s components.
/// DER format: 30 <len> 02 <rlen> <r> 02 <slen> <s>
func parseDERSignature(_ data: Data) -> (r: Data, s: Data)? {
    guard data.count > 6, data[0] == 0x30 else { return nil }

    var offset = 2 // Skip 30 <len>

    // Parse r
    guard data[offset] == 0x02 else { return nil }
    offset += 1
    let rLen = Int(data[offset])
    offset += 1
    var r = Data(data[offset..<(offset + rLen)])
    offset += rLen

    // Parse s
    guard data[offset] == 0x02 else { return nil }
    offset += 1
    let sLen = Int(data[offset])
    offset += 1
    var s = Data(data[offset..<(offset + sLen)])

    // Remove leading zero byte (DER encodes positive integers with leading 0 if high bit set)
    if r.count == 33 && r[0] == 0x00 { r = Data(r.dropFirst()) }
    if s.count == 33 && s[0] == 0x00 { s = Data(s.dropFirst()) }

    // Pad to 32 bytes if shorter
    while r.count < 32 { r.insert(0x00, at: 0) }
    while s.count < 32 { s.insert(0x00, at: 0) }

    return (r: r, s: s)
}

// MARK: - CLI Entry Point

let args = CommandLine.arguments

func printUsage() {
    fputs("""
    Usage:
      provian-se-sign --generate --key-alias <alias> [--no-user-presence]
      provian-se-sign --sign --hash <hex> --key-alias <alias>

    Options:
      --generate           Generate a new P-256 key in Secure Enclave
      --sign               Sign a 32-byte hash with an existing key
      --hash <hex>         The hash to sign (64 hex chars, with or without 0x prefix)
      --key-alias <alias>  Key identifier (its Secure Enclave-wrapped blob is kept in ~/.provian/se-keys/)
      --no-user-presence   Generate a daemon-signable key (omits Touch ID / password gate).
                           Key remains non-extractable and Secure Enclave-bound.

    """, stderr)
    exit(1)
}

// Parse arguments
var mode: String?
var keyAlias: String?
var hashValue: String?
var requireUserPresence = true

var i = 1
while i < args.count {
    switch args[i] {
    case "--generate":
        mode = "generate"
    case "--sign":
        mode = "sign"
    case "--no-user-presence":
        requireUserPresence = false
    case "--key-alias":
        i += 1
        guard i < args.count else { printUsage(); exit(1) }
        keyAlias = args[i]
    case "--hash":
        i += 1
        guard i < args.count else { printUsage(); exit(1) }
        hashValue = args[i]
    default:
        fputs("Unknown argument: \(args[i])\n", stderr)
        printUsage()
    }
    i += 1
}

guard let mode = mode, let keyAlias = keyAlias else {
    printUsage()
    fatalError() // unreachable, printUsage calls exit
}

guard aliasIsSafe(keyAlias) else {
    fputs("Error: --key-alias may use letters, digits, '-', '_' and '.' only (at most 128)\n", stderr)
    exit(1)
}

do {
    switch mode {
    case "generate":
        try generateKey(alias: keyAlias, requireUserPresence: requireUserPresence)
    case "sign":
        guard let hashValue = hashValue else {
            fputs("Error: --hash is required for --sign\n", stderr)
            exit(1)
        }
        try signHash(alias: keyAlias, hashHex: hashValue)
    default:
        printUsage()
    }
} catch {
    fputs("Error: \(error.localizedDescription)\n", stderr)
    exit(1)
}
