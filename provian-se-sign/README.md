# provian-se-sign

A small macOS command-line helper that creates a P-256 key in the Mac's Secure Enclave and signs with it. The Provian SDK and observer use it on a Mac to sign device requests and device statements with a hardware-bound key. The private key is non-exportable and never leaves the Secure Enclave: what is kept on disk, in `~/.provian/se-keys/<alias>.key` (0600), is the key's blob wrapped by this Mac's Secure Enclave, which no other device can use. A key created by an earlier release in the keychain keeps working.

This key identifies the **device** in the PE chain. It is not a wallet key: the Secure Enclave holds only P-256 keys and cannot hold the secp256k1 wallet key.

The relay records signatures from this helper at the `hardware_partial` tier until macOS platform attestation is verifiable. Agent-owned devices stay at the `software` tier whatever key they sign with.

## Usage

```bash
# Generate a key (prints {"publicKeyX": "<hex>", "publicKeyY": "<hex>"})
provian-se-sign --generate --key-alias <alias>

# Same, without a Touch ID / password prompt on each signature (background signing)
provian-se-sign --generate --key-alias <alias> --no-user-presence

# Sign a 32-byte SHA-256 digest as-is (prints {"r": "<hex>", "s": "<hex>"}); the signature verifies
# as ECDSA P-256 / SHA-256 over the message the digest was taken of
provian-se-sign --sign --hash <hex> --key-alias <alias>
```

The SDK looks for the binary on `PATH`, then at `~/.provian/bin/provian-se-sign`; a client can also name it with the `seSignBinary` option.

## Build

Requires macOS 13 or later and Swift 5.9 or later.

```bash
cd provian-se-sign
swift build -c release
# binary: .build/release/provian-se-sign
```

## License

MIT. See [LICENSE](LICENSE).
