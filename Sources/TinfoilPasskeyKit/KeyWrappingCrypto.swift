import CryptoKit
import Foundation
import Security

/// Wraps exactly 32 key bytes with a key derived from raw WebAuthn PRF
/// output, without starting a ceremony or accessing storage. The PRF
/// output is secret key material: callers must avoid logging,
/// transmitting, or retaining it longer than necessary. High-level
/// applications should prefer a manager's `createAndWrapKey`.
public func wrapKey(
    profile: PasskeyKeyProfile,
    credentialId: String,
    prfOutput: Data,
    key: Data
) throws -> WrappedKey {
    try KeyWrappingCrypto.wrap(
        profile: profile,
        credentialId: credentialId,
        prfOutput: prfOutput,
        key: key
    )
}

/// Unwraps a `WrappedKey` with a key derived from raw WebAuthn PRF
/// output, without starting a ceremony or accessing storage. The PRF
/// output is secret key material: callers must avoid logging,
/// transmitting, or retaining it longer than necessary. High-level
/// applications should prefer a manager's `recoverKey`.
public func unwrapKey(
    profile: PasskeyKeyProfile,
    prfOutput: Data,
    wrapped: WrappedKey
) throws -> Data {
    try KeyWrappingCrypto.unwrap(
        profile: profile,
        prfOutput: prfOutput,
        wrapped: wrapped
    )
}

/// Derives the secret that proves its holder knows the PRF output of the
/// passkey `wrapped` was wrapped under, for a server that deletes a wrapped key only on that
/// proof. It is HKDF-SHA-256 of the raw WebAuthn PRF output, salted with
/// the wrapped key's IV, under an info of its own: it reveals nothing about
/// the key-encryption key, and each wrapped key has its own. Send it only
/// to remove that wrapped key; store `removalVerifierHex` of it instead.
/// PRF output that does not open `wrapped` is refused with
/// `PasskeyKeyError.operationFailed`: a server that takes the first verifier
/// sent for a wrapped key would otherwise let that output's holder remove a
/// wrapped key its passkey does not open.
public func deriveRemovalSecret(
    profile: PasskeyKeyProfile,
    prfOutput: Data,
    wrapped: WrappedKey
) throws -> Data {
    try KeyWrappingCrypto.checkedRemovalSecret(profile: profile, prfOutput: prfOutput, wrapped: wrapped)
}

/// A removal secret as the lowercase hex a server takes to remove its
/// wrapped key. The hex is the secret itself: send it only for that removal.
public func removalSecretHex(removalSecret: Data) throws -> String {
    try KeyWrappingCrypto.validateRemovalSecret(removalSecret)
    return ByteCodec.hexEncode(removalSecret)
}

/// The lowercase hex SHA-256 of a removal secret, which a server stores
/// with the wrapped key to check the secret against when it is removed.
/// It is not secret.
public func removalVerifierHex(removalSecret: Data) throws -> String {
    try KeyWrappingCrypto.removalVerifierHex(removalSecret)
}

enum KeyWrappingCrypto {
    static let keyByteCount = 32
    static let prfOutputByteCount = 32
    static let ivByteCount = 12
    static let tagByteCount = 16
    static let removalSecretByteCount = 32
    static let removalSecretInfo = Data("tinfoil-passkey-kit-removal-v1".utf8)

    static func validateKey(_ key: Data) throws {
        guard key.count == keyByteCount else {
            throw PasskeyKeyError.invalidInput(diagnostic: "key must be exactly 32 bytes")
        }
    }

    static func validatePRFOutput(_ output: Data) throws {
        guard output.count == prfOutputByteCount else {
            throw PasskeyKeyError.invalidInput(diagnostic: "PRF output must be exactly 32 bytes")
        }
    }

    static func validateWrappedKey(_ wrapped: WrappedKey, profile: PasskeyKeyProfile) throws {
        guard wrapped.profile == profile else {
            throw PasskeyKeyError.invalidInput(diagnostic: "wrapped key profile mismatch")
        }
        _ = try ByteCodec.credentialIDDecode(wrapped.credentialId)
        guard wrapped.kekIvHex.count == ivByteCount * 2,
              wrapped.wrappedKeyHex.count == (keyByteCount + tagByteCount) * 2 else {
            throw PasskeyKeyError.invalidInput(diagnostic: "wrapped key has an invalid length")
        }
        _ = try ByteCodec.hexDecode(wrapped.kekIvHex)
        _ = try ByteCodec.hexDecode(wrapped.wrappedKeyHex)
    }

    static func wrap(
        profile: PasskeyKeyProfile,
        credentialId: String,
        prfOutput: Data,
        key: Data
    ) throws -> WrappedKey {
        try wrapForTesting(
            profile: profile,
            credentialId: credentialId,
            prfOutput: prfOutput,
            key: key,
            iv: randomData(count: ivByteCount)
        )
    }

    static func wrapForTesting(
        profile: PasskeyKeyProfile,
        credentialId: String,
        prfOutput: Data,
        key: Data,
        iv: Data
    ) throws -> WrappedKey {
        try validateKey(key)
        try validatePRFOutput(prfOutput)
        _ = try ByteCodec.credentialIDDecode(credentialId)
        do {
            guard iv.count == ivByteCount else {
                throw PasskeyKeyError.invalidInput(diagnostic: "AES-GCM IV must be exactly 12 bytes")
            }
            let sealed = try AES.GCM.seal(
                key,
                using: deriveWrappingKey(prfOutput: prfOutput, profile: profile),
                nonce: AES.GCM.Nonce(data: iv)
            )
            var ciphertextAndTag = Data(sealed.ciphertext)
            ciphertextAndTag.append(sealed.tag)
            return WrappedKey(
                profile: profile,
                credentialId: credentialId,
                kekIvHex: ByteCodec.hexEncode(iv),
                wrappedKeyHex: ByteCodec.hexEncode(ciphertextAndTag)
            )
        } catch let error as PasskeyKeyError {
            throw error
        } catch {
            throw PasskeyKeyError.operationFailed(
                diagnostic: "failed to wrap key",
                underlying: error
            )
        }
    }

    static func unwrap(
        profile: PasskeyKeyProfile,
        prfOutput: Data,
        wrapped: WrappedKey
    ) throws -> Data {
        try validatePRFOutput(prfOutput)
        try validateWrappedKey(wrapped, profile: profile)
        do {
            let iv = try ByteCodec.hexDecode(wrapped.kekIvHex)
            let combined = try ByteCodec.hexDecode(wrapped.wrappedKeyHex)
            let sealed = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: iv),
                ciphertext: combined.dropLast(tagByteCount),
                tag: combined.suffix(tagByteCount)
            )
            let key = try AES.GCM.open(
                sealed,
                using: deriveWrappingKey(prfOutput: prfOutput, profile: profile)
            )
            try validateKey(key)
            return key
        } catch let error as PasskeyKeyError {
            throw error
        } catch {
            throw PasskeyKeyError.operationFailed(
                diagnostic: "failed to recover key",
                underlying: error
            )
        }
    }

    /// The removal secret of `wrapped` for `prfOutput`, once it opens
    /// `wrapped`.
    static func checkedRemovalSecret(
        profile: PasskeyKeyProfile,
        prfOutput: Data,
        wrapped: WrappedKey
    ) throws -> Data {
        var key = try unwrap(profile: profile, prfOutput: prfOutput, wrapped: wrapped)
        key.resetBytes(in: key.indices)
        return try removalSecret(profile: profile, prfOutput: prfOutput, wrapped: wrapped)
    }

    /// The removal secret of `wrapped` for `prfOutput`, which is known to
    /// open it, as a manager's ceremony has just opened it.
    static func removalSecret(
        profile: PasskeyKeyProfile,
        prfOutput: Data,
        wrapped: WrappedKey
    ) throws -> Data {
        try validatePRFOutput(prfOutput)
        try validateWrappedKey(wrapped, profile: profile)
        let secret = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: prfOutput),
            salt: try ByteCodec.hexDecode(wrapped.kekIvHex),
            info: removalSecretInfo,
            outputByteCount: removalSecretByteCount
        )
        return secret.withUnsafeBytes { Data($0) }
    }

    static func validateRemovalSecret(_ removalSecret: Data) throws {
        guard removalSecret.count == removalSecretByteCount else {
            throw PasskeyKeyError.invalidInput(diagnostic: "removal secret must be exactly 32 bytes")
        }
    }

    static func removalVerifierHex(_ removalSecret: Data) throws -> String {
        try validateRemovalSecret(removalSecret)
        return ByteCodec.hexEncode(Data(SHA256.hash(data: removalSecret)))
    }

    private static func deriveWrappingKey(
        prfOutput: Data,
        profile: PasskeyKeyProfile
    ) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: prfOutput),
            salt: Data(),
            info: profile.hkdfInfo,
            outputByteCount: keyByteCount
        )
    }

    private static func randomData(count: Int) throws -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        guard status == errSecSuccess else {
            let error = NSError(domain: NSOSStatusErrorDomain, code: Int(status))
            throw PasskeyKeyError.operationFailed(
                diagnostic: "secure random generation failed",
                underlying: error
            )
        }
        return Data(bytes)
    }
}
