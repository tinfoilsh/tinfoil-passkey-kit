import CommonCrypto
import CryptoKit
import Foundation
import Security

public let pinLockDefaultKDFIterations = 600_000
public let pinLockMinKDFIterations = 100_000
public let pinLockMaxKDFIterations = 5_000_000

public struct PinLockRecoveryBundle: Equatable, Sendable {
    public let ivHex: String
    public let wrappedPrivateKeyHex: String

    public init(ivHex: String, wrappedPrivateKeyHex: String) {
        self.ivHex = ivHex
        self.wrappedPrivateKeyHex = wrappedPrivateKeyHex
    }
}

public struct PinLockBundle: Equatable, Sendable {
    public let version: Int
    public let kdfIterations: Int
    public let saltHex: String
    public let publicKeyHex: String
    public let ivHex: String
    public let wrappedPrivateKeyHex: String
    public let recovery: PinLockRecoveryBundle?

    public init(
        version: Int = 1,
        kdfIterations: Int,
        saltHex: String,
        publicKeyHex: String,
        ivHex: String,
        wrappedPrivateKeyHex: String,
        recovery: PinLockRecoveryBundle? = nil
    ) {
        self.version = version
        self.kdfIterations = kdfIterations
        self.saltHex = saltHex
        self.publicKeyHex = publicKeyHex
        self.ivHex = ivHex
        self.wrappedPrivateKeyHex = wrappedPrivateKeyHex
        self.recovery = recovery
    }
}

public struct SealedPinLockPayload: Equatable, Sendable {
    public let version: Int
    public let ephemeralPublicKeyHex: String
    public let ivHex: String
    public let ciphertextBase64Url: String

    public init(
        version: Int = 1,
        ephemeralPublicKeyHex: String,
        ivHex: String,
        ciphertextBase64Url: String
    ) {
        self.version = version
        self.ephemeralPublicKeyHex = ephemeralPublicKeyHex
        self.ivHex = ivHex
        self.ciphertextBase64Url = ciphertextBase64Url
    }
}

public func validatePinLockBundle(_ bundle: PinLockBundle) throws {
    try PinLockCrypto.validateBundle(bundle)
}

public func validateSealedPinLockPayload(_ payload: SealedPinLockPayload) throws {
    try PinLockCrypto.validateSealedPayload(payload)
}

public func createPinLockBundle(
    pin: String,
    recoveryKey: Data? = nil,
    kdfIterations: Int = pinLockDefaultKDFIterations
) throws -> PinLockBundle {
    try PinLockCrypto.createBundle(
        pin: pin,
        recoveryKey: recoveryKey,
        kdfIterations: kdfIterations
    )
}

public func unwrapPinLockPrivateKey(
    bundle: PinLockBundle,
    pin: String
) throws -> Data {
    try PinLockCrypto.unwrapPrivateKey(bundle: bundle, pin: pin)
}

public func unwrapPinLockPrivateKey(
    bundle: PinLockBundle,
    recoveryKey: Data
) throws -> Data {
    try PinLockCrypto.unwrapPrivateKey(bundle: bundle, recoveryKey: recoveryKey)
}

public func verifyPinLock(
    bundle: PinLockBundle,
    pin: String
) throws -> Bool {
    try PinLockCrypto.verifyPin(bundle: bundle, pin: pin)
}

public func sealForPinLock(
    publicKeyHex: String,
    plaintext: Data
) throws -> SealedPinLockPayload {
    try PinLockCrypto.seal(publicKeyHex: publicKeyHex, plaintext: plaintext)
}

public func openPinLockPayload(
    privateKey: Data,
    publicKeyHex: String,
    sealed: SealedPinLockPayload
) throws -> Data {
    try PinLockCrypto.open(
        privateKey: privateKey,
        publicKeyHex: publicKeyHex,
        sealed: sealed
    )
}

public func openPinLockPayload(
    bundle: PinLockBundle,
    sealed: SealedPinLockPayload,
    pin: String
) throws -> Data {
    var privateKey = try unwrapPinLockPrivateKey(bundle: bundle, pin: pin)
    defer { privateKey.resetBytes(in: privateKey.indices) }
    return try openPinLockPayload(
        privateKey: privateKey,
        publicKeyHex: bundle.publicKeyHex,
        sealed: sealed
    )
}

public func openPinLockPayload(
    bundle: PinLockBundle,
    sealed: SealedPinLockPayload,
    recoveryKey: Data
) throws -> Data {
    var privateKey = try unwrapPinLockPrivateKey(bundle: bundle, recoveryKey: recoveryKey)
    defer { privateKey.resetBytes(in: privateKey.indices) }
    return try openPinLockPayload(
        privateKey: privateKey,
        publicKeyHex: bundle.publicKeyHex,
        sealed: sealed
    )
}

public func encodePinLockBundle(_ bundle: PinLockBundle) throws -> Data {
    try PinLockCrypto.encodeBundle(bundle)
}

public func decodePinLockBundle(_ json: Data) throws -> PinLockBundle {
    try PinLockCrypto.decodeBundle(json)
}

public func encodeSealedPinLockPayload(_ payload: SealedPinLockPayload) throws -> Data {
    try PinLockCrypto.encodeSealedPayload(payload)
}

public func decodeSealedPinLockPayload(_ json: Data) throws -> SealedPinLockPayload {
    try PinLockCrypto.decodeSealedPayload(json)
}

enum PinLockCrypto {
    static let version = 1
    static let maxPinUTF8Bytes = 128
    static let saltByteCount = 16
    static let ivByteCount = 12
    static let tagByteCount = 16
    static let keyByteCount = 32
    static let privateKeyByteCount = 32
    static let publicKeyByteCount = 65
    static let uncompressedPointPrefix: UInt8 = 0x04
    static let wrappedPrivateKeyByteCount = privateKeyByteCount + tagByteCount

    static let pinWrapAADPrefix = Data("tinfoil-passkey-kit-pin-wrap-v1:".utf8)
    static let recoveryHKDFInfo = Data("tinfoil-passkey-kit-pin-recovery-v1".utf8)
    static let recoveryWrapAADPrefix = Data("tinfoil-passkey-kit-pin-recovery-wrap-v1:".utf8)
    static let sealHKDFInfo = Data("tinfoil-passkey-kit-pin-seal-v1".utf8)
    static let sealAADPrefix = Data("tinfoil-passkey-kit-pin-seal-v1:".utf8)

    private static let requiredBundleKeys: Set<String> = [
        "version",
        "kdfIterations",
        "saltHex",
        "publicKeyHex",
        "ivHex",
        "wrappedPrivateKeyHex"
    ]
    private static let optionalBundleKeys: Set<String> = ["recovery"]
    private static let recoveryKeys: Set<String> = ["ivHex", "wrappedPrivateKeyHex"]
    private static let sealedPayloadKeys: Set<String> = [
        "version",
        "ephemeralPublicKeyHex",
        "ivHex",
        "ciphertextBase64Url"
    ]

    static func validatePin(_ pin: String) throws -> Data {
        let bytes = Data(pin.utf8)
        guard !bytes.isEmpty, bytes.count <= maxPinUTF8Bytes else {
            throw PasskeyKeyError.invalidInput(
                diagnostic: "PIN must be between 1 and \(maxPinUTF8Bytes) UTF-8 bytes"
            )
        }
        return bytes
    }

    static func validateKDFIterations(_ iterations: Int) throws {
        guard iterations >= pinLockMinKDFIterations,
              iterations <= pinLockMaxKDFIterations else {
            throw PasskeyKeyError.invalidInput(
                diagnostic: "kdfIterations must be between \(pinLockMinKDFIterations) and \(pinLockMaxKDFIterations)"
            )
        }
    }

    static func validateRecoveryKey(_ key: Data) throws {
        guard key.count == keyByteCount else {
            throw PasskeyKeyError.invalidInput(
                diagnostic: "recoveryKey must be exactly \(keyByteCount) bytes"
            )
        }
    }

    static func validatePrivateKey(_ key: Data) throws {
        guard key.count == privateKeyByteCount else {
            throw PasskeyKeyError.invalidInput(
                diagnostic: "privateKey must be exactly \(privateKeyByteCount) bytes"
            )
        }
    }

    static func decodeHex(_ hex: String, expectedBytes: Int, field: String) throws -> Data {
        guard hex.count == expectedBytes * 2 else {
            throw PasskeyKeyError.invalidInput(
                diagnostic: "\(field) must be a lowercase \(expectedBytes)-byte hex value"
            )
        }
        return try ByteCodec.hexDecode(hex)
    }

    static func decodePublicKey(_ hex: String, field: String) throws -> Data {
        let bytes = try decodeHex(hex, expectedBytes: publicKeyByteCount, field: field)
        guard bytes.first == uncompressedPointPrefix else {
            throw PasskeyKeyError.invalidInput(
                diagnostic: "\(field) must be an uncompressed P-256 public key"
            )
        }
        return bytes
    }

    static func validateBundle(_ bundle: PinLockBundle) throws {
        guard bundle.version == version else {
            throw PasskeyKeyError.invalidInput(
                diagnostic: "pin lock bundle version must be \(version)"
            )
        }
        try validateKDFIterations(bundle.kdfIterations)
        _ = try decodeHex(bundle.saltHex, expectedBytes: saltByteCount, field: "saltHex")
        _ = try decodePublicKey(bundle.publicKeyHex, field: "publicKeyHex")
        _ = try decodeHex(bundle.ivHex, expectedBytes: ivByteCount, field: "ivHex")
        _ = try decodeHex(
            bundle.wrappedPrivateKeyHex,
            expectedBytes: wrappedPrivateKeyByteCount,
            field: "wrappedPrivateKeyHex"
        )
        if let recovery = bundle.recovery {
            _ = try decodeHex(recovery.ivHex, expectedBytes: ivByteCount, field: "recovery.ivHex")
            _ = try decodeHex(
                recovery.wrappedPrivateKeyHex,
                expectedBytes: wrappedPrivateKeyByteCount,
                field: "recovery.wrappedPrivateKeyHex"
            )
        }
    }

    static func validateSealedPayload(_ payload: SealedPinLockPayload) throws {
        guard payload.version == version else {
            throw PasskeyKeyError.invalidInput(
                diagnostic: "sealed pin lock payload version must be \(version)"
            )
        }
        _ = try decodePublicKey(payload.ephemeralPublicKeyHex, field: "ephemeralPublicKeyHex")
        _ = try decodeHex(payload.ivHex, expectedBytes: ivByteCount, field: "ivHex")
        let ciphertext = try ByteCodec.base64URLDecode(
            payload.ciphertextBase64Url,
            field: "ciphertextBase64Url"
        )
        guard ciphertext.count >= tagByteCount else {
            throw PasskeyKeyError.invalidInput(
                diagnostic: "ciphertextBase64Url is shorter than the AES-GCM tag"
            )
        }
    }

    static func createBundle(
        pin: String,
        recoveryKey: Data?,
        kdfIterations: Int
    ) throws -> PinLockBundle {
        var pinBytes = try validatePin(pin)
        defer { pinBytes.resetBytes(in: pinBytes.indices) }
        try validateKDFIterations(kdfIterations)
        if let recoveryKey {
            try validateRecoveryKey(recoveryKey)
        }

        let privateKey = P256.KeyAgreement.PrivateKey()
        let publicKeyBytes = privateKey.publicKey.x963Representation
        var privateKeyBytes = privateKey.rawRepresentation
        defer { privateKeyBytes.resetBytes(in: privateKeyBytes.indices) }

        let salt = try randomData(count: saltByteCount)
        let iv = try randomData(count: ivByteCount)
        let pinKey = try derivePinWrappingKey(
            pinBytes: pinBytes,
            salt: salt,
            iterations: kdfIterations
        )
        let pinAAD = pinWrapAADPrefix + publicKeyBytes
        let wrapped = try sealAESGCM(
            plaintext: privateKeyBytes,
            key: pinKey,
            iv: iv,
            aad: pinAAD,
            diagnostic: "failed to wrap PIN lock private key"
        )

        var recoveryBundle: PinLockRecoveryBundle?
        if let recoveryKey {
            let recoveryIv = try randomData(count: ivByteCount)
            let recoveryWrappingKey = deriveRecoveryWrappingKey(recoveryKey: recoveryKey)
            let recoveryAAD = recoveryWrapAADPrefix + publicKeyBytes
            let recoveryWrapped = try sealAESGCM(
                plaintext: privateKeyBytes,
                key: recoveryWrappingKey,
                iv: recoveryIv,
                aad: recoveryAAD,
                diagnostic: "failed to wrap PIN lock recovery key"
            )
            recoveryBundle = PinLockRecoveryBundle(
                ivHex: ByteCodec.hexEncode(recoveryIv),
                wrappedPrivateKeyHex: ByteCodec.hexEncode(recoveryWrapped)
            )
        }

        return PinLockBundle(
            version: version,
            kdfIterations: kdfIterations,
            saltHex: ByteCodec.hexEncode(salt),
            publicKeyHex: ByteCodec.hexEncode(publicKeyBytes),
            ivHex: ByteCodec.hexEncode(iv),
            wrappedPrivateKeyHex: ByteCodec.hexEncode(wrapped),
            recovery: recoveryBundle
        )
    }

    static func unwrapPrivateKey(bundle: PinLockBundle, pin: String) throws -> Data {
        try validateBundle(bundle)
        var pinBytes = try validatePin(pin)
        defer { pinBytes.resetBytes(in: pinBytes.indices) }

        let publicKeyBytes = try decodePublicKey(bundle.publicKeyHex, field: "publicKeyHex")
        let salt = try decodeHex(bundle.saltHex, expectedBytes: saltByteCount, field: "saltHex")
        let iv = try decodeHex(bundle.ivHex, expectedBytes: ivByteCount, field: "ivHex")
        let wrapped = try decodeHex(
            bundle.wrappedPrivateKeyHex,
            expectedBytes: wrappedPrivateKeyByteCount,
            field: "wrappedPrivateKeyHex"
        )

        let pinKey = try derivePinWrappingKey(
            pinBytes: pinBytes,
            salt: salt,
            iterations: bundle.kdfIterations
        )
        let pinAAD = pinWrapAADPrefix + publicKeyBytes
        let privateKeyBytes = try openAESGCM(
            combined: wrapped,
            key: pinKey,
            iv: iv,
            aad: pinAAD,
            diagnostic: "failed to unwrap PIN lock private key"
        )
        try verifyPrivateMatchesPublic(privateKeyBytes: privateKeyBytes, publicKeyBytes: publicKeyBytes)
        return privateKeyBytes
    }

    static func unwrapPrivateKey(bundle: PinLockBundle, recoveryKey: Data) throws -> Data {
        try validateBundle(bundle)
        try validateRecoveryKey(recoveryKey)
        guard let recovery = bundle.recovery else {
            throw PasskeyKeyError.invalidInput(diagnostic: "pin lock bundle has no recovery wrapper")
        }

        let publicKeyBytes = try decodePublicKey(bundle.publicKeyHex, field: "publicKeyHex")
        let iv = try decodeHex(recovery.ivHex, expectedBytes: ivByteCount, field: "recovery.ivHex")
        let wrapped = try decodeHex(
            recovery.wrappedPrivateKeyHex,
            expectedBytes: wrappedPrivateKeyByteCount,
            field: "recovery.wrappedPrivateKeyHex"
        )

        let recoveryWrappingKey = deriveRecoveryWrappingKey(recoveryKey: recoveryKey)
        let recoveryAAD = recoveryWrapAADPrefix + publicKeyBytes
        let privateKeyBytes = try openAESGCM(
            combined: wrapped,
            key: recoveryWrappingKey,
            iv: iv,
            aad: recoveryAAD,
            diagnostic: "failed to recover PIN lock private key"
        )
        try verifyPrivateMatchesPublic(privateKeyBytes: privateKeyBytes, publicKeyBytes: publicKeyBytes)
        return privateKeyBytes
    }

    static func verifyPin(bundle: PinLockBundle, pin: String) throws -> Bool {
        try validateBundle(bundle)
        _ = try validatePin(pin)
        do {
            var privateKey = try unwrapPrivateKey(bundle: bundle, pin: pin)
            privateKey.resetBytes(in: privateKey.indices)
            return true
        } catch PasskeyKeyError.operationFailed {
            return false
        }
    }

    static func seal(publicKeyHex: String, plaintext: Data) throws -> SealedPinLockPayload {
        let recipientPublicKeyBytes = try decodePublicKey(publicKeyHex, field: "publicKeyHex")
        let recipientPublicKey: P256.KeyAgreement.PublicKey
        do {
            recipientPublicKey = try P256.KeyAgreement.PublicKey(
                x963Representation: recipientPublicKeyBytes
            )
        } catch {
            throw PasskeyKeyError.invalidInput(
                diagnostic: "invalid P-256 public key",
                underlying: error
            )
        }

        let ephemeral = P256.KeyAgreement.PrivateKey()
        let ephemeralPublicKeyBytes = ephemeral.publicKey.x963Representation
        let iv = try randomData(count: ivByteCount)
        let sharedSecret: SharedSecret
        do {
            sharedSecret = try ephemeral.sharedSecretFromKeyAgreement(with: recipientPublicKey)
        } catch {
            throw PasskeyKeyError.operationFailed(
                diagnostic: "failed to derive ECDH shared secret",
                underlying: error
            )
        }
        let salt = ephemeralPublicKeyBytes + recipientPublicKeyBytes
        let contentKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: sealHKDFInfo,
            outputByteCount: keyByteCount
        )
        let aad = sealAADPrefix + salt
        let ciphertext = try sealAESGCM(
            plaintext: plaintext,
            key: contentKey,
            iv: iv,
            aad: aad,
            diagnostic: "failed to seal payload for PIN lock"
        )
        return SealedPinLockPayload(
            version: version,
            ephemeralPublicKeyHex: ByteCodec.hexEncode(ephemeralPublicKeyBytes),
            ivHex: ByteCodec.hexEncode(iv),
            ciphertextBase64Url: ByteCodec.base64URLEncode(ciphertext)
        )
    }

    static func open(
        privateKey: Data,
        publicKeyHex: String,
        sealed: SealedPinLockPayload
    ) throws -> Data {
        try validatePrivateKey(privateKey)
        let recipientPublicKeyBytes = try decodePublicKey(publicKeyHex, field: "publicKeyHex")
        try validateSealedPayload(sealed)

        let ephemeralPublicKeyBytes = try decodePublicKey(
            sealed.ephemeralPublicKeyHex,
            field: "ephemeralPublicKeyHex"
        )
        let iv = try decodeHex(sealed.ivHex, expectedBytes: ivByteCount, field: "ivHex")
        let ciphertext = try ByteCodec.base64URLDecode(
            sealed.ciphertextBase64Url,
            field: "ciphertextBase64Url"
        )

        let recipientPrivateKey = try parsePrivateKey(
            privateKeyBytes: privateKey,
            publicKeyBytes: recipientPublicKeyBytes
        )
        let ephemeralPublicKey: P256.KeyAgreement.PublicKey
        do {
            ephemeralPublicKey = try P256.KeyAgreement.PublicKey(
                x963Representation: ephemeralPublicKeyBytes
            )
        } catch {
            throw PasskeyKeyError.invalidInput(
                diagnostic: "invalid ephemeral P-256 public key",
                underlying: error
            )
        }

        let sharedSecret: SharedSecret
        do {
            sharedSecret = try recipientPrivateKey.sharedSecretFromKeyAgreement(
                with: ephemeralPublicKey
            )
        } catch {
            throw PasskeyKeyError.operationFailed(
                diagnostic: "failed to derive ECDH shared secret",
                underlying: error
            )
        }
        let salt = ephemeralPublicKeyBytes + recipientPublicKeyBytes
        let contentKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: sealHKDFInfo,
            outputByteCount: keyByteCount
        )
        let aad = sealAADPrefix + salt
        return try openAESGCM(
            combined: ciphertext,
            key: contentKey,
            iv: iv,
            aad: aad,
            diagnostic: "failed to open sealed PIN lock payload"
        )
    }

    static func encodeBundle(_ bundle: PinLockBundle) throws -> Data {
        try validateBundle(bundle)
        var json = "{" +
            "\"version\":\(bundle.version)," +
            "\"kdfIterations\":\(bundle.kdfIterations)," +
            "\"saltHex\":\"\(bundle.saltHex)\"," +
            "\"publicKeyHex\":\"\(bundle.publicKeyHex)\"," +
            "\"ivHex\":\"\(bundle.ivHex)\"," +
            "\"wrappedPrivateKeyHex\":\"\(bundle.wrappedPrivateKeyHex)\""
        if let recovery = bundle.recovery {
            json += ",\"recovery\":{" +
                "\"ivHex\":\"\(recovery.ivHex)\"," +
                "\"wrappedPrivateKeyHex\":\"\(recovery.wrappedPrivateKeyHex)\"" +
                "}"
        }
        json += "}"
        return Data(json.utf8)
    }

    static func decodeBundle(_ json: Data) throws -> PinLockBundle {
        let record = try parseStrictJSONObject(json, label: "pin lock bundle")
        let keys = Set(record.keys)
        guard requiredBundleKeys.isSubset(of: keys),
              keys.isSubset(of: requiredBundleKeys.union(optionalBundleKeys)) else {
            throw PasskeyKeyError.invalidInput(
                diagnostic: "pin lock bundle has unexpected or missing fields"
            )
        }
        let versionValue = try requireExactInt(record["version"], field: "version")
        let iterationsValue = try requireExactInt(record["kdfIterations"], field: "kdfIterations")
        guard let saltHex = record["saltHex"] as? String,
              let publicKeyHex = record["publicKeyHex"] as? String,
              let ivHex = record["ivHex"] as? String,
              let wrappedPrivateKeyHex = record["wrappedPrivateKeyHex"] as? String else {
            throw PasskeyKeyError.invalidInput(diagnostic: "pin lock bundle fields have invalid types")
        }

        var recoveryBundle: PinLockRecoveryBundle?
        if let rawRecovery = record["recovery"] {
            guard let recoveryRecord = rawRecovery as? [String: Any],
                  Set(recoveryRecord.keys) == recoveryKeys,
                  let recoveryIvHex = recoveryRecord["ivHex"] as? String,
                  let recoveryWrappedHex = recoveryRecord["wrappedPrivateKeyHex"] as? String else {
                throw PasskeyKeyError.invalidInput(
                    diagnostic: "pin lock recovery bundle has invalid fields"
                )
            }
            recoveryBundle = PinLockRecoveryBundle(
                ivHex: recoveryIvHex,
                wrappedPrivateKeyHex: recoveryWrappedHex
            )
        }

        let bundle = PinLockBundle(
            version: versionValue,
            kdfIterations: iterationsValue,
            saltHex: saltHex,
            publicKeyHex: publicKeyHex,
            ivHex: ivHex,
            wrappedPrivateKeyHex: wrappedPrivateKeyHex,
            recovery: recoveryBundle
        )
        try validateBundle(bundle)
        return bundle
    }

    static func encodeSealedPayload(_ payload: SealedPinLockPayload) throws -> Data {
        try validateSealedPayload(payload)
        let json = "{" +
            "\"version\":\(payload.version)," +
            "\"ephemeralPublicKeyHex\":\"\(payload.ephemeralPublicKeyHex)\"," +
            "\"ivHex\":\"\(payload.ivHex)\"," +
            "\"ciphertextBase64Url\":\"\(payload.ciphertextBase64Url)\"" +
            "}"
        return Data(json.utf8)
    }

    static func decodeSealedPayload(_ json: Data) throws -> SealedPinLockPayload {
        let record = try parseStrictJSONObject(json, label: "sealed pin lock payload")
        guard Set(record.keys) == sealedPayloadKeys else {
            throw PasskeyKeyError.invalidInput(
                diagnostic: "sealed pin lock payload has unexpected fields"
            )
        }
        let versionValue = try requireExactInt(record["version"], field: "version")
        guard let ephemeralPublicKeyHex = record["ephemeralPublicKeyHex"] as? String,
              let ivHex = record["ivHex"] as? String,
              let ciphertextBase64Url = record["ciphertextBase64Url"] as? String else {
            throw PasskeyKeyError.invalidInput(
                diagnostic: "sealed pin lock payload fields have invalid types"
            )
        }
        let payload = SealedPinLockPayload(
            version: versionValue,
            ephemeralPublicKeyHex: ephemeralPublicKeyHex,
            ivHex: ivHex,
            ciphertextBase64Url: ciphertextBase64Url
        )
        try validateSealedPayload(payload)
        return payload
    }

    private static func derivePinWrappingKey(
        pinBytes: Data,
        salt: Data,
        iterations: Int
    ) throws -> SymmetricKey {
        var derived = [UInt8](repeating: 0, count: keyByteCount)
        defer { _ = derived.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) } }
        let status = pinBytes.withUnsafeBytes { pinBuffer in
            salt.withUnsafeBytes { saltBuffer in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    pinBuffer.bindMemory(to: Int8.self).baseAddress,
                    pinBytes.count,
                    saltBuffer.bindMemory(to: UInt8.self).baseAddress,
                    salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                    UInt32(iterations),
                    &derived,
                    derived.count
                )
            }
        }
        guard status == kCCSuccess else {
            throw PasskeyKeyError.operationFailed(diagnostic: "PBKDF2 key derivation failed")
        }
        return SymmetricKey(data: derived)
    }

    private static func deriveRecoveryWrappingKey(recoveryKey: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: recoveryKey),
            salt: Data(),
            info: recoveryHKDFInfo,
            outputByteCount: keyByteCount
        )
    }

    private static func sealAESGCM(
        plaintext: Data,
        key: SymmetricKey,
        iv: Data,
        aad: Data,
        diagnostic: String
    ) throws -> Data {
        do {
            let sealed = try AES.GCM.seal(
                plaintext,
                using: key,
                nonce: AES.GCM.Nonce(data: iv),
                authenticating: aad
            )
            var combined = Data(sealed.ciphertext)
            combined.append(sealed.tag)
            return combined
        } catch {
            throw PasskeyKeyError.operationFailed(diagnostic: diagnostic, underlying: error)
        }
    }

    private static func openAESGCM(
        combined: Data,
        key: SymmetricKey,
        iv: Data,
        aad: Data,
        diagnostic: String
    ) throws -> Data {
        do {
            let sealedBox = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: iv),
                ciphertext: combined.dropLast(tagByteCount),
                tag: combined.suffix(tagByteCount)
            )
            return try AES.GCM.open(sealedBox, using: key, authenticating: aad)
        } catch {
            throw PasskeyKeyError.operationFailed(diagnostic: diagnostic, underlying: error)
        }
    }

    private static func parsePrivateKey(
        privateKeyBytes: Data,
        publicKeyBytes: Data
    ) throws -> P256.KeyAgreement.PrivateKey {
        try validatePrivateKey(privateKeyBytes)
        let key: P256.KeyAgreement.PrivateKey
        do {
            key = try P256.KeyAgreement.PrivateKey(rawRepresentation: privateKeyBytes)
        } catch {
            throw PasskeyKeyError.operationFailed(
                diagnostic: "invalid P-256 private key",
                underlying: error
            )
        }
        guard key.publicKey.x963Representation == publicKeyBytes else {
            throw PasskeyKeyError.operationFailed(
                diagnostic: "P-256 private key does not match public key"
            )
        }
        return key
    }

    private static func verifyPrivateMatchesPublic(
        privateKeyBytes: Data,
        publicKeyBytes: Data
    ) throws {
        _ = try parsePrivateKey(privateKeyBytes: privateKeyBytes, publicKeyBytes: publicKeyBytes)
    }

    private static func parseStrictJSONObject(_ json: Data, label: String) throws -> [String: Any] {
        let utf8BOM = Data([0xEF, 0xBB, 0xBF])
        guard !json.isEmpty,
              !json.starts(with: utf8BOM),
              let string = String(data: json, encoding: .utf8),
              Data(string.utf8) == json,
              !string.unicodeScalars.contains(where: { $0.value == 0 }) else {
            throw PasskeyKeyError.invalidInput(
                diagnostic: "\(label) JSON must be strict UTF-8 without a BOM"
            )
        }
        let parsed: Any
        do {
            parsed = try JSONSerialization.jsonObject(with: Data(string.utf8))
        } catch {
            throw PasskeyKeyError.invalidInput(
                diagnostic: "\(label) JSON is malformed",
                underlying: error
            )
        }
        guard let object = parsed as? [String: Any] else {
            throw PasskeyKeyError.invalidInput(diagnostic: "\(label) JSON must be an object")
        }
        return object
    }

    private static func requireExactInt(_ value: Any?, field: String) throws -> Int {
        guard let number = value as? NSNumber,
              CFGetTypeID(number) != CFBooleanGetTypeID(),
              number.doubleValue.rounded(.towardZero) == number.doubleValue else {
            throw PasskeyKeyError.invalidInput(diagnostic: "\(field) must be an integer")
        }
        return number.intValue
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
