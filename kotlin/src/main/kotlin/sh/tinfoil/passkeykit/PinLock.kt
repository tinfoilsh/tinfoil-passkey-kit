package sh.tinfoil.passkeykit

import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParseException
import com.google.gson.JsonParser
import com.google.gson.JsonPrimitive
import com.google.gson.Strictness
import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import org.bouncycastle.asn1.sec.SECNamedCurves
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.jce.spec.ECNamedCurveParameterSpec
import org.bouncycastle.jce.spec.ECPrivateKeySpec
import org.bouncycastle.jce.spec.ECPublicKeySpec
import java.io.IOException
import java.io.StringReader
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

public const val PIN_LOCK_DEFAULT_KDF_ITERATIONS: Int = 600_000
public const val PIN_LOCK_MIN_KDF_ITERATIONS: Int = 100_000
public const val PIN_LOCK_MAX_KDF_ITERATIONS: Int = 5_000_000

private const val PIN_LOCK_VERSION = 1
private const val PIN_MAX_UTF8_BYTES = 128
private const val PIN_SALT_BYTES = 16
private const val PIN_IV_BYTES = 12
private const val PIN_TAG_BYTES = 16
private const val PIN_KEY_BYTES = 32
private const val PIN_PRIVATE_KEY_BYTES = 32
private const val PIN_PUBLIC_KEY_BYTES = 65
private const val PIN_WRAPPED_PRIVATE_KEY_BYTES = PIN_PRIVATE_KEY_BYTES + PIN_TAG_BYTES
private const val UNCOMPRESSED_POINT_PREFIX: Byte = 0x04
private const val BITS_PER_BYTE = 8
private const val AES = "AES"
private const val AES_GCM = "AES/GCM/NoPadding"
private const val CURVE_NAME = "secp256r1"
private const val BYTE_ORDER_MARK = '\uFEFF'

private val PIN_WRAP_AAD_PREFIX = "tinfoil-passkey-kit-pin-wrap-v1:".toByteArray(Charsets.UTF_8)
private val PIN_RECOVERY_HKDF_INFO = "tinfoil-passkey-kit-pin-recovery-v1".toByteArray(Charsets.UTF_8)
private val PIN_RECOVERY_AAD_PREFIX =
    "tinfoil-passkey-kit-pin-recovery-wrap-v1:".toByteArray(Charsets.UTF_8)
private val PIN_SEAL_HKDF_INFO = "tinfoil-passkey-kit-pin-seal-v1".toByteArray(Charsets.UTF_8)
private val PIN_SEAL_AAD_PREFIX = "tinfoil-passkey-kit-pin-seal-v1:".toByteArray(Charsets.UTF_8)

private val requiredBundleFields =
    setOf("version", "kdfIterations", "saltHex", "publicKeyHex", "ivHex", "wrappedPrivateKeyHex")
private val optionalBundleFields = setOf("recovery")
private val recoveryFields = setOf("ivHex", "wrappedPrivateKeyHex")
private val sealedPayloadFields = setOf("version", "ephemeralPublicKeyHex", "ivHex", "ciphertextBase64Url")

private val pinRandom = SecureRandom()
private val bcProvider = BouncyCastleProvider()
private val p256Spec: ECNamedCurveParameterSpec =
    SECNamedCurves.getByName(CURVE_NAME).let { params ->
        ECNamedCurveParameterSpec(CURVE_NAME, params.curve, params.g, params.n, params.h, params.seed)
    }

public data class PinLockRecoveryBundle(
    public val ivHex: String,
    public val wrappedPrivateKeyHex: String,
)

public data class PinLockBundle(
    public val version: Int = PIN_LOCK_VERSION,
    public val kdfIterations: Int,
    public val saltHex: String,
    public val publicKeyHex: String,
    public val ivHex: String,
    public val wrappedPrivateKeyHex: String,
    public val recovery: PinLockRecoveryBundle? = null,
)

public data class SealedPinLockPayload(
    public val version: Int = PIN_LOCK_VERSION,
    public val ephemeralPublicKeyHex: String,
    public val ivHex: String,
    public val ciphertextBase64Url: String,
)

public fun validatePinLockBundle(bundle: PinLockBundle) {
    if (bundle.version != PIN_LOCK_VERSION) {
        throw invalidInput("pin lock bundle version must be $PIN_LOCK_VERSION")
    }
    validateKdfIterations(bundle.kdfIterations)
    decodeExactLowercaseHex(bundle.saltHex, PIN_SALT_BYTES, "saltHex")
    decodeUncompressedPublicKey(bundle.publicKeyHex, "publicKeyHex")
    decodeExactLowercaseHex(bundle.ivHex, PIN_IV_BYTES, "ivHex")
    decodeExactLowercaseHex(bundle.wrappedPrivateKeyHex, PIN_WRAPPED_PRIVATE_KEY_BYTES, "wrappedPrivateKeyHex")
    bundle.recovery?.let { recovery ->
        decodeExactLowercaseHex(recovery.ivHex, PIN_IV_BYTES, "recovery.ivHex")
        decodeExactLowercaseHex(
            recovery.wrappedPrivateKeyHex,
            PIN_WRAPPED_PRIVATE_KEY_BYTES,
            "recovery.wrappedPrivateKeyHex",
        )
    }
}

public fun validateSealedPinLockPayload(payload: SealedPinLockPayload) {
    if (payload.version != PIN_LOCK_VERSION) {
        throw invalidInput("sealed pin lock payload version must be $PIN_LOCK_VERSION")
    }
    decodeUncompressedPublicKey(payload.ephemeralPublicKeyHex, "ephemeralPublicKeyHex")
    decodeExactLowercaseHex(payload.ivHex, PIN_IV_BYTES, "ivHex")
    val ciphertext = ByteCodec.base64UrlDecode(payload.ciphertextBase64Url, "ciphertextBase64Url")
    if (ciphertext.size < PIN_TAG_BYTES) {
        throw invalidInput("ciphertextBase64Url is shorter than the AES-GCM tag")
    }
}

public fun createPinLockBundle(
    pin: String,
    recoveryKey: KeyMaterial? = null,
    kdfIterations: Int = PIN_LOCK_DEFAULT_KDF_ITERATIONS,
): PinLockBundle {
    validateKdfIterations(kdfIterations)
    val pinBytes = validatePin(pin)
    var privateKeyBytes: ByteArray? = null
    return try {
        val keyPair = generateP256KeyPair()
        val scalarBytes = extractScalarBytes(keyPair.private)
        privateKeyBytes = scalarBytes
        val publicKeyBytes = extractUncompressedPublicKeyBytes(keyPair.public)
        val salt = randomBytes(PIN_SALT_BYTES)
        val iv = randomBytes(PIN_IV_BYTES)
        val pinKey = derivePinWrappingKey(pinBytes, salt, kdfIterations)
        val wrapped =
            aesGcmEncrypt(
                key = pinKey,
                iv = iv,
                plaintext = scalarBytes,
                aad = PIN_WRAP_AAD_PREFIX + publicKeyBytes,
                message = "failed to wrap PIN lock private key",
            )
        val recovery =
            recoveryKey?.let { material ->
                val recoveryIv = randomBytes(PIN_IV_BYTES)
                val recoveryKeySpec = deriveRecoveryWrappingKey(material)
                val recoveryWrapped =
                    aesGcmEncrypt(
                        key = recoveryKeySpec,
                        iv = recoveryIv,
                        plaintext = scalarBytes,
                        aad = PIN_RECOVERY_AAD_PREFIX + publicKeyBytes,
                        message = "failed to wrap PIN lock recovery key",
                    )
                PinLockRecoveryBundle(
                    ivHex = ByteCodec.hexEncode(recoveryIv),
                    wrappedPrivateKeyHex = ByteCodec.hexEncode(recoveryWrapped),
                )
            }
        PinLockBundle(
            version = PIN_LOCK_VERSION,
            kdfIterations = kdfIterations,
            saltHex = ByteCodec.hexEncode(salt),
            publicKeyHex = ByteCodec.hexEncode(publicKeyBytes),
            ivHex = ByteCodec.hexEncode(iv),
            wrappedPrivateKeyHex = ByteCodec.hexEncode(wrapped),
            recovery = recovery,
        )
    } finally {
        pinBytes.fill(0)
        privateKeyBytes?.fill(0)
    }
}

public fun unwrapPinLockPrivateKey(
    bundle: PinLockBundle,
    pin: String,
): KeyMaterial {
    validatePinLockBundle(bundle)
    val pinBytes = validatePin(pin)
    val publicKeyBytes = decodeUncompressedPublicKey(bundle.publicKeyHex, "publicKeyHex")
    val salt = decodeExactLowercaseHex(bundle.saltHex, PIN_SALT_BYTES, "saltHex")
    val iv = decodeExactLowercaseHex(bundle.ivHex, PIN_IV_BYTES, "ivHex")
    val wrapped = decodeExactLowercaseHex(bundle.wrappedPrivateKeyHex, PIN_WRAPPED_PRIVATE_KEY_BYTES, "wrappedPrivateKeyHex")
    return try {
        val pinKey = derivePinWrappingKey(pinBytes, salt, bundle.kdfIterations)
        val unwrapped =
            aesGcmDecrypt(
                key = pinKey,
                iv = iv,
                ciphertext = wrapped,
                aad = PIN_WRAP_AAD_PREFIX + publicKeyBytes,
                message = "failed to unwrap PIN lock private key",
            )
        try {
            verifyPrivateMatchesPublic(unwrapped, publicKeyBytes)
            KeyMaterial(unwrapped)
        } finally {
            unwrapped.fill(0)
        }
    } finally {
        pinBytes.fill(0)
    }
}

public fun unwrapPinLockPrivateKeyWithRecoveryKey(
    bundle: PinLockBundle,
    recoveryKey: KeyMaterial,
): KeyMaterial {
    validatePinLockBundle(bundle)
    val recovery = bundle.recovery ?: throw invalidInput("pin lock bundle has no recovery wrapper")
    val publicKeyBytes = decodeUncompressedPublicKey(bundle.publicKeyHex, "publicKeyHex")
    val iv = decodeExactLowercaseHex(recovery.ivHex, PIN_IV_BYTES, "recovery.ivHex")
    val wrapped =
        decodeExactLowercaseHex(
            recovery.wrappedPrivateKeyHex,
            PIN_WRAPPED_PRIVATE_KEY_BYTES,
            "recovery.wrappedPrivateKeyHex",
        )
    val recoveryKeySpec = deriveRecoveryWrappingKey(recoveryKey)
    val unwrapped =
        aesGcmDecrypt(
            key = recoveryKeySpec,
            iv = iv,
            ciphertext = wrapped,
            aad = PIN_RECOVERY_AAD_PREFIX + publicKeyBytes,
            message = "failed to recover PIN lock private key",
        )
    return try {
        verifyPrivateMatchesPublic(unwrapped, publicKeyBytes)
        KeyMaterial(unwrapped)
    } finally {
        unwrapped.fill(0)
    }
}

public fun verifyPinLock(
    bundle: PinLockBundle,
    pin: String,
): Boolean {
    validatePinLockBundle(bundle)
    validatePin(pin).fill(0)
    return try {
        unwrapPinLockPrivateKey(bundle, pin).erase()
        true
    } catch (e: PasskeyKeyException) {
        if (e.category == PasskeyKeyErrorCategory.OPERATION_FAILED) false else throw e
    }
}

public fun sealForPinLock(
    publicKeyHex: String,
    plaintext: ByteArray,
): SealedPinLockPayload {
    val recipientPublicKeyBytes = decodeUncompressedPublicKey(publicKeyHex, "publicKeyHex")
    val recipientPublicKey = decodeP256PublicKey(recipientPublicKeyBytes)
    val ephemeral = generateP256KeyPair()
    val ephemeralPublicKeyBytes = extractUncompressedPublicKeyBytes(ephemeral.public)
    val sharedSecret = deriveEcdhSharedSecret(ephemeral.private, recipientPublicKey)
    return try {
        val salt = ephemeralPublicKeyBytes + recipientPublicKeyBytes
        val contentKey = deriveSealContentKey(sharedSecret, salt)
        val iv = randomBytes(PIN_IV_BYTES)
        val ciphertext =
            aesGcmEncrypt(
                key = contentKey,
                iv = iv,
                plaintext = plaintext,
                aad = PIN_SEAL_AAD_PREFIX + salt,
                message = "failed to seal payload for PIN lock",
            )
        SealedPinLockPayload(
            version = PIN_LOCK_VERSION,
            ephemeralPublicKeyHex = ByteCodec.hexEncode(ephemeralPublicKeyBytes),
            ivHex = ByteCodec.hexEncode(iv),
            ciphertextBase64Url = ByteCodec.base64UrlEncode(ciphertext),
        )
    } finally {
        sharedSecret.fill(0)
    }
}

public fun openPinLockPayload(
    privateKey: KeyMaterial,
    publicKeyHex: String,
    sealed: SealedPinLockPayload,
): ByteArray {
    val recipientPublicKeyBytes = decodeUncompressedPublicKey(publicKeyHex, "publicKeyHex")
    validateSealedPinLockPayload(sealed)
    val ephemeralPublicKeyBytes = decodeUncompressedPublicKey(sealed.ephemeralPublicKeyHex, "ephemeralPublicKeyHex")
    val iv = decodeExactLowercaseHex(sealed.ivHex, PIN_IV_BYTES, "ivHex")
    val ciphertext = ByteCodec.base64UrlDecode(sealed.ciphertextBase64Url, "ciphertextBase64Url")

    val privateKeyBytes = privateKey.secret.copy()
    val sharedSecret =
        try {
            verifyPrivateMatchesPublic(privateKeyBytes, recipientPublicKeyBytes)
            val ecPrivateKey = decodeP256PrivateKey(privateKeyBytes)
            val ephemeralPublicKey = decodeP256PublicKey(ephemeralPublicKeyBytes)
            deriveEcdhSharedSecret(ecPrivateKey, ephemeralPublicKey)
        } finally {
            privateKeyBytes.fill(0)
        }
    return try {
        val salt = ephemeralPublicKeyBytes + recipientPublicKeyBytes
        val contentKey = deriveSealContentKey(sharedSecret, salt)
        aesGcmDecrypt(
            key = contentKey,
            iv = iv,
            ciphertext = ciphertext,
            aad = PIN_SEAL_AAD_PREFIX + salt,
            message = "failed to open sealed PIN lock payload",
        )
    } finally {
        sharedSecret.fill(0)
    }
}

public fun openPinLockPayloadWithPin(
    bundle: PinLockBundle,
    sealed: SealedPinLockPayload,
    pin: String,
): ByteArray {
    val privateKey = unwrapPinLockPrivateKey(bundle, pin)
    return try {
        openPinLockPayload(privateKey, bundle.publicKeyHex, sealed)
    } finally {
        privateKey.erase()
    }
}

public fun openPinLockPayloadWithRecoveryKey(
    bundle: PinLockBundle,
    sealed: SealedPinLockPayload,
    recoveryKey: KeyMaterial,
): ByteArray {
    val privateKey = unwrapPinLockPrivateKeyWithRecoveryKey(bundle, recoveryKey)
    return try {
        openPinLockPayload(privateKey, bundle.publicKeyHex, sealed)
    } finally {
        privateKey.erase()
    }
}

public fun encodePinLockBundle(bundle: PinLockBundle): String {
    validatePinLockBundle(bundle)
    val recoveryPart =
        bundle.recovery?.let { recovery ->
            ",\"recovery\":{\"ivHex\":\"${recovery.ivHex}\",\"wrappedPrivateKeyHex\":\"${recovery.wrappedPrivateKeyHex}\"}"
        } ?: ""
    return "{" +
        "\"version\":${bundle.version}," +
        "\"kdfIterations\":${bundle.kdfIterations}," +
        "\"saltHex\":\"${bundle.saltHex}\"," +
        "\"publicKeyHex\":\"${bundle.publicKeyHex}\"," +
        "\"ivHex\":\"${bundle.ivHex}\"," +
        "\"wrappedPrivateKeyHex\":\"${bundle.wrappedPrivateKeyHex}\"" +
        recoveryPart +
        "}"
}

public fun decodePinLockBundle(json: String): PinLockBundle {
    val record = parsePinLockJsonObject(json, "pin lock bundle")
    val keys = record.keySet()
    if (!keys.containsAll(requiredBundleFields) || !keys.all { it in requiredBundleFields || it in optionalBundleFields }) {
        throw invalidInput("pin lock bundle has unexpected or missing fields")
    }
    val version = requirePinLockInt(record["version"], "version")
    val kdfIterations = requirePinLockInt(record["kdfIterations"], "kdfIterations")
    val recovery =
        record["recovery"]?.let { element ->
            if (!element.isJsonObject) throw invalidInput("pin lock recovery bundle must be an object")
            val recoveryObj = element.asJsonObject
            if (recoveryObj.keySet() != recoveryFields) {
                throw invalidInput("pin lock recovery bundle has unexpected fields")
            }
            PinLockRecoveryBundle(
                ivHex = requirePinLockString(recoveryObj["ivHex"], "recovery.ivHex"),
                wrappedPrivateKeyHex = requirePinLockString(
                    recoveryObj["wrappedPrivateKeyHex"],
                    "recovery.wrappedPrivateKeyHex",
                ),
            )
        }
    val bundle =
        PinLockBundle(
            version = version,
            kdfIterations = kdfIterations,
            saltHex = requirePinLockString(record["saltHex"], "saltHex"),
            publicKeyHex = requirePinLockString(record["publicKeyHex"], "publicKeyHex"),
            ivHex = requirePinLockString(record["ivHex"], "ivHex"),
            wrappedPrivateKeyHex = requirePinLockString(record["wrappedPrivateKeyHex"], "wrappedPrivateKeyHex"),
            recovery = recovery,
        )
    validatePinLockBundle(bundle)
    return bundle
}

public fun encodeSealedPinLockPayload(payload: SealedPinLockPayload): String {
    validateSealedPinLockPayload(payload)
    return "{" +
        "\"version\":${payload.version}," +
        "\"ephemeralPublicKeyHex\":\"${payload.ephemeralPublicKeyHex}\"," +
        "\"ivHex\":\"${payload.ivHex}\"," +
        "\"ciphertextBase64Url\":\"${payload.ciphertextBase64Url}\"" +
        "}"
}

public fun decodeSealedPinLockPayload(json: String): SealedPinLockPayload {
    val record = parsePinLockJsonObject(json, "sealed pin lock payload")
    if (record.keySet() != sealedPayloadFields) {
        throw invalidInput("sealed pin lock payload has unexpected fields")
    }
    val payload =
        SealedPinLockPayload(
            version = requirePinLockInt(record["version"], "version"),
            ephemeralPublicKeyHex = requirePinLockString(record["ephemeralPublicKeyHex"], "ephemeralPublicKeyHex"),
            ivHex = requirePinLockString(record["ivHex"], "ivHex"),
            ciphertextBase64Url = requirePinLockString(record["ciphertextBase64Url"], "ciphertextBase64Url"),
        )
    validateSealedPinLockPayload(payload)
    return payload
}

private fun validatePin(pin: String): ByteArray {
    val bytes = pin.toByteArray(Charsets.UTF_8)
    if (bytes.isEmpty() || bytes.size > PIN_MAX_UTF8_BYTES) {
        bytes.fill(0)
        throw invalidInput("PIN must be between 1 and $PIN_MAX_UTF8_BYTES UTF-8 bytes")
    }
    return bytes
}

private fun validateKdfIterations(iterations: Int) {
    if (iterations < PIN_LOCK_MIN_KDF_ITERATIONS || iterations > PIN_LOCK_MAX_KDF_ITERATIONS) {
        throw invalidInput(
            "kdfIterations must be between $PIN_LOCK_MIN_KDF_ITERATIONS and $PIN_LOCK_MAX_KDF_ITERATIONS",
        )
    }
}

private fun decodeExactLowercaseHex(
    value: String,
    byteLength: Int,
    field: String,
): ByteArray {
    if (value.length != byteLength * 2 || !value.all { it in '0'..'9' || it in 'a'..'f' }) {
        throw invalidInput("$field must be a lowercase $byteLength-byte hex value")
    }
    return ByteCodec.hexDecode(value)
}

private fun decodeUncompressedPublicKey(
    value: String,
    field: String,
): ByteArray {
    val bytes = decodeExactLowercaseHex(value, PIN_PUBLIC_KEY_BYTES, field)
    if (bytes[0] != UNCOMPRESSED_POINT_PREFIX) {
        throw invalidInput("$field must be an uncompressed P-256 public key")
    }
    return bytes
}

private fun randomBytes(length: Int): ByteArray =
    failingAs("secure random generation failed") { ByteArray(length).also(pinRandom::nextBytes) }

private fun generateP256KeyPair(): java.security.KeyPair =
    failingAs("failed to generate P-256 keypair") {
        KeyPairGenerator.getInstance("EC", bcProvider).apply {
            initialize(ECGenParameterSpec(CURVE_NAME), pinRandom)
        }.generateKeyPair()
    }

private fun extractScalarBytes(privateKey: java.security.PrivateKey): ByteArray {
    val ecKey = privateKey as org.bouncycastle.jce.interfaces.ECPrivateKey
    return toFixedBytes(ecKey.d, PIN_PRIVATE_KEY_BYTES)
}

private fun extractUncompressedPublicKeyBytes(publicKey: java.security.PublicKey): ByteArray {
    val ecKey = publicKey as org.bouncycastle.jce.interfaces.ECPublicKey
    return ecKey.q.getEncoded(false)
}

private fun toFixedBytes(
    value: BigInteger,
    length: Int,
): ByteArray {
    val raw = value.toByteArray()
    val out = ByteArray(length)
    val srcPos = if (raw.size > length) raw.size - length else 0
    val copyLen = minOf(raw.size, length)
    System.arraycopy(raw, srcPos, out, length - copyLen, copyLen)
    return out
}

private fun decodeP256PublicKey(publicKeyBytes: ByteArray): java.security.PublicKey =
    try {
        val point = p256Spec.curve.decodePoint(publicKeyBytes)
        if (point.isInfinity || !point.isValid) {
            throw invalidInput("invalid P-256 public key")
        }
        KeyFactory.getInstance("EC", bcProvider).generatePublic(ECPublicKeySpec(point, p256Spec))
    } catch (e: PasskeyKeyException) {
        throw e
    } catch (e: Exception) {
        throw invalidInput("invalid P-256 public key", e)
    }

private fun decodeP256PrivateKey(privateKeyBytes: ByteArray): java.security.PrivateKey {
    val d = BigInteger(1, privateKeyBytes)
    if (d <= BigInteger.ZERO || d >= p256Spec.n) {
        throw PasskeyKeyException(PasskeyKeyErrorCategory.OPERATION_FAILED, "invalid P-256 private key")
    }
    return failingAs("invalid P-256 private key") {
        KeyFactory.getInstance("EC", bcProvider).generatePrivate(ECPrivateKeySpec(d, p256Spec))
    }
}

private fun verifyPrivateMatchesPublic(
    privateKeyBytes: ByteArray,
    publicKeyBytes: ByteArray,
) {
    if (privateKeyBytes.size != PIN_PRIVATE_KEY_BYTES) {
        throw PasskeyKeyException(PasskeyKeyErrorCategory.OPERATION_FAILED, "invalid P-256 private key length")
    }
    val d = BigInteger(1, privateKeyBytes)
    if (d <= BigInteger.ZERO || d >= p256Spec.n) {
        throw PasskeyKeyException(PasskeyKeyErrorCategory.OPERATION_FAILED, "invalid P-256 private key")
    }
    val derivedPublic = p256Spec.g.multiply(d).normalize().getEncoded(false)
    if (!MessageDigest.isEqual(derivedPublic, publicKeyBytes)) {
        throw PasskeyKeyException(
            PasskeyKeyErrorCategory.OPERATION_FAILED,
            "P-256 private key does not match public key",
        )
    }
}

private fun deriveEcdhSharedSecret(
    privateKey: java.security.PrivateKey,
    publicKey: java.security.PublicKey,
): ByteArray =
    failingAs("failed to derive ECDH shared secret") {
        KeyAgreement.getInstance("ECDH", bcProvider).apply {
            init(privateKey)
            doPhase(publicKey, true)
        }.generateSecret()
    }

private fun derivePinWrappingKey(
    pinBytes: ByteArray,
    salt: ByteArray,
    iterations: Int,
): SecretKeySpec {
    val generator = PKCS5S2ParametersGenerator(SHA256Digest())
    generator.init(pinBytes, salt, iterations)
    val keyParam = generator.generateDerivedParameters(PIN_KEY_BYTES * BITS_PER_BYTE) as KeyParameter
    val derived = keyParam.key
    return try {
        SecretKeySpec(derived, AES)
    } finally {
        derived.fill(0)
    }
}

private fun deriveRecoveryWrappingKey(recoveryKey: KeyMaterial): SecretKeySpec {
    val ikm = recoveryKey.secret.copy()
    val derived = ByteArray(PIN_KEY_BYTES)
    return try {
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(ikm, ByteArray(0), PIN_RECOVERY_HKDF_INFO))
        hkdf.generateBytes(derived, 0, derived.size)
        SecretKeySpec(derived, AES)
    } finally {
        ikm.fill(0)
        derived.fill(0)
    }
}

private fun deriveSealContentKey(
    sharedSecret: ByteArray,
    salt: ByteArray,
): SecretKeySpec {
    val derived = ByteArray(PIN_KEY_BYTES)
    return try {
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(sharedSecret, salt, PIN_SEAL_HKDF_INFO))
        hkdf.generateBytes(derived, 0, derived.size)
        SecretKeySpec(derived, AES)
    } finally {
        derived.fill(0)
    }
}

private fun aesGcmEncrypt(
    key: SecretKeySpec,
    iv: ByteArray,
    plaintext: ByteArray,
    aad: ByteArray,
    message: String,
): ByteArray =
    failingAs(message) {
        Cipher.getInstance(AES_GCM).apply {
            init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(PIN_TAG_BYTES * BITS_PER_BYTE, iv))
            updateAAD(aad)
        }.doFinal(plaintext)
    }

private fun aesGcmDecrypt(
    key: SecretKeySpec,
    iv: ByteArray,
    ciphertext: ByteArray,
    aad: ByteArray,
    message: String,
): ByteArray =
    failingAs(message) {
        Cipher.getInstance(AES_GCM).apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(PIN_TAG_BYTES * BITS_PER_BYTE, iv))
            updateAAD(aad)
        }.doFinal(ciphertext)
    }

private fun parsePinLockJsonObject(
    json: String,
    label: String,
): JsonObject {
    if (json.isEmpty() || json.first() == BYTE_ORDER_MARK) {
        throw invalidInput("$label JSON must be non-empty without a byte order mark")
    }
    val reader = JsonReader(StringReader(json)).apply { strictness = Strictness.STRICT }
    val element: JsonElement =
        try {
            val parsed = JsonParser.parseReader(reader)
            if (reader.peek() != JsonToken.END_DOCUMENT) {
                throw invalidInput("$label JSON has trailing content")
            }
            parsed
        } catch (e: PasskeyKeyException) {
            throw e
        } catch (e: JsonParseException) {
            throw invalidInput("$label JSON is malformed", e)
        } catch (e: IOException) {
            throw invalidInput("$label JSON is malformed", e)
        }
    if (!element.isJsonObject) {
        throw invalidInput("$label JSON must be an object")
    }
    return element.asJsonObject
}

private fun requirePinLockString(
    element: JsonElement?,
    field: String,
): String {
    if (element == null || !element.isJsonPrimitive || !element.asJsonPrimitive.isString) {
        throw invalidInput("$field must be a string")
    }
    return element.asString
}

private fun requirePinLockInt(
    element: JsonElement?,
    field: String,
): Int {
    if (element == null || !element.isJsonPrimitive || !element.asJsonPrimitive.isNumber) {
        throw invalidInput("$field must be an integer")
    }
    val primitive: JsonPrimitive = element.asJsonPrimitive
    val value = primitive.asString.toDoubleOrNull()
    if (
        value == null ||
        !value.isFinite() ||
        value != value.toLong().toDouble() ||
        value < Int.MIN_VALUE ||
        value > Int.MAX_VALUE
    ) {
        throw invalidInput("$field must be an integer")
    }
    return value.toInt()
}
