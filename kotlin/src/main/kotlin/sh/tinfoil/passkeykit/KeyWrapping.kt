package sh.tinfoil.passkeykit

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import java.security.GeneralSecurityException
import java.security.ProviderException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

private const val AES = "AES"
private const val AES_GCM = "AES/GCM/NoPadding"
private const val BITS_PER_BYTE = 8

private val random = SecureRandom()

/**
 * Wraps a 32-byte [key] with a key derived from raw WebAuthn PRF output,
 * without starting a ceremony or accessing storage. The PRF output is secret
 * key material: avoid logging, transmitting, or retaining it longer than
 * necessary.
 *
 * @throws PasskeyKeyException [PasskeyKeyErrorCategory.INVALID_INPUT] for a
 * credential ID that is not canonical unpadded base64url or an erased secret,
 * or [PasskeyKeyErrorCategory.OPERATION_FAILED] if encryption fails.
 */
public fun wrapKey(
    profile: PasskeyKeyProfile,
    credentialId: String,
    prfOutput: PrfOutput,
    key: KeyMaterial,
): WrappedKey = wrapKeyWithIv(profile, credentialId, prfOutput, key, randomIv())

private fun randomIv(): ByteArray =
    failingAs("secure random generation failed") { ByteArray(AES_GCM_IV_BYTES).also(random::nextBytes) }

/**
 * [wrapKey] with a chosen IV, for the interoperability vectors only. Synthetic,
 * so that Java, which sees internal top-level functions as public, cannot call it.
 */
@JvmSynthetic
internal fun wrapKeyWithIv(
    profile: PasskeyKeyProfile,
    credentialId: String,
    prfOutput: PrfOutput,
    key: KeyMaterial,
    iv: ByteArray,
): WrappedKey {
    if (iv.size != AES_GCM_IV_BYTES) throw invalidInput("AES-GCM IV must be exactly $AES_GCM_IV_BYTES bytes")
    val plaintext = key.secret.copy()
    val sealed =
        try {
            failingAs("failed to wrap key") {
                aesGcm(Cipher.ENCRYPT_MODE, wrappingKey(prfOutput, profile), iv).doFinal(plaintext)
            }
        } finally {
            plaintext.fill(0)
        }
    return WrappedKey(profile, credentialId, ByteCodec.hexEncode(iv), ByteCodec.hexEncode(sealed))
}

/**
 * Unwraps [wrapped] with a key derived from raw WebAuthn PRF output, without
 * starting a ceremony or accessing storage. The PRF output is secret key
 * material: avoid logging, transmitting, or retaining it longer than
 * necessary.
 *
 * @throws PasskeyKeyException [PasskeyKeyErrorCategory.INVALID_INPUT] if
 * [wrapped] was made with another profile or the PRF output was erased, or
 * [PasskeyKeyErrorCategory.OPERATION_FAILED] if authenticated decryption fails.
 */
public fun unwrapKey(
    profile: PasskeyKeyProfile,
    prfOutput: PrfOutput,
    wrapped: WrappedKey,
): KeyMaterial {
    if (wrapped.profile != profile) throw invalidInput("wrapped key profile mismatch")
    val opened =
        failingAs("failed to recover key") {
            aesGcm(Cipher.DECRYPT_MODE, wrappingKey(prfOutput, profile), ByteCodec.hexDecode(wrapped.kekIvHex))
                .doFinal(ByteCodec.hexDecode(wrapped.wrappedKeyHex))
        }
    return try {
        KeyMaterial(opened)
    } finally {
        opened.fill(0)
    }
}

/** HKDF-SHA-256 of the PRF output, with an empty salt and the profile's info, as an AES-256 key. */
private fun wrappingKey(
    prfOutput: PrfOutput,
    profile: PasskeyKeyProfile,
): SecretKeySpec {
    val inputKey = prfOutput.secret.copy()
    val derived = ByteArray(SECRET_BYTES)
    try {
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(inputKey, ByteArray(0), profile.hkdfInfo))
        hkdf.generateBytes(derived, 0, derived.size)
        return SecretKeySpec(derived, AES)
    } finally {
        inputKey.fill(0)
        derived.fill(0)
    }
}

/**
 * Runs [block], reporting a JCA failure as [PasskeyKeyErrorCategory.OPERATION_FAILED]:
 * a checked [GeneralSecurityException], or the [ProviderException] a provider
 * throws for an internal failure. Synthetic, so that Java cannot call it.
 */
@JvmSynthetic
internal inline fun <T> failingAs(
    message: String,
    block: () -> T,
): T =
    try {
        block()
    } catch (e: GeneralSecurityException) {
        throw operationFailed(message, e)
    } catch (e: ProviderException) {
        throw operationFailed(message, e)
    }

private fun aesGcm(
    mode: Int,
    key: SecretKeySpec,
    iv: ByteArray,
): Cipher =
    Cipher.getInstance(AES_GCM).apply {
        init(mode, key, GCMParameterSpec(AES_GCM_TAG_BYTES * BITS_PER_BYTE, iv))
    }
