package sh.tinfoil.passkeykit

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import java.security.MessageDigest

private val REMOVAL_SECRET_INFO = "tinfoil-passkey-kit-removal-v1".encodeToByteArray()

/**
 * Derives the secret that proves its holder knows the PRF output of the
 * passkey [wrapped] was wrapped under, for a server that deletes a wrapped key only on that proof.
 * It is HKDF-SHA-256 of the raw WebAuthn PRF output, salted with the wrapped
 * key's IV, under an info of its own: it reveals nothing about the
 * key-encryption key, and each wrapped key has its own. Send it only to remove
 * that wrapped key; store [removalVerifierHex] of it instead.
 *
 * @throws PasskeyKeyException [PasskeyKeyErrorCategory.INVALID_INPUT] if
 * [wrapped] was made with another profile or the PRF output was erased, or
 * [PasskeyKeyErrorCategory.OPERATION_FAILED] if the PRF output does not open
 * [wrapped]: a server that takes the first verifier sent for a wrapped key
 * would otherwise let that output's holder remove a wrapped key its passkey
 * does not open.
 */
public fun deriveRemovalSecret(
    profile: PasskeyKeyProfile,
    prfOutput: PrfOutput,
    wrapped: WrappedKey,
): RemovalSecret {
    unwrapKey(profile, prfOutput, wrapped).erase()
    val inputKey = prfOutput.secret.copy()
    val derived = ByteArray(SECRET_BYTES)
    try {
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(inputKey, ByteCodec.hexDecode(wrapped.kekIvHex), REMOVAL_SECRET_INFO))
        hkdf.generateBytes(derived, 0, derived.size)
        return RemovalSecret(derived)
    } finally {
        inputKey.fill(0)
        derived.fill(0)
    }
}

/**
 * The lowercase hex SHA-256 of [removalSecret], which a server stores with the
 * wrapped key to check the secret against when it is removed. It is not
 * secret.
 *
 * @throws PasskeyKeyException [PasskeyKeyErrorCategory.INVALID_INPUT] if the
 * secret was erased, or [PasskeyKeyErrorCategory.OPERATION_FAILED] if hashing
 * fails.
 */
public fun removalVerifierHex(removalSecret: RemovalSecret): String {
    val bytes = removalSecret.secret.copy()
    try {
        return ByteCodec.hexEncode(failingAs("failed to derive removal verifier") { MessageDigest.getInstance("SHA-256").digest(bytes) })
    } finally {
        bytes.fill(0)
    }
}

/**
 * [removalSecret] as the lowercase hex a server takes to remove its wrapped
 * key. The hex is the secret itself: send it only for that removal.
 *
 * @throws PasskeyKeyException [PasskeyKeyErrorCategory.INVALID_INPUT] if the
 * secret was erased.
 */
public fun removalSecretHex(removalSecret: RemovalSecret): String {
    val bytes = removalSecret.secret.copy()
    try {
        return ByteCodec.hexEncode(bytes)
    } finally {
        bytes.fill(0)
    }
}
