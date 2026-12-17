package sh.tinfoil.passkeykit

internal const val AES_GCM_IV_BYTES = 12
internal const val AES_GCM_TAG_BYTES = 16

// WebAuthn's limit on a credential ID's length.
private const val MAX_CREDENTIAL_ID_BYTES = 1023

private val kekIvFormat = Regex("[0-9a-f]{${AES_GCM_IV_BYTES * 2}}")
private val wrappedKeyFormat = Regex("[0-9a-f]{${(SECRET_BYTES + AES_GCM_TAG_BYTES) * 2}}")

/**
 * A key wrapped under a passkey's PRF output: the profile it was wrapped
 * with, the passkey's credential ID, and the AES-GCM IV and ciphertext with
 * its tag appended. None of these is secret.
 *
 * @throws PasskeyKeyException [PasskeyKeyErrorCategory.INVALID_INPUT] unless
 * [credentialId] is canonical unpadded base64url of 1 to 1023 bytes, [kekIvHex] is 12 bytes and
 * [wrappedKeyHex] 48 bytes of lowercase hexadecimal.
 */
public data class WrappedKey(
    public val profile: PasskeyKeyProfile,
    public val credentialId: String,
    public val kekIvHex: String,
    public val wrappedKeyHex: String,
) {
    init {
        if (ByteCodec.base64UrlDecode(credentialId, "credentialId").size > MAX_CREDENTIAL_ID_BYTES) {
            throw invalidInput("credentialId must be at most $MAX_CREDENTIAL_ID_BYTES bytes")
        }
        if (!kekIvFormat.matches(kekIvHex)) {
            throw invalidInput("kekIvHex must be a lowercase 12-byte hex value")
        }
        if (!wrappedKeyFormat.matches(wrappedKeyHex)) {
            throw invalidInput("wrappedKeyHex has an invalid format or length")
        }
    }
}
