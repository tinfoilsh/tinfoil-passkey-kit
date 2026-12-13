package sh.tinfoil.passkeykit

internal const val AES_GCM_IV_BYTES = 12
internal const val AES_GCM_TAG_BYTES = 16

private val kekIvFormat = Regex("[0-9a-f]{${AES_GCM_IV_BYTES * 2}}")
private val wrappedKeyFormat = Regex("[0-9a-f]{${(SECRET_BYTES + AES_GCM_TAG_BYTES) * 2}}")

/**
 * A key wrapped under a passkey's PRF output: the profile it was wrapped
 * with, the passkey's credential ID, and the AES-GCM IV and ciphertext with
 * its tag appended. None of these is secret.
 *
 * @throws PasskeyKeyException [PasskeyKeyErrorCategory.INVALID_INPUT] unless
 * [credentialId] is canonical unpadded base64url, [kekIvHex] is 12 bytes and
 * [wrappedKeyHex] 48 bytes of lowercase hexadecimal.
 */
public data class WrappedKey(
    public val profile: PasskeyKeyProfile,
    public val credentialId: String,
    public val kekIvHex: String,
    public val wrappedKeyHex: String,
) {
    init {
        ByteCodec.base64UrlDecode(credentialId, "credentialId")
        if (!kekIvFormat.matches(kekIvHex)) {
            throw invalidInput("kekIvHex must be a lowercase 12-byte hex value")
        }
        if (!wrappedKeyFormat.matches(wrappedKeyHex)) {
            throw invalidInput("wrappedKeyHex has an invalid format or length")
        }
    }
}
