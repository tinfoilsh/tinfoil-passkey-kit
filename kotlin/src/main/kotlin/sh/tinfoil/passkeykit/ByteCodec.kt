package sh.tinfoil.passkeykit

import kotlin.io.encoding.Base64

internal object ByteCodec {
    private val base64Url = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT)

    fun base64UrlEncode(bytes: ByteArray): String = base64Url.encode(bytes)

    /** Decodes [value] only if it is non-empty, canonical, unpadded base64url. */
    fun base64UrlDecode(
        value: String,
        field: String,
    ): ByteArray {
        val bytes =
            try {
                base64Url.decode(value)
            } catch (e: IllegalArgumentException) {
                throw invalidInput("$field must be unpadded base64url", e)
            }
        // The decoder promises only its alphabet and padding; re-encoding proves the form canonical.
        if (bytes.isEmpty() || base64UrlEncode(bytes) != value) {
            throw invalidInput("$field must use canonical unpadded base64url")
        }
        return bytes
    }

    fun hexEncode(bytes: ByteArray): String = bytes.toHexString()

    /** Decodes hexadecimal that a caller has already checked is lowercase and of even length. */
    fun hexDecode(value: String): ByteArray = value.hexToByteArray()
}
