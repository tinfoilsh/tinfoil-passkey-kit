package sh.tinfoil.passkeykit

import java.util.Objects

internal const val SUPPORTED_VERSION = 1

/**
 * The values that select a wrapped key's cryptographic domain. They are not
 * secret, but every field must stay the same for existing records. Only
 * version 1 exists.
 *
 * @throws PasskeyKeyException [PasskeyKeyErrorCategory.INVALID_INPUT] for
 * another version or an empty field.
 */
public class PasskeyKeyProfile(
    public val version: Int,
    public val relyingPartyId: String,
    prfSalt: ByteArray,
    hkdfInfo: ByteArray,
) {
    internal val salt: ByteArray = prfSalt.copyOf()
    internal val info: ByteArray = hkdfInfo.copyOf()

    /** A copy of the PRF salt. */
    public val prfSalt: ByteArray get() = salt.copyOf()

    /** A copy of the HKDF info. */
    public val hkdfInfo: ByteArray get() = info.copyOf()

    init {
        if (version != SUPPORTED_VERSION) throw invalidInput("profile version must be $SUPPORTED_VERSION")
        if (relyingPartyId.isEmpty()) throw invalidInput("relying-party ID must not be empty")
        if (salt.isEmpty()) throw invalidInput("PRF salt must not be empty")
        if (info.isEmpty()) throw invalidInput("HKDF info must not be empty")
    }

    override fun equals(other: Any?): Boolean =
        other is PasskeyKeyProfile &&
            version == other.version &&
            relyingPartyId == other.relyingPartyId &&
            salt.contentEquals(other.salt) &&
            info.contentEquals(other.info)

    override fun hashCode(): Int = Objects.hash(version, relyingPartyId, salt.contentHashCode(), info.contentHashCode())

    override fun toString(): String =
        "PasskeyKeyProfile(version=$version, relyingPartyId=$relyingPartyId, " +
            "prfSalt=${ByteCodec.base64UrlEncode(salt)}, hkdfInfo=${ByteCodec.base64UrlEncode(info)})"
}
