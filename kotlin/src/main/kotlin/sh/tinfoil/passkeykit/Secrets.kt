package sh.tinfoil.passkeykit

import java.security.MessageDigest

internal const val SECRET_BYTES = 32

/**
 * Raw WebAuthn PRF output: exactly 32 bytes that derive the key-encryption
 * key, so secret key material. Never logged or printed; [erase] it once it is
 * no longer needed.
 */
public class PrfOutput(
    bytes: ByteArray,
) {
    // Synthetic, so that Java, which sees internal members as public, cannot reach the bytes.
    @get:JvmSynthetic
    internal val secret = SecretBytes(bytes, "PRF output")

    /**
     * Overwrites the bytes with zeros; any later use is refused. An operation
     * on another thread either reads the bytes first or is refused.
     */
    public fun erase(): Unit = secret.erase()

    /** Compares in constant time; an erased output equals only itself. */
    override fun equals(other: Any?): Boolean = this === other || (other is PrfOutput && secret.sameAs(other.secret))

    // Every output has the same hash, which says nothing of its bytes.
    override fun hashCode(): Int = PrfOutput::class.hashCode()

    override fun toString(): String = "PrfOutput(redacted)"
}

/**
 * The 32-byte key that a [WrappedKey] protects. Never logged or printed;
 * [erase] it once it is no longer needed.
 */
public class KeyMaterial(
    bytes: ByteArray,
) {
    @get:JvmSynthetic
    internal val secret = SecretBytes(bytes, "key")

    /** A copy of the key's bytes, which the caller owns and should clear after use. */
    public fun toByteArray(): ByteArray = secret.copy()

    /**
     * Overwrites the bytes with zeros; any later use is refused. An operation
     * on another thread either reads the bytes first or is refused.
     */
    public fun erase(): Unit = secret.erase()

    /** Compares in constant time; an erased key equals only itself. */
    override fun equals(other: Any?): Boolean = this === other || (other is KeyMaterial && secret.sameAs(other.secret))

    // Every key has the same hash, which says nothing of its bytes.
    override fun hashCode(): Int = KeyMaterial::class.hashCode()

    override fun toString(): String = "KeyMaterial(redacted)"
}

/**
 * The secret that proves its holder knows the PRF output of the passkey a
 * [WrappedKey] was wrapped under, from [deriveRemovalSecret]. Never logged or printed; send it only to
 * remove that wrapped key, and [erase] it once it is no longer needed.
 */
public class RemovalSecret(
    bytes: ByteArray,
) {
    @get:JvmSynthetic
    internal val secret = SecretBytes(bytes, "removal secret")

    /** A copy of the secret's bytes, which the caller owns and should clear after use. */
    public fun toByteArray(): ByteArray = secret.copy()

    /**
     * Overwrites the bytes with zeros; any later use is refused. An operation
     * on another thread either reads the bytes first or is refused.
     */
    public fun erase(): Unit = secret.erase()

    /** Compares in constant time; an erased secret equals only itself. */
    override fun equals(other: Any?): Boolean = this === other || (other is RemovalSecret && secret.sameAs(other.secret))

    // Every secret has the same hash, which says nothing of its bytes.
    override fun hashCode(): Int = RemovalSecret::class.hashCode()

    override fun toString(): String = "RemovalSecret(redacted)"
}

/**
 * Exactly 32 secret bytes, copied in and only ever handed out as copies, which
 * can be erased and are refused once erased. Reading and erasing hold the same
 * lock, so no reader sees bytes that are being erased.
 */
internal class SecretBytes(
    bytes: ByteArray,
    private val name: String,
) {
    init {
        if (bytes.size != SECRET_BYTES) throw invalidInput("$name must be exactly $SECRET_BYTES bytes")
    }

    private val value = bytes.copyOf()
    private var erased = false

    /** A copy of the bytes, which the caller zeroes once used. */
    fun copy(): ByteArray = copyOrNull() ?: throw invalidInput("$name was erased")

    @Synchronized
    fun erase() {
        value.fill(0)
        erased = true
    }

    // Each side is copied under its own lock, never both at once, so two
    // comparisons in opposite directions cannot deadlock.
    fun sameAs(other: SecretBytes): Boolean {
        val mine = copyOrNull()
        val theirs = other.copyOrNull()
        return try {
            mine != null && theirs != null && MessageDigest.isEqual(mine, theirs)
        } finally {
            mine?.fill(0)
            theirs?.fill(0)
        }
    }

    @Synchronized
    private fun copyOrNull(): ByteArray? = if (erased) null else value.copyOf()
}
