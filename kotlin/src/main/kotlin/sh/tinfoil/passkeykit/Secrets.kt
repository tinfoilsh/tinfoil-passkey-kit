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

    /** Overwrites the bytes with zeros; any later use is refused. */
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
    public fun toByteArray(): ByteArray = secret.read().copyOf()

    /** Overwrites the bytes with zeros; any later use is refused. */
    public fun erase(): Unit = secret.erase()

    /** Compares in constant time; an erased key equals only itself. */
    override fun equals(other: Any?): Boolean = this === other || (other is KeyMaterial && secret.sameAs(other.secret))

    // Every key has the same hash, which says nothing of its bytes.
    override fun hashCode(): Int = KeyMaterial::class.hashCode()

    override fun toString(): String = "KeyMaterial(redacted)"
}

/** Exactly 32 secret bytes, copied in, which can be erased and are refused once erased. */
internal class SecretBytes(
    bytes: ByteArray,
    private val name: String,
) {
    private val value = bytes.copyOf()
    private var erased = false

    init {
        if (value.size != SECRET_BYTES) throw invalidInput("$name must be exactly $SECRET_BYTES bytes")
    }

    fun read(): ByteArray {
        if (erased) throw invalidInput("$name was erased")
        return value
    }

    fun erase() {
        value.fill(0)
        erased = true
    }

    fun sameAs(other: SecretBytes): Boolean = !erased && !other.erased && MessageDigest.isEqual(value, other.value)
}
