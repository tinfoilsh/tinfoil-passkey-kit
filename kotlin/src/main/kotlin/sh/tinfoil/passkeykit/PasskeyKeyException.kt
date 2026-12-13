package sh.tinfoil.passkeykit

/** The category of a [PasskeyKeyException]; branch on it, not on the message. */
public enum class PasskeyKeyErrorCategory {
    /** A definitive check shows a required platform or PRF feature is unavailable. */
    UNSUPPORTED,

    /** The user, the caller, or the platform cancelled the operation. */
    CANCELLED,

    /** The platform request or a deadline expired. */
    TIMEOUT,

    /** Another ceremony is already active. */
    OPERATION_IN_PROGRESS,

    /** The profile, credential metadata, wrapped fields, or key is invalid. */
    INVALID_INPUT,

    /** Authorization, random generation, derivation, or authenticated decryption failed. */
    OPERATION_FAILED,
}

/** A failure of the kit, in exactly one [category]. The message is diagnostic only. */
public class PasskeyKeyException(
    public val category: PasskeyKeyErrorCategory,
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

internal fun invalidInput(
    message: String,
    cause: Throwable? = null,
): PasskeyKeyException = PasskeyKeyException(PasskeyKeyErrorCategory.INVALID_INPUT, message, cause)

internal fun operationFailed(
    message: String,
    cause: Throwable,
): PasskeyKeyException = PasskeyKeyException(PasskeyKeyErrorCategory.OPERATION_FAILED, message, cause)
