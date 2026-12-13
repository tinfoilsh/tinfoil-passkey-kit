package sh.tinfoil.passkeykit

import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParseException
import com.google.gson.JsonParser
import com.google.gson.JsonPrimitive
import com.google.gson.Strictness
import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import java.io.IOException
import java.io.StringReader

private const val BYTE_ORDER_MARK = '\uFEFF'
private const val FIRST_PRINTABLE = ' '
private const val UNICODE_ESCAPE_DIGITS = 4
private const val HEX_RADIX = 16

private val recordFields = setOf("version", "profile", "credentialId", "kekIvHex", "wrappedKeyHex")
private val profileFields = setOf("version", "relyingPartyId", "prfSalt", "hkdfInfo")

/**
 * The canonical JSON record of [wrappedKey]: its fields in the documented
 * order, with no insignificant whitespace, as the JavaScript and Swift
 * implementations emit it. Encode it as UTF-8 to store it.
 */
public fun encodeWrappedKeyRecord(wrappedKey: WrappedKey): String {
    val profile = wrappedKey.profile
    return "{" +
        "\"version\":$SUPPORTED_VERSION," +
        "\"profile\":{" +
        "\"version\":${profile.version}," +
        "\"relyingPartyId\":${jsonString(profile.relyingPartyId)}," +
        "\"prfSalt\":${jsonString(ByteCodec.base64UrlEncode(profile.prfSalt))}," +
        "\"hkdfInfo\":${jsonString(ByteCodec.base64UrlEncode(profile.hkdfInfo))}" +
        "}," +
        "\"credentialId\":${jsonString(wrappedKey.credentialId)}," +
        "\"kekIvHex\":${jsonString(wrappedKey.kekIvHex)}," +
        "\"wrappedKeyHex\":${jsonString(wrappedKey.wrappedKeyHex)}" +
        "}"
}

/**
 * Reads a wrapped key record in any key order and with any insignificant
 * whitespace. The JSON must be strict RFC 8259 JSON without a byte order
 * mark, with exactly the documented fields, record and profile version 1, and
 * valid encodings.
 *
 * @throws PasskeyKeyException [PasskeyKeyErrorCategory.INVALID_INPUT] for
 * any record that is not.
 */
public fun decodeWrappedKeyRecord(json: String): WrappedKey {
    // Gson skips a leading byte order mark, which JSON.parse and the Swift decoder refuse.
    if (json.firstOrNull() == BYTE_ORDER_MARK) {
        throw invalidInput("wrapped key JSON must not start with a byte order mark")
    }
    val record =
        parseStrictJson(json).withExactly(recordFields)
            ?: throw invalidInput("wrapped key record has unexpected fields")
    requireVersionOne(record["version"], "wrapped key record")
    val profile =
        record["profile"].withExactly(profileFields)
            ?: throw invalidInput("wrapped key profile record has unexpected fields")
    requireVersionOne(profile["version"], "wrapped key profile")
    return WrappedKey(
        profile =
            PasskeyKeyProfile(
                version = SUPPORTED_VERSION,
                relyingPartyId = profile.string("relyingPartyId", "profile.relyingPartyId"),
                prfSalt = profile.base64Url("prfSalt", "profile.prfSalt"),
                hkdfInfo = profile.base64Url("hkdfInfo", "profile.hkdfInfo"),
            ),
        credentialId = record.string("credentialId", "credentialId"),
        kekIvHex = record.string("kekIvHex", "kekIvHex"),
        wrappedKeyHex = record.string("wrappedKeyHex", "wrappedKeyHex"),
    )
}

private fun parseStrictJson(json: String): JsonElement {
    val reader = JsonReader(StringReader(json)).apply { strictness = Strictness.STRICT }
    try {
        val element = JsonParser.parseReader(reader)
        if (reader.peek() != JsonToken.END_DOCUMENT) throw invalidInput("wrapped key JSON is malformed")
        return element
    } catch (e: JsonParseException) {
        throw invalidInput("wrapped key JSON is malformed", e)
    } catch (e: IOException) {
        throw invalidInput("wrapped key JSON is malformed", e)
    }
}

private fun JsonElement?.withExactly(fields: Set<String>): JsonObject? =
    (this as? JsonObject)?.takeIf { it.keySet() == fields }

/** As JSON.parse reads it: any JSON number equal to 1, such as `1`, `1.0` or `1e0`. */
private fun requireVersionOne(
    value: JsonElement?,
    field: String,
) {
    if (value !is JsonPrimitive || !value.isNumber || value.asDouble != SUPPORTED_VERSION.toDouble()) {
        throw invalidInput("$field version must be $SUPPORTED_VERSION")
    }
}

private fun JsonObject.string(
    name: String,
    field: String,
): String {
    val value = get(name)
    if (value !is JsonPrimitive || !value.isString) throw invalidInput("$field must be a string")
    return value.asString
}

private fun JsonObject.base64Url(
    name: String,
    field: String,
): ByteArray = ByteCodec.base64UrlDecode(string(name, field), field)

/** [value] as JSON.stringify quotes it, so that every implementation emits the same record. */
private fun jsonString(value: String): String =
    buildString {
        append('"')
        value.forEachIndexed { index, char ->
            when {
                char == '"' -> append("\\\"")
                char == '\\' -> append("\\\\")
                char == '\b' -> append("\\b")
                char == '\t' -> append("\\t")
                char == '\n' -> append("\\n")
                char == '\u000C' -> append("\\f")
                char == '\r' -> append("\\r")
                char < FIRST_PRINTABLE || value.isLoneSurrogateAt(index) ->
                    append("\\u").append(char.code.toString(HEX_RADIX).padStart(UNICODE_ESCAPE_DIGITS, '0'))
                else -> append(char)
            }
        }
        append('"')
    }

private fun String.isLoneSurrogateAt(index: Int): Boolean {
    val char = this[index]
    return when {
        char.isHighSurrogate() -> getOrNull(index + 1)?.isLowSurrogate() != true
        char.isLowSurrogate() -> getOrNull(index - 1)?.isHighSurrogate() != true
        else -> false
    }
}
