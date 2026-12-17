package sh.tinfoil.passkeykit

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.io.File

/** The JavaScript and Swift implementations' shared vectors, from `Fixtures/interop.json`. */
internal object InteropFixtures {
    private val root: JsonObject =
        JsonParser.parseString(File(System.getProperty("passkeykit.interopFixtures")).readText()).asJsonObject

    class Vector(
        val name: String,
        val wrappedKey: WrappedKey,
        val prfOutput: ByteArray,
        val key: ByteArray,
        val canonicalRecord: String,
        val removalSecret: ByteArray,
        val removalVerifierHex: String,
    )

    class MalformedField(
        val field: String,
        val value: String,
    )

    val vectors: List<Vector> =
        root.getAsJsonObject("vectors").entrySet().map { (name, value) ->
            val vector = value.asJsonObject
            Vector(
                name = name,
                wrappedKey = wrappedKey(vector.getAsJsonObject("wrappedKey")),
                prfOutput = vector.hex("prfOutputHex"),
                key = vector.hex("keyHex"),
                canonicalRecord = vector["canonicalRecord"].asString,
                removalSecret = vector.hex("removalSecretHex"),
                removalVerifierHex = vector["removalVerifierHex"].asString,
            )
        }

    private val negative: JsonObject = root.getAsJsonObject("negative")

    val profileMismatch: PasskeyKeyProfile = profile(negative.getAsJsonObject("profileMismatch"))

    val tamperedWrappedKeyHex: String = negative["tamperedWrappedKeyHex"].asString

    val shortPrfOutput: ByteArray = negative.hex("shortPrfOutputHex")

    val nonOpeningPrfOutput: ByteArray = negative.hex("nonOpeningPrfOutputHex")

    val malformedFields: List<MalformedField> =
        negative.getAsJsonArray("malformedFields").map {
            MalformedField(it.asJsonObject["field"].asString, it.asJsonObject["value"].asString)
        }

    fun vector(name: String): Vector = vectors.single { it.name == name }

    private fun wrappedKey(value: JsonObject): WrappedKey =
        WrappedKey(
            profile = profile(value.getAsJsonObject("profile")),
            credentialId = value["credentialId"].asString,
            kekIvHex = value["kekIvHex"].asString,
            wrappedKeyHex = value["wrappedKeyHex"].asString,
        )

    private fun profile(value: JsonObject): PasskeyKeyProfile =
        PasskeyKeyProfile(
            version = value["version"].asInt,
            relyingPartyId = value["relyingPartyId"].asString,
            prfSalt = value.hex("prfSaltHex"),
            hkdfInfo = value.hex("hkdfInfoHex"),
        )

    private fun JsonObject.hex(name: String): ByteArray = get(name).asString.hexToByteArray()
}
