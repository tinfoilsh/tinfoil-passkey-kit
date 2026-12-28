package sh.tinfoil.passkeykit

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.io.File
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PinLockTest {
    private val fixture: JsonObject by lazy {
        JsonParser.parseString(File(System.getProperty("passkeykit.pinLockFixtures")).readText()).asJsonObject
    }

    @Test
    fun opensJavaScriptInteropVectorWithPinAndRecoveryKey() {
        val canonicalBundle = fixture["canonicalBundle"].asString
        val canonicalSealed = fixture["canonicalSealed"].asString
        val pin = fixture["pin"].asString
        val wrongPin = fixture["wrongPin"].asString
        val recoveryKey = KeyMaterial(fixture["recoveryKeyHex"].asString.hexToByteArray())
        val expectedPlaintext = fixture["plaintext"].asString

        val bundle = decodePinLockBundle(canonicalBundle)
        val sealed = decodeSealedPinLockPayload(canonicalSealed)
        assertEquals(canonicalBundle, encodePinLockBundle(bundle))
        assertEquals(canonicalSealed, encodeSealedPinLockPayload(sealed))

        assertTrue(verifyPinLock(bundle, pin))
        assertFalse(verifyPinLock(bundle, wrongPin))

        val openedWithPin = openPinLockPayloadWithPin(bundle, sealed, pin)
        assertEquals(expectedPlaintext, openedWithPin.decodeToString())

        val openedWithRecovery = openPinLockPayloadWithRecoveryKey(bundle, sealed, recoveryKey)
        assertEquals(expectedPlaintext, openedWithRecovery.decodeToString())

        val emptyObj = fixture.getAsJsonObject("emptySealed")
        val emptySealed =
            SealedPinLockPayload(
                version = emptyObj["version"].asInt,
                ephemeralPublicKeyHex = emptyObj["ephemeralPublicKeyHex"].asString,
                ivHex = emptyObj["ivHex"].asString,
                ciphertextBase64Url = emptyObj["ciphertextBase64Url"].asString,
            )
        assertEquals(0, openPinLockPayloadWithPin(bundle, emptySealed, pin).size)
        recoveryKey.erase()
    }

    @Test
    fun createsBundleSealsOpensAndRejectsWrongSecrets() {
        val recoveryKey = KeyMaterial(ByteArray(32) { (it + 10).toByte() })
        val bundle = createPinLockBundle("4826", recoveryKey = recoveryKey, kdfIterations = PIN_LOCK_MIN_KDF_ITERATIONS)
        val plaintext = "kotlin-sealed-local-chat".toByteArray(Charsets.UTF_8)
        val sealed = sealForPinLock(bundle.publicKeyHex, plaintext)

        val privateKey = unwrapPinLockPrivateKey(bundle, "4826")
        assertContentEquals(plaintext, openPinLockPayload(privateKey, bundle.publicKeyHex, sealed))
        privateKey.erase()

        assertContentEquals(plaintext, openPinLockPayloadWithRecoveryKey(bundle, sealed, recoveryKey))
        assertFalse(verifyPinLock(bundle, "0000"))

        assertRefused(PasskeyKeyErrorCategory.OPERATION_FAILED) {
            unwrapPinLockPrivateKey(bundle, "0000")
        }
        val wrongRecovery = KeyMaterial(ByteArray(32) { (it + 99).toByte() })
        assertRefused(PasskeyKeyErrorCategory.OPERATION_FAILED) {
            unwrapPinLockPrivateKeyWithRecoveryKey(bundle, wrongRecovery)
        }
        wrongRecovery.erase()
        recoveryKey.erase()
    }
}
