package sh.tinfoil.passkeykit

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

class KeyWrappingTest {
    private val javascript = InteropFixtures.vector("javascriptWrapped")

    @Test
    fun wrappingProducesEveryVectorExactly() {
        for (vector in InteropFixtures.vectors) {
            val wrapped =
                wrapKeyWithIv(
                    profile = vector.wrappedKey.profile,
                    credentialId = vector.wrappedKey.credentialId,
                    prfOutput = PrfOutput(vector.prfOutput),
                    key = KeyMaterial(vector.key),
                    iv = vector.wrappedKey.kekIvHex.hexToByteArray(),
                )

            assertEquals(vector.wrappedKey, wrapped, vector.name)
            assertEquals(vector.canonicalRecord, encodeWrappedKeyRecord(wrapped), vector.name)
        }
    }

    @Test
    fun unwrappingRecoversTheKeyOfEveryVectorsRecord() {
        for (vector in InteropFixtures.vectors) {
            val wrapped = decodeWrappedKeyRecord(vector.canonicalRecord)

            val key = unwrapKey(vector.wrappedKey.profile, PrfOutput(vector.prfOutput), wrapped)

            assertContentEquals(vector.key, key.toByteArray(), vector.name)
        }
    }

    @Test
    fun aKeyWrappedHereUnwrapsUnderAFreshIvEachTime() {
        val profile = javascript.wrappedKey.profile
        val prf = PrfOutput(javascript.prfOutput)
        val key = KeyMaterial(javascript.key)

        val first = wrapKey(profile, javascript.wrappedKey.credentialId, prf, key)
        val second = wrapKey(profile, javascript.wrappedKey.credentialId, prf, key)

        assertNotEquals(first.kekIvHex, second.kekIvHex)
        assertEquals(key, unwrapKey(profile, prf, first))
        assertEquals(key, unwrapKey(profile, prf, second))
    }

    @Test
    fun aKeyWrappedUnderAnotherProfileIsRefused() {
        assertInvalid {
            unwrapKey(InteropFixtures.profileMismatch, PrfOutput(javascript.prfOutput), javascript.wrappedKey)
        }
    }

    @Test
    fun tamperedCiphertextFailsAuthentication() {
        val tampered = javascript.wrappedKey.copy(wrappedKeyHex = InteropFixtures.tamperedWrappedKeyHex)

        assertRefused(PasskeyKeyErrorCategory.OPERATION_FAILED) {
            unwrapKey(tampered.profile, PrfOutput(javascript.prfOutput), tampered)
        }
    }

    @Test
    fun anotherPasskeysPrfOutputFailsAuthentication() {
        val other = javascript.prfOutput.copyOf().also { it[0] = (it[0] + 1).toByte() }

        assertRefused(PasskeyKeyErrorCategory.OPERATION_FAILED) {
            unwrapKey(javascript.wrappedKey.profile, PrfOutput(other), javascript.wrappedKey)
        }
    }

    @Test
    fun malformedWrappedFieldsAreRefused() {
        val wrapped = javascript.wrappedKey
        for (malformed in InteropFixtures.malformedFields) {
            assertInvalid {
                when (malformed.field) {
                    "credentialId" -> wrapped.copy(credentialId = malformed.value)
                    "kekIvHex" -> wrapped.copy(kekIvHex = malformed.value)
                    "wrappedKeyHex" -> wrapped.copy(wrappedKeyHex = malformed.value)
                    else -> error("unknown field ${malformed.field}")
                }
            }
        }
    }

    @Test
    fun wrappingRefusesACredentialIdThatIsNotCanonicalBase64Url() {
        val prf = PrfOutput(javascript.prfOutput)
        val key = KeyMaterial(javascript.key)
        for (credentialId in listOf("", "AQ==", "AB", "A+")) {
            assertInvalid { wrapKey(javascript.wrappedKey.profile, credentialId, prf, key) }
        }
    }

    @Test
    fun wrappingRefusesAnIvOfAnotherLength() {
        for (length in listOf(0, AES_GCM_IV_BYTES - 1, AES_GCM_IV_BYTES + 1)) {
            assertInvalid {
                wrapKeyWithIv(
                    javascript.wrappedKey.profile,
                    javascript.wrappedKey.credentialId,
                    PrfOutput(javascript.prfOutput),
                    KeyMaterial(javascript.key),
                    ByteArray(length),
                )
            }
        }
    }

    @Test
    fun erasedSecretsAreRefusedRatherThanUsedAsZeros() {
        val profile = javascript.wrappedKey.profile
        val credentialId = javascript.wrappedKey.credentialId
        val erasedPrf = PrfOutput(javascript.prfOutput).also { it.erase() }
        val erasedKey = KeyMaterial(javascript.key).also { it.erase() }

        assertInvalid { wrapKey(profile, credentialId, erasedPrf, KeyMaterial(javascript.key)) }
        assertInvalid { wrapKey(profile, credentialId, PrfOutput(javascript.prfOutput), erasedKey) }
        assertInvalid { unwrapKey(profile, erasedPrf, javascript.wrappedKey) }
    }
}
