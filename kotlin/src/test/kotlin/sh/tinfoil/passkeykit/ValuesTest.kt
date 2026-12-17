package sh.tinfoil.passkeykit

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals

class ValuesTest {
    private val vector = InteropFixtures.vector("swiftWrapped")
    private val profile = vector.wrappedKey.profile

    @Test
    fun secretsNeverPrintTheirBytes() {
        val prf = PrfOutput(vector.prfOutput)
        val key = KeyMaterial(vector.key)

        assertEquals("PrfOutput(redacted)", prf.toString())
        assertEquals("KeyMaterial(redacted)", key.toString())
        assertEquals("PrfOutput(redacted)", "$prf")
        assertFalse(listOf(prf, key).toString().contains(vector.key.toHexString()))
    }

    @Test
    fun secretsAndProfilesKeepTheirOwnCopyOfTheBytes() {
        val keyBytes = vector.key.copyOf()
        val salt = profile.prfSalt
        val info = profile.hkdfInfo
        val key = KeyMaterial(keyBytes)
        val copied = PasskeyKeyProfile(1, profile.relyingPartyId, salt, info)

        keyBytes.fill(0)
        salt.fill(0)
        info.fill(0)
        key.toByteArray().fill(0)
        copied.prfSalt.fill(0)
        copied.hkdfInfo.fill(0)

        assertContentEquals(vector.key, key.toByteArray())
        assertEquals(profile, copied)
    }

    @Test
    fun secretsOfTheWrongLengthAreRefused() {
        for (length in listOf(0, SECRET_BYTES - 1, SECRET_BYTES + 1)) {
            assertInvalid { PrfOutput(ByteArray(length)) }
            assertInvalid { KeyMaterial(ByteArray(length)) }
        }
    }

    @Test
    fun secretsAreEqualOnlyWithTheSameBytes() {
        val other = vector.key.copyOf().also { it[SECRET_BYTES - 1] = (it[SECRET_BYTES - 1] + 1).toByte() }

        assertEquals(KeyMaterial(vector.key), KeyMaterial(vector.key))
        assertEquals(PrfOutput(vector.prfOutput), PrfOutput(vector.prfOutput))
        assertNotEquals(KeyMaterial(vector.key), KeyMaterial(other))
        assertNotEquals(PrfOutput(vector.key), PrfOutput(other))
    }

    @Test
    fun anErasedSecretEqualsOnlyItself() {
        val erasedKey = KeyMaterial(vector.key).also { it.erase() }
        val erasedPrf = PrfOutput(vector.prfOutput).also { it.erase() }

        assertEquals(erasedKey, erasedKey)
        assertNotEquals(KeyMaterial(vector.key).also { it.erase() }, erasedKey)
        assertNotEquals(KeyMaterial(ByteArray(SECRET_BYTES)), erasedKey)
        assertNotEquals(erasedKey, KeyMaterial(ByteArray(SECRET_BYTES)))
        assertEquals(erasedPrf, erasedPrf)
        assertNotEquals(PrfOutput(vector.prfOutput).also { it.erase() }, erasedPrf)
    }

    @Test
    fun anErasedKeyGivesNoBytes() {
        val key = KeyMaterial(vector.key).also { it.erase() }

        assertInvalid { key.toByteArray() }
    }

    @Test
    fun onlyAVersionOneProfileWithEveryFieldIsAccepted() {
        assertInvalid { PasskeyKeyProfile(0, profile.relyingPartyId, profile.prfSalt, profile.hkdfInfo) }
        assertInvalid { PasskeyKeyProfile(2, profile.relyingPartyId, profile.prfSalt, profile.hkdfInfo) }
        assertInvalid { PasskeyKeyProfile(1, "", profile.prfSalt, profile.hkdfInfo) }
        assertInvalid { PasskeyKeyProfile(1, profile.relyingPartyId, ByteArray(0), profile.hkdfInfo) }
        assertInvalid { PasskeyKeyProfile(1, profile.relyingPartyId, profile.prfSalt, ByteArray(0)) }
    }

    @Test
    fun profilesAreEqualOnlyWhenEveryFieldIs() {
        val same = PasskeyKeyProfile(1, profile.relyingPartyId, profile.prfSalt, profile.hkdfInfo)

        assertEquals(profile, same)
        assertEquals(profile.hashCode(), same.hashCode())
        assertNotEquals(profile, PasskeyKeyProfile(1, "other.example.com", profile.prfSalt, profile.hkdfInfo))
        assertNotEquals(profile, PasskeyKeyProfile(1, profile.relyingPartyId, profile.hkdfInfo, profile.hkdfInfo))
        assertNotEquals(profile, PasskeyKeyProfile(1, profile.relyingPartyId, profile.prfSalt, profile.prfSalt))
    }

    @Test
    fun canonicalCredentialIdsAreAccepted() {
        // The longest is WebAuthn's limit, 1023 bytes; the fixture's malformed 1024 are refused.
        for (credentialId in listOf("AQ", "AQI", "AQID", "_-8", "A".repeat(1364))) {
            assertEquals(credentialId, vector.wrappedKey.copy(credentialId = credentialId).credentialId)
        }
    }
}
