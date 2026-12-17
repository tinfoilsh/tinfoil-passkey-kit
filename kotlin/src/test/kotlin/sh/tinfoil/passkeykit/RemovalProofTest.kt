package sh.tinfoil.passkeykit

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse

class RemovalProofTest {
    @Test
    fun everyVectorsRemovalSecretAndVerifierAreDerivedExactly() {
        for (vector in InteropFixtures.vectors) {
            val secret = deriveRemovalSecret(vector.wrappedKey.profile, PrfOutput(vector.prfOutput), vector.wrappedKey)

            assertContentEquals(vector.removalSecret, secret.toByteArray(), vector.name)
            assertEquals(vector.removalSecret.toHexString(), removalSecretHex(secret), vector.name)
            assertEquals(vector.removalVerifierHex, removalVerifierHex(secret), vector.name)
        }
    }

    @Test
    fun shortPrfOutputAndAWrappedKeyOfAnotherProfileAreRefused() {
        assertInvalid { PrfOutput(InteropFixtures.shortPrfOutput) }
        for (vector in InteropFixtures.vectors) {
            assertInvalid { deriveRemovalSecret(InteropFixtures.profileMismatch, PrfOutput(vector.prfOutput), vector.wrappedKey) }
        }
    }

    @Test
    fun prfOutputThatDoesNotOpenTheWrappedKeyIsRefused() {
        for (vector in InteropFixtures.vectors) {
            assertRefused(PasskeyKeyErrorCategory.OPERATION_FAILED) {
                deriveRemovalSecret(vector.wrappedKey.profile, PrfOutput(InteropFixtures.nonOpeningPrfOutput), vector.wrappedKey)
            }
        }
    }

    @Test
    fun theSecretNeverPrintsItsBytesAndIsRefusedOnceErased() {
        val vector = InteropFixtures.vector("swiftWrapped")
        val secret = RemovalSecret(vector.removalSecret)

        assertEquals("RemovalSecret(redacted)", "$secret")
        assertFalse(listOf(secret).toString().contains(vector.removalSecret.toHexString()))
        secret.erase()
        assertInvalid { removalVerifierHex(secret) }
        assertInvalid { removalSecretHex(secret) }
    }
}
