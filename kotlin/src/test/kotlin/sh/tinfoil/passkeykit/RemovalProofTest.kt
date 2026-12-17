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
            assertEquals(vector.removalVerifierHex, removalVerifierHex(secret), vector.name)
        }
    }

    @Test
    fun aWrappedKeyOfAnotherProfileIsRefused() {
        val vector = InteropFixtures.vector("javascriptWrapped")

        assertInvalid { deriveRemovalSecret(InteropFixtures.profileMismatch, PrfOutput(vector.prfOutput), vector.wrappedKey) }
    }

    @Test
    fun theSecretNeverPrintsItsBytesAndIsRefusedOnceErased() {
        val vector = InteropFixtures.vector("swiftWrapped")
        val secret = RemovalSecret(vector.removalSecret)

        assertEquals("RemovalSecret(redacted)", "$secret")
        assertFalse(listOf(secret).toString().contains(vector.removalSecret.toHexString()))
        secret.erase()
        assertInvalid { removalVerifierHex(secret) }
    }
}
