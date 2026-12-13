package sh.tinfoil.passkeykit

import kotlin.test.Test
import kotlin.test.assertEquals

class WrappedKeyRecordCodecTest {
    private val vector = InteropFixtures.vector("javascriptWrapped")
    private val canonical = vector.canonicalRecord

    @Test
    fun everyVectorEncodesToAndDecodesFromItsCanonicalRecord() {
        for (vector in InteropFixtures.vectors) {
            assertEquals(vector.canonicalRecord, encodeWrappedKeyRecord(vector.wrappedKey), vector.name)
            assertEquals(vector.wrappedKey, decodeWrappedKeyRecord(vector.canonicalRecord), vector.name)
        }
    }

    @Test
    fun recordsDecodeInAnyFieldOrderAndWithWhitespace() {
        val wrapped = vector.wrappedKey
        val reordered =
            """
            {
              "wrappedKeyHex" : "${wrapped.wrappedKeyHex}",
              "kekIvHex" : "${wrapped.kekIvHex}",
              "credentialId" : "${wrapped.credentialId}",
              "profile" : {
                "hkdfInfo" : "dGluZm9pbC1jaGF0LWtlay12MQ",
                "prfSalt" : "dGluZm9pbC1jaGF0LWtleS1lbmNyeXB0aW9u",
                "relyingPartyId" : "example.com",
                "version" : 1
              },
              "version" : 1
            }
            """.trimIndent().replace("\n", "\r\n\t")

        assertEquals(decodeWrappedKeyRecord(canonical), decodeWrappedKeyRecord(reordered))
    }

    @Test
    fun versionsAreReadAsNumbersTheWayJsonParseReadsThem() {
        for (one in listOf("1.0", "1e0", "10E-1")) {
            val record = canonical.replace("\"version\":1", "\"version\":$one")

            assertEquals(vector.wrappedKey, decodeWrappedKeyRecord(record), record)
        }
    }

    @Test
    fun malformedRecordsAreRefused() {
        val malformed =
            listOf(
                "not json",
                "",
                "null",
                "[]",
                "{}",
                canonical.replace("\"version\":1,\"profile\"", "\"version\":2,\"profile\""),
                canonical.replace("\"profile\":{\"version\":1", "\"profile\":{\"version\":2"),
                canonical.replace("\"version\":1,\"profile\"", "\"version\":\"1\",\"profile\""),
                canonical.replace("\"version\":1,\"profile\"", "\"version\":true,\"profile\""),
                canonical.replace("\"profile\":{\"version\":1", "\"profile\":{\"version\":null"),
                canonical.replace("\"version\":1,\"profile\"", "\"profile\""),
                canonical.replace("\"profile\":{", "\"extra\":true,\"profile\":{"),
                canonical.replace("\"profile\":{\"version\":1,", "\"profile\":{\"version\":1,\"extra\":true,"),
                canonical.replace("\"relyingPartyId\":\"example.com\",", ""),
                canonical.replace(Regex("\"profile\":\\{[^}]*}"), "\"profile\":[]"),
                canonical.replace("\"relyingPartyId\":\"example.com\"", "\"relyingPartyId\":\"\""),
                canonical.replace("\"relyingPartyId\":\"example.com\"", "\"relyingPartyId\":7"),
                canonical.replace("\"prfSalt\":\"", "\"prfSalt\":\"="),
                canonical.replace("\"prfSalt\":\"dGluZm9pbC1jaGF0LWtleS1lbmNyeXB0aW9u\"", "\"prfSalt\":\"\""),
                canonical.replace("\"hkdfInfo\":\"", "\"hkdfInfo\":\"***"),
                canonical.replace("dGluZm9pbC1jaGF0LWtlay12MQ", "dGluZm9pbC1jaGF0LWtlay12MR"),
                canonical.replace("\"credentialId\":\"AQID\"", "\"credentialId\":\"AQID=\""),
                canonical.replace("\"credentialId\":\"AQID\"", "\"credentialId\":\"AB\""),
                canonical.replace("\"credentialId\":\"AQID\"", "\"credentialId\":[\"AQID\"]"),
                canonical.replace("\"kekIvHex\":\"01", "\"kekIvHex\":\"AA"),
                canonical.replace("\"kekIvHex\":\"01", "\"kekIvHex\":\""),
                canonical.replace("\"wrappedKeyHex\":\"53", "\"wrappedKeyHex\":\"5"),
            )

        for (record in malformed) {
            assertInvalid { decodeWrappedKeyRecord(record) }
        }
    }

    @Test
    fun recordsThatAreNotStrictJsonAreRefused() {
        val notStrict =
            listOf(
                "\uFEFF$canonical",
                "$canonical {}",
                "$canonical x",
                canonical.dropLast(1) + ",}",
                canonical.replace("\"version\":1,\"profile\"", "\"version\":01,\"profile\""),
                canonical.replace("\"version\":1,\"profile\"", "\"version\":+1,\"profile\""),
                canonical.replace("\"version\":1,\"profile\"", "\"version\":1d,\"profile\""),
                canonical.replace("\"relyingPartyId\":\"example.com\"", "\"relyingPartyId\":example.com"),
                canonical.replace("\"relyingPartyId\":\"example.com\"", "\"relyingPartyId\":'example.com'"),
                canonical.replace("\"relyingPartyId\":\"example.com\"", "\"relyingPartyId\":\"example\u0001.com\""),
                canonical.replace("\"relyingPartyId\":\"example.com\"", "\"relyingPartyId\":\"example\t.com\""),
                canonical.replace("\"credentialId\"", "credentialId"),
                canonical.replace(",\"credentialId\"", " /* note */ ,\"credentialId\""),
            )

        for (record in notStrict) {
            assertInvalid { decodeWrappedKeyRecord(record) }
        }
    }

    @Test
    fun stringsAreQuotedAsJsonStringifyQuotesThem() {
        val relyingPartyId = "a\"b\\c/\u0000\u0001\u001f\b\t\n\u000c\r\u007f\u2028\u2029é😀\ud800x\udc00"
        // JSON.stringify's quoting of that relying-party ID, from Node.
        val quoted = "\"a\\\"b\\\\c/\\u0000\\u0001\\u001f\\b\\t\\n\\f\\r\u007f\u2028\u2029é😀\\ud800x\\udc00\""
        val vector = InteropFixtures.vector("javascriptWrapped").wrappedKey
        val profile = vector.profile
        val wrapped = vector.copy(profile = PasskeyKeyProfile(1, relyingPartyId, profile.prfSalt, profile.hkdfInfo))

        val record = encodeWrappedKeyRecord(wrapped)

        assertEquals(canonical.replace("\"relyingPartyId\":\"example.com\"", "\"relyingPartyId\":$quoted"), record)
        assertEquals(wrapped, decodeWrappedKeyRecord(record))
    }
}
