package sh.tinfoil.passkeykit

import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** Asserts that [block] fails with a [PasskeyKeyException] of [category], and returns it. */
internal fun assertRefused(
    category: PasskeyKeyErrorCategory,
    block: () -> Unit,
): PasskeyKeyException {
    val refusal = assertFailsWith<PasskeyKeyException>(block = block)
    assertEquals(category, refusal.category, refusal.message)
    return refusal
}

internal fun assertInvalid(block: () -> Unit): PasskeyKeyException =
    assertRefused(PasskeyKeyErrorCategory.INVALID_INPUT, block)
