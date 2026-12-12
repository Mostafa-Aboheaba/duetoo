package com.dutoo.dutoo.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PairingCryptoDigitsTest {
    @Test
    fun normalizeArabicIndicDigits() {
        // Arabic-Indic ٠١٢٣٤٥ → 012345
        assertEquals("012345", PairingCrypto.normalizeSasDigits("٠١٢٣٤٥"))
        assertTrue(PairingCrypto.sasMatches("٠١٢٣٤٥", 12_345))

        // Extended Arabic-Indic ۰۱۲۳۴۵
        assertEquals("012345", PairingCrypto.normalizeSasDigits("۰۱۲۳۴۵"))

        assertEquals("000042", PairingCrypto.normalizeSasDigits("٠٠٠ ٠٤٢"))
        assertTrue(PairingCrypto.sasMatches("٠٠٠ ٠٤٢", 42))

        assertNull(PairingCrypto.normalizeSasDigits("12ab45"))
        assertFalse(PairingCrypto.sasMatches("abcdef", 42))
        assertFalse(PairingCrypto.sasMatches("000043", 42))
        assertTrue(PairingCrypto.sasMatches("000 042", 42))

        // Too short / too long after normalize → clean false (no match).
        assertEquals("12", PairingCrypto.normalizeSasDigits("1 2"))
        assertFalse(PairingCrypto.sasMatches("1 2", 12))
        assertFalse(PairingCrypto.sasMatches("0000042", 42))
        // Non-breaking spaces stripped.
        assertEquals("000007", PairingCrypto.normalizeSasDigits("000\u00A0007"))
        assertTrue(PairingCrypto.sasMatches("000\u00A0007", 7))
    }
}
