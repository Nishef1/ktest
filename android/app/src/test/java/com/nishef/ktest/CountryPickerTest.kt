package com.nishef.ktest

import java.util.Locale
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test

class CountryPickerTest {
    private val original = Locale.getDefault()

    @Before fun english() = Locale.setDefault(Locale.US)
    @After fun restore() = Locale.setDefault(original)

    @Test fun summaryNamesTheChoice() {
        assertEquals("Automatic", countrySummary("", ""))
        assertEquals("Automatic", countrySummary("auto", "auto"))
        assertEquals("Germany", countrySummary("DE", "auto"))
        assertEquals("Netherlands, United Kingdom", countrySummary("NL,GB", "auto"))
        assertEquals("not Iran", countrySummary("!IR", "auto"))
    }

    @Test fun searchMatchesNamesAndExactCodes() {
        val codes = listOf("DE", "NL", "SE", "US")
        assertEquals(codes, matchingCountries(codes, " "))
        assertEquals(listOf("DE"), matchingCountries(codes, "germ"))
        assertEquals(listOf("SE"), matchingCountries(codes, "se"))
        assertEquals(emptyList<String>(), matchingCountries(codes, "zz"))
    }
}
