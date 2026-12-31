package com.nishef.ktest

import org.junit.Assert.assertEquals
import org.junit.Test

class FirefoxSignInTest {
    @Test
    fun onlyTheRealSuccessPageFinishesSignIn() {
        val success = "https://accounts.firefox.com/oauth/success/a2270f727f45f648"
        assertEquals(SignInStep.Finished, signInStep("$success?code=abc&state=xyz"))
        assertEquals(SignInStep.Stay, signInStep(success))
        assertEquals(SignInStep.Stay, signInStep("$success?code=abc"))
        assertEquals(SignInStep.Stay, signInStep("https://accounts.firefox.com/authorization?state=xyz"))
        assertEquals(SignInStep.Outside, signInStep("http://accounts.firefox.com/oauth/success/x?code=a&state=b"))
        assertEquals(SignInStep.Outside, signInStep("https://accounts.firefox.com.evil.example/oauth/success/x?code=a&state=b"))
        assertEquals(SignInStep.Outside, signInStep("https://user@accounts.firefox.com/oauth/success/x?code=a&state=b"))
        assertEquals(SignInStep.Outside, signInStep("https://accounts.google.com/o/oauth2"))
    }
}
