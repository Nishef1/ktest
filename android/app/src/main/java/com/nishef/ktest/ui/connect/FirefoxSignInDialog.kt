package com.nishef.ktest

import android.annotation.SuppressLint
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.webkit.CookieManager
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.union
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.nishef.ktest.ui.theme.LocalNoirColors
import java.net.URI

private const val FIREFOX_HOST = "accounts.firefox.com"

internal enum class SignInStep { Stay, Finished, Outside }

internal fun signInStep(address: String): SignInStep {
    val uri = runCatching { URI(address) }.getOrNull() ?: return SignInStep.Outside
    if (uri.scheme != "https" || uri.host != FIREFOX_HOST || uri.userInfo != null || uri.port !in setOf(-1, 443)) {
        return SignInStep.Outside
    }
    val fields = uri.rawQuery.orEmpty().split('&').map { it.substringBefore('=') }
    return if (uri.path.startsWith("/oauth/success/") && "code" in fields && "state" in fields) SignInStep.Finished
    else SignInStep.Stay
}

private fun forgetSignIn() {
    CookieManager.getInstance().removeAllCookies(null)
    WebStorage.getInstance().deleteAllData()
}

@SuppressLint("SetJavaScriptEnabled")
@Composable
internal fun FirefoxSignInDialog(url: String, onDismiss: () -> Unit, onFinished: (String) -> Unit) {
    val colors = LocalNoirColors.current
    val dismiss by rememberUpdatedState(onDismiss)
    val finished by rememberUpdatedState(onFinished)
    var loading by remember { mutableStateOf(true) }
    var problem by remember { mutableStateOf("") }
    var page by remember { mutableStateOf<WebView?>(null) }
    Dialog({ dismiss() }, DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false,
        dismissOnClickOutside = false)) {
        BackHandler { page?.takeIf { it.canGoBack() }?.goBack() ?: dismiss() }
        Column(Modifier.fillMaxSize().background(colors.canvas)
            .windowInsetsPadding(WindowInsets.safeDrawing.union(WindowInsets.ime))) {
            Row(Modifier.fillMaxWidth().heightIn(min = 56.dp).padding(horizontal = 8.dp),
                verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(48.dp).clip(CircleShape)
                    .clickable(role = Role.Button, onClickLabel = "Close sign-in") { dismiss() },
                    contentAlignment = Alignment.Center) {
                    Icon(KIcons.Close, "Close", tint = colors.textPrimary, modifier = Modifier.size(22.dp))
                }
                Column(Modifier.weight(1f).padding(horizontal = 8.dp)) {
                    Text("Sign in with Firefox", color = colors.textPrimary, fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(KIcons.Lock, null, tint = colors.textSecondary, modifier = Modifier.size(12.dp))
                        Text(FIREFOX_HOST, color = colors.textSecondary, fontSize = 12.sp, modifier = Modifier.padding(start = 4.dp))
                    }
                }
            }
            if (loading) LinearProgressIndicator(Modifier.fillMaxWidth().height(2.dp), color = colors.accent, trackColor = colors.border)
            if (problem.isNotBlank()) Column(Modifier.padding(16.dp)) {
                Note(problem, Tone.Warn)
                SecondaryButton("Try again", { problem = ""; page?.loadUrl(url) }, Modifier.fillMaxWidth().padding(top = 8.dp))
            }
            AndroidView(modifier = Modifier.fillMaxWidth().weight(1f), factory = { context ->
                WebView(context).apply {
                    settings.javaScriptEnabled = true
                    settings.domStorageEnabled = true
                    settings.allowFileAccess = false
                    settings.allowContentAccess = false
                    webViewClient = object : WebViewClient() {
                        private var done = false

                        private fun finishAt(address: String): Boolean {
                            if (signInStep(address) != SignInStep.Finished) return false
                            if (!done) {
                                done = true
                                stopLoading()
                                post { finished(address) }
                            }
                            return true
                        }

                        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                            val address = request.url.toString()
                            if (!request.isForMainFrame || finishAt(address)) return done
                            if (signInStep(address) == SignInStep.Stay) return false
                            val host = request.url.host.orEmpty()
                            if (host.endsWith("google.com") || host.endsWith("apple.com")) {
                                problem = "Google and Apple do not allow sign-in inside apps. Use your email here, or close this and choose “Use my browser instead”."
                            } else if (request.url.scheme == "https" && request.hasGesture()) {
                                runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(address))) }
                            }
                            return true
                        }

                        override fun onPageStarted(view: WebView, address: String, favicon: Bitmap?) {
                            if (!finishAt(address)) loading = true
                        }

                        override fun doUpdateVisitedHistory(view: WebView, address: String, isReload: Boolean) {
                            finishAt(address)
                        }

                        override fun onPageFinished(view: WebView, address: String) {
                            loading = false
                        }

                        override fun onReceivedError(view: WebView, request: WebResourceRequest, error: WebResourceError) {
                            if (request.isForMainFrame && !done) {
                                loading = false
                                problem = "The Firefox sign-in page did not open: ${error.description}. If it is blocked here, connect with another protocol first."
                            }
                        }
                    }
                    page = this
                    loadUrl(url)
                }
            }, onRelease = {
                page = null
                it.stopLoading()
                it.destroy()
                forgetSignIn()
            })
        }
    }
}
