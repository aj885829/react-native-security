package com.ReactNativeSecurity.security

import android.os.Build
import android.util.Base64
import com.facebook.react.modules.network.OkHttpClientFactory
import com.facebook.react.modules.network.OkHttpClientProvider
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.net.InetSocketAddress
import java.net.MalformedURLException
import java.net.ProtocolException
import java.net.URL
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket

data class SslPinResult(
    val isPinValid: Boolean,
    val hostname: String,
    val serverPins: List<String>,
    val matchedPin: String?,
    val indicators: List<String>,
    val scanStatus: String = "SUCCESS",
    val scanSuccessful: Boolean = true,
    val failedChecks: List<String> = emptyList(),
    val isIndeterminate: Boolean = false
)

data class SecureHttpResponse(
    val statusCode: Int,
    val body: String,
    val headers: Map<String, String>
)

class SslPinning {

    companion object {
        @Volatile
        private var hasGlobalPinningConfigured: Boolean = false

        @Volatile
        var isNetworkBlocked: Boolean = false
            private set

        @Volatile
        private var allowedTelemetryHost: String? = null

        @Volatile
        private var isDebuggableApp: Boolean = false

        private val configuredDomainPins = ConcurrentHashMap<String, List<String>>()

        private val securityLockdownInterceptor = okhttp3.Interceptor { chain ->
            val request = chain.request()
            if (isNetworkBlocked) {
                val host = request.url.host.lowercase(Locale.ROOT)
                val isAllowedTelemetry = !allowedTelemetryHost.isNullOrBlank() && host == allowedTelemetryHost
                val isLocalMetroInDebug = isDebuggableApp && (host == "localhost" || host == "127.0.0.1" || host == "10.0.2.2")
                if (!isAllowedTelemetry && !isLocalMetroInDebug) {
                    throw IOException("SECURITY_POLICY_BLOCKED: Network requests are blocked while security verification is active or a threat is present.")
                }
            }
            chain.proceed(request)
        }

        /**
         * Network-level TLS pinning interceptor: runs after the TLS handshake on the actual socket
         * and verifies both SPKI (publicKey.encoded) and full-certificate (cert.encoded) SHA-256 pins.
         */
        private val sslPinningNetworkInterceptor = okhttp3.Interceptor { chain ->
            val request = chain.request()
            val response = chain.proceed(request)
            val host = request.url.host.trim().trimEnd('.').lowercase(Locale.ROOT)
            val expectedPins = getPinsForHost(host)
            if (expectedPins != null && expectedPins.isNotEmpty()) {
                val peerCerts = response.handshake?.peerCertificates ?: emptyList()
                val matched = peerCerts.any { cert ->
                    if (cert is X509Certificate) {
                        val spkiB64 = Base64.encodeToString(
                            MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded),
                            Base64.NO_WRAP
                        )
                        val certB64 = Base64.encodeToString(
                            MessageDigest.getInstance("SHA-256").digest(cert.encoded),
                            Base64.NO_WRAP
                        )
                        expectedPins.contains(spkiB64) || expectedPins.contains(certB64)
                    } else {
                        false
                    }
                }
                if (!matched) {
                    response.close()
                    throw SSLPeerUnverifiedException("SSL_PIN_MISMATCH: Certificate or public key for '$host' did not match any configured pin.")
                }
            }
            response
        }

        fun setNetworkBlocked(blocked: Boolean, telemetryHost: String? = null, isDebuggable: Boolean = false) {
            isNetworkBlocked = blocked
            allowedTelemetryHost = telemetryHost?.trim()?.trimEnd('.')?.lowercase(Locale.ROOT)?.takeIf { it.isNotEmpty() }
            isDebuggableApp = isDebuggable
        }

        /**
         * Installs the global OkHttpClientFactory carrying the native security lockdown interceptor
         * (and network-level SSL pinning interceptor) so React Native fetch/XHR/Axios traffic enforces policy.
         */
        @Synchronized
        fun installGlobalSecurityClient(isDebuggable: Boolean = false) {
            isDebuggableApp = isDebuggable
            OkHttpClientProvider.setOkHttpClientFactory(object : OkHttpClientFactory {
                override fun createNewNetworkModuleClient(): OkHttpClient {
                    return OkHttpClientProvider.createClientBuilder()
                        .addInterceptor(securityLockdownInterceptor)
                        .addNetworkInterceptor(sslPinningNetworkInterceptor)
                        .connectTimeout(15, TimeUnit.SECONDS)
                        .readTimeout(20, TimeUnit.SECONDS)
                        .build()
                }
            })
        }

        private val VALID_METHODS = setOf("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
        private const val MAX_REDIRECTS = 5
        const val MAX_PINS_PER_DOMAIN = 3
        private val REDIRECT_STATUS_CODES = setOf(301, 302, 303, 307, 308)
        private val SENSITIVE_HEADERS = setOf(
            "authorization",
            "proxy-authorization",
            "cookie",
            "cookie2",
            "x-csrf-token",
            "x-csrftoken",
            "x-xsrf-token"
        )

        /**
         * Normalizes a SHA-256 pin (64-char hex with optional colons/hyphens, or 43-45 char Base64,
         * with optional "sha256/" prefix) into canonical 44-char Base64 without prefix.
         * Returns null if invalid.
         */
        fun normalizePinToBase64(pin: String): String? {
            var clean = pin.trim()
            if (clean.lowercase(Locale.ROOT).startsWith("sha256/")) {
                clean = clean.substring(7)
            }
            clean = clean.replace("\\s+".toRegex(), "")
            if (clean.isEmpty()) return null

            val hexCandidate = clean.replace(":", "").replace("-", "")
            if (hexCandidate.length == 64 && hexCandidate.matches(Regex("^[0-9a-fA-F]{64}$"))) {
                val bytes = ByteArray(32)
                for (i in 0 until 32) {
                    bytes[i] = hexCandidate.substring(i * 2, i * 2 + 2).toInt(16).toByte()
                }
                return Base64.encodeToString(bytes, Base64.NO_WRAP)
            }

            if (clean.length < 43 || clean.length > 45) return null
            return try {
                val decoded = Base64.decode(clean, Base64.NO_WRAP)
                if (decoded.size == 32) Base64.encodeToString(decoded, Base64.NO_WRAP) else null
            } catch (_: Exception) {
                null
            }
        }

        /**
         * Validates a SHA-256 pin format (Base64 or 64-char Hex, optional sha256/ prefix)
         */
        fun isValidPinFormat(pin: String): Boolean {
            return normalizePinToBase64(pin) != null
        }

        /**
         * Validates hostname format
         */
        fun isValidHostname(hostname: String): Boolean {
            if (hostname.isBlank()) return false
            val clean = hostname.trim().trimEnd('.').lowercase(Locale.ROOT)
            if (clean.contains("/") || clean.contains(":") || clean.contains(" ")) return false
            return clean.matches(Regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$"))
        }

        /**
         * Returns configured pins for the given hostname (supports exact match or wildcards)
         */
        fun getPinsForHost(hostname: String): List<String>? {
            val host = hostname.trim().trimEnd('.').lowercase(Locale.ROOT)
            configuredDomainPins[host]?.let { return it }
            for ((pattern, pins) in configuredDomainPins) {
                if (pattern.startsWith("*.")) {
                    val root = pattern.substring(2)
                    if (host.endsWith(".$root") || host == root) {
                        return pins
                    }
                }
            }
            return null
        }

        /**
         * Checks if the given hostname is covered by configured pins (supports direct match or wildcards)
         */
        fun hasPinsForHost(hostname: String): Boolean {
            return getPinsForHost(hostname) != null
        }

        /**
         * Globally applies SSL Pinning to React Native's network layer (fetch, XMLHttpRequest, Axios).
         * Supports both SPKI and full-certificate SHA-256 pins in Base64 or 64-char Hex format.
         */
        @Synchronized
        fun setupGlobalPinning(domainPins: Map<String, List<String>>): Boolean {
            return try {
                configuredDomainPins.clear()

                for ((domain, pins) in domainPins) {
                    val cleanDomain = domain.trim().trimEnd('.').lowercase(Locale.ROOT)
                    val validPinsForDomain = linkedSetOf<String>()

                    for (pin in pins) {
                        val normalized = normalizePinToBase64(pin)
                        if (normalized != null) {
                            validPinsForDomain.add(normalized)
                        }
                    }

                    if (validPinsForDomain.size > MAX_PINS_PER_DOMAIN) {
                        configuredDomainPins.clear()
                        hasGlobalPinningConfigured = false
                        return false
                    }

                    if (validPinsForDomain.isNotEmpty()) {
                        configuredDomainPins[cleanDomain] = validPinsForDomain.toList()
                    }
                }

                if (configuredDomainPins.isEmpty()) {
                    hasGlobalPinningConfigured = false
                    return false
                }

                hasGlobalPinningConfigured = true
                installGlobalSecurityClient(isDebuggableApp)
                true
            } catch (e: Exception) {
                false
            }
        }
    }

    /**
     * Performs a live TLS handshake against the target hostname and validates
     * that at least one certificate in the chain matches expected SHA-256 public key (SPKI) pins.
     */
    fun verifyPinning(hostname: String, pins: List<String>, port: Int = 443): SslPinResult {
        val serverPins = mutableListOf<String>()
        val indicators = mutableListOf<String>()
        val failedChecks = mutableListOf<String>()
        var matchedPin: String? = null
        var isPinValid = false

        if (!isValidHostname(hostname)) {
            indicators.add("INVALID_HOSTNAME: Target hostname '$hostname' is malformed.")
            return SslPinResult(
                isPinValid = false,
                hostname = hostname,
                serverPins = emptyList(),
                matchedPin = null,
                indicators = indicators,
                scanStatus = "FAILED",
                scanSuccessful = false,
                failedChecks = listOf("INVALID_HOSTNAME"),
                isIndeterminate = true
            )
        }

        val normalizedExpectedPins = pins.mapNotNull { normalizePinToBase64(it) }.distinct()
        if (normalizedExpectedPins.isEmpty()) {
            indicators.add("NO_VALID_PINS: No syntactically valid SHA-256 pins provided.")
            return SslPinResult(
                isPinValid = false,
                hostname = hostname,
                serverPins = emptyList(),
                matchedPin = null,
                indicators = indicators,
                scanStatus = "FAILED",
                scanSuccessful = false,
                failedChecks = listOf("NO_VALID_PINS_SPECIFIED"),
                isIndeterminate = true
            )
        }

        if (normalizedExpectedPins.size > MAX_PINS_PER_DOMAIN) {
            indicators.add("MAX_PINS_EXCEEDED: At most $MAX_PINS_PER_DOMAIN public key pins are allowed per domain.")
            return SslPinResult(
                isPinValid = false,
                hostname = hostname,
                serverPins = emptyList(),
                matchedPin = null,
                indicators = indicators,
                scanStatus = "FAILED",
                scanSuccessful = false,
                failedChecks = listOf("MAX_PINS_EXCEEDED"),
                isIndeterminate = true
            )
        }

        var socket: SSLSocket? = null
        try {
            val sslContext = SSLContext.getInstance("TLS")
            sslContext.init(null, null, null)
            val socketFactory = sslContext.socketFactory

            socket = socketFactory.createSocket() as SSLSocket
            socket.connect(InetSocketAddress(hostname, port), 3000)
            socket.soTimeout = 3000

            // Enable SNI
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                val params = socket.sslParameters
                params.serverNames = listOf(javax.net.ssl.SNIHostName(hostname))
                socket.sslParameters = params
            }

            socket.startHandshake()

            val session = socket.session
            // Hostname verification
            val hostnameVerifier = HttpsURLConnection.getDefaultHostnameVerifier()
            if (!hostnameVerifier.verify(hostname, session)) {
                indicators.add("HOSTNAME_MISMATCH: Server certificate does not match target hostname '$hostname'")
                return SslPinResult(
                    isPinValid = false,
                    hostname = hostname,
                    serverPins = emptyList(),
                    matchedPin = null,
                    indicators = indicators,
                    scanStatus = "SUCCESS",
                    scanSuccessful = true,
                    failedChecks = emptyList(),
                    isIndeterminate = false
                )
            }

            val peerCertificates = session.peerCertificates

            for (cert in peerCertificates) {
                if (cert is X509Certificate) {
                    val spkiDigest = MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)
                    val spkiBase64 = Base64.encodeToString(spkiDigest, Base64.NO_WRAP)
                    serverPins.add(spkiBase64)

                    val certDigest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
                    val certBase64 = Base64.encodeToString(certDigest, Base64.NO_WRAP)
                    serverPins.add(certBase64)

                    for (expected in normalizedExpectedPins) {
                        if (expected.equals(spkiBase64, ignoreCase = false) ||
                            expected.equals(certBase64, ignoreCase = false)
                        ) {
                            matchedPin = expected
                            isPinValid = true
                            break
                        }
                    }
                    if (isPinValid) break
                }
            }

            if (!isPinValid) {
                indicators.add("SSL_PIN_MISMATCH: Server certificates did not match expected SHA-256 pins.")
            }
        } catch (unverified: SSLPeerUnverifiedException) {
            indicators.add("SSL_PEER_UNVERIFIED: TLS handshake untrusted or intercepted by proxy: ${unverified.message}")
        } catch (e: Exception) {
            indicators.add("TLS_HANDSHAKE_ERROR: ${e.message ?: "Connection failed"}")
            failedChecks.add("TLS_CONNECTION_FAILED")
        } finally {
            try {
                socket?.close()
            } catch (_: Exception) {}
        }

        val scanStatus = if (failedChecks.isEmpty()) "SUCCESS" else "FAILED"
        val scanSuccessful = failedChecks.isEmpty()
        val isIndeterminate = failedChecks.isNotEmpty()

        return SslPinResult(
            isPinValid = isPinValid,
            hostname = hostname,
            serverPins = serverPins.distinct(),
            matchedPin = matchedPin,
            indicators = indicators,
            scanStatus = scanStatus,
            scanSuccessful = scanSuccessful,
            failedChecks = failedChecks,
            isIndeterminate = isIndeterminate
        )
    }

    /**
     * Executes a secure HTTPS request with OkHttp and certificate pinning enforced.
     * FAILS CLOSED:
     * - Must be HTTPS.
     * - Host must have configured certificate pins.
     * - Pins must be verified by OkHttp CertificatePinner.
     * - Redirects (301, 302, 303, 307, 308) are followed under strict controls:
     *   - Maximum redirect limit enforced (MAX_REDIRECTS = 5) to prevent loops.
     *   - Redirect destination scheme MUST be HTTPS (downgrades rejected).
     *   - Redirect destination hostname MUST have configured pins (unpinned targets rejected).
     *   - RFC 9110 method semantics preserved (POST -> GET on 301/302/303, preserved on 307/308).
     * - Preserves status code, response body, and HTTP headers with clean resource handling.
     */
    fun executePinnedRequest(
        urlString: String,
        method: String = "GET",
        headers: Map<String, String>? = null,
        body: String? = null
    ): SecureHttpResponse {
        val initialUrl = urlString.trim()
        if (!initialUrl.startsWith("https://", ignoreCase = true)) {
            throw IllegalArgumentException("Insecure URL scheme: only HTTPS is permitted for pinned requests ($initialUrl)")
        }

        val upperMethod = method.trim().uppercase(Locale.ROOT)
        if (!VALID_METHODS.contains(upperMethod)) {
            throw IllegalArgumentException("Invalid HTTP method: '$method'")
        }

        if (isNetworkBlocked) {
            throw SecurityException("SECURITY_POLICY_BLOCKED: Secure API requests are blocked while a security threat is active.")
        }

        if (!hasGlobalPinningConfigured || configuredDomainPins.isEmpty()) {
            throw SecurityException("SSL Pinning is not configured globally. Pinned request blocked to fail closed.")
        }

        val client = OkHttpClientProvider.createClientBuilder()
            .addNetworkInterceptor(sslPinningNetworkInterceptor)
            .followRedirects(false)
            .followSslRedirects(false)
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .build()

        var currentUrl = initialUrl
        var currentMethod = upperMethod
        var currentBody = body
        var currentHeaders = headers?.toMutableMap() ?: mutableMapOf()
        var redirectCount = 0

        while (true) {
            val url = URL(currentUrl)
            val currentHost = url.host?.trim()?.trimEnd('.')?.lowercase(Locale.ROOT)
            if (currentHost.isNullOrBlank()) {
                throw IllegalArgumentException("Malformed URL: missing hostname in $currentUrl")
            }

            if (!currentUrl.startsWith("https://", ignoreCase = true)) {
                throw SecurityException("Insecure URL scheme: only HTTPS is permitted for pinned requests ($currentUrl)")
            }

            if (!hasPinsForHost(currentHost)) {
                throw SecurityException("Host '$currentHost' has no certificate pins configured. Request blocked to fail closed.")
            }

            val requestBuilder = okhttp3.Request.Builder().url(currentUrl)
            currentHeaders.forEach { (key, value) ->
                // Avoid forwarding Host header across redirects
                if (!key.equals("Host", ignoreCase = true)) {
                    requestBuilder.addHeader(key, value)
                }
            }

            val mediaType = "application/json; charset=utf-8".toMediaTypeOrNull()
            val requestBody = currentBody?.toRequestBody(mediaType)
            val finalBody = if ((currentMethod == "POST" || currentMethod == "PUT" || currentMethod == "PATCH") && requestBody == null) {
                "".toRequestBody(mediaType)
            } else if (currentMethod == "GET" || currentMethod == "HEAD") {
                null
            } else {
                requestBody
            }

            requestBuilder.method(currentMethod, finalBody)

            val call = client.newCall(requestBuilder.build())
            val response = call.execute()

            val statusCode: Int
            val responseBody: String
            val headerMap = mutableMapOf<String, String>()
            val locationHeader: String?

            response.use { resp ->
                statusCode = resp.code
                responseBody = resp.body?.string() ?: ""
                for (name in resp.headers.names()) {
                    headerMap[name] = resp.header(name) ?: ""
                }
                locationHeader = resp.header("Location")
            }

            if (REDIRECT_STATUS_CODES.contains(statusCode) && !locationHeader.isNullOrBlank()) {
                redirectCount++
                if (redirectCount > MAX_REDIRECTS) {
                    throw ProtocolException("Too many redirects: exceeded maximum limit of $MAX_REDIRECTS")
                }

                // Resolve relative or absolute redirect URL safely
                val targetUrl = try {
                    URL(URL(currentUrl), locationHeader.trim()).toString()
                } catch (e: Exception) {
                    throw MalformedURLException("Invalid redirect Location header '$locationHeader' from $currentUrl")
                }

                // Strict HTTPS scheme revalidation
                if (!targetUrl.startsWith("https://", ignoreCase = true)) {
                    throw SecurityException("Insecure redirect blocked: target URL '$targetUrl' is not HTTPS")
                }

                val targetHost = URL(targetUrl).host?.trim()?.trimEnd('.')?.lowercase(Locale.ROOT)
                if (targetHost.isNullOrBlank()) {
                    throw MalformedURLException("Malformed target hostname in redirect URL '$targetUrl'")
                }

                // Revalidate configured certificate pins before every redirected request
                if (!hasPinsForHost(targetHost)) {
                    throw SecurityException("Redirect to unpinned host '$targetHost' blocked to fail closed.")
                }

                // Sensitive-header protection:
                // When redirecting across different hostnames, strip sensitive authorization and cookie headers
                // unless targetHost matches currentHost exactly.
                val isSameHost = currentHost.equals(targetHost, ignoreCase = true)
                if (!isSameHost) {
                    val strippedHeaders = currentHeaders.filterKeys { key ->
                        !SENSITIVE_HEADERS.contains(key.lowercase(Locale.ROOT))
                    }.toMutableMap()
                    currentHeaders = strippedHeaders
                }

                // RFC 9110 / RFC 7231 method, body, and Content-Type behavior:
                // For 303 (See Other): always convert method to GET (or HEAD if original was HEAD), drop body and Content-Type/Length
                // For 301, 302: convert non-GET/HEAD to GET, drop body and Content-Type/Length
                // For 307, 308: strictly preserve original method, body, and Content-Type
                if (statusCode == 303) {
                    currentMethod = if (currentMethod == "HEAD") "HEAD" else "GET"
                    currentBody = null
                    val it = currentHeaders.iterator()
                    while (it.hasNext()) {
                        val headerKey = it.next().key.lowercase(Locale.ROOT)
                        if (headerKey == "content-type" || headerKey == "content-length") {
                            it.remove()
                        }
                    }
                } else if (statusCode == 301 || statusCode == 302) {
                    if (currentMethod != "GET" && currentMethod != "HEAD") {
                        currentMethod = "GET"
                        currentBody = null
                        val it = currentHeaders.iterator()
                        while (it.hasNext()) {
                            val headerKey = it.next().key.lowercase(Locale.ROOT)
                            if (headerKey == "content-type" || headerKey == "content-length") {
                                it.remove()
                            }
                        }
                    }
                }

                currentUrl = targetUrl
                continue
            }

            return SecureHttpResponse(statusCode, responseBody, headerMap)
        }
    }
}
