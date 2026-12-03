package com.ReactNativeSecurity.security

import android.os.Build
import android.util.Base64
import com.facebook.react.modules.network.OkHttpClientFactory
import com.facebook.react.modules.network.OkHttpClientProvider
import okhttp3.CertificatePinner
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.RequestBody.Companion.toRequestBody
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
        private var globalPinner: CertificatePinner? = null

        private val configuredDomainPins = ConcurrentHashMap<String, List<String>>()

        private val VALID_METHODS = setOf("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
        private const val MAX_REDIRECTS = 5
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
         * Validates a base64 pin format (32 bytes = 43-44 chars base64, optional sha256/ prefix)
         */
        fun isValidPinFormat(pin: String): Boolean {
            val clean = pin.trim().removePrefix("sha256/").trim()
            if (clean.length < 43 || clean.length > 45) return false
            return try {
                val decoded = Base64.decode(clean, Base64.NO_WRAP)
                decoded.size == 32
            } catch (_: Exception) {
                false
            }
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
         * Checks if the given hostname is covered by configured pins (supports direct match or wildcards)
         */
        fun hasPinsForHost(hostname: String): Boolean {
            val host = hostname.trim().trimEnd('.').lowercase(Locale.ROOT)
            if (configuredDomainPins.containsKey(host)) return true
            for (pattern in configuredDomainPins.keys) {
                if (pattern.startsWith("*.")) {
                    val root = pattern.substring(2)
                    if (host.endsWith(".$root") || host == root) {
                        return true
                    }
                }
            }
            return false
        }

        /**
         * Globally applies SSL Pinning to React Native's network layer (fetch, XMLHttpRequest, Axios).
         * Every React Native JS fetch request will automatically enforce these pins.
         */
        @Synchronized
        fun setupGlobalPinning(domainPins: Map<String, List<String>>): Boolean {
            return try {
                val pinnerBuilder = CertificatePinner.Builder()
                configuredDomainPins.clear()

                for ((domain, pins) in domainPins) {
                    val cleanDomain = domain.trim().trimEnd('.').lowercase(Locale.ROOT)
                    val validPinsForDomain = mutableListOf<String>()

                    for (pin in pins) {
                        val cleanPin = pin.trim()
                        if (isValidPinFormat(cleanPin)) {
                            val formattedPin = if (cleanPin.startsWith("sha256/")) cleanPin else "sha256/$cleanPin"
                            pinnerBuilder.add(cleanDomain, formattedPin)
                            validPinsForDomain.add(formattedPin)
                        }
                    }

                    if (validPinsForDomain.isNotEmpty()) {
                        configuredDomainPins[cleanDomain] = validPinsForDomain
                    }
                }

                if (configuredDomainPins.isEmpty()) {
                    globalPinner = null
                    return false
                }

                val pinner = pinnerBuilder.build()
                globalPinner = pinner

                OkHttpClientProvider.setOkHttpClientFactory(object : OkHttpClientFactory {
                    override fun createNewNetworkModuleClient(): OkHttpClient {
                        return OkHttpClientProvider.createClientBuilder()
                            .certificatePinner(pinner)
                            .connectTimeout(15, TimeUnit.SECONDS)
                            .readTimeout(20, TimeUnit.SECONDS)
                            .build()
                    }
                })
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

        val validPins = pins.filter { isValidPinFormat(it) }
        if (validPins.isEmpty()) {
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

        val normalizedExpectedPins = validPins.map { pin ->
            pin.trim().removePrefix("sha256/").replace(" ", "")
        }

        var socket: SSLSocket? = null
        try {
            val sslContext = SSLContext.getInstance("TLS")
            sslContext.init(null, null, null)
            val socketFactory = sslContext.socketFactory

            socket = socketFactory.createSocket(hostname, port) as SSLSocket
            socket.soTimeout = 10000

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

        val pinner = globalPinner
            ?: throw SecurityException("SSL Pinning is not configured globally. Pinned request blocked to fail closed.")

        val client = OkHttpClientProvider.createClientBuilder()
            .certificatePinner(pinner)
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
