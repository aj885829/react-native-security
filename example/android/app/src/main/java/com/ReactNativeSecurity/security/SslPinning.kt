package com.ReactNativeSecurity.security

import android.util.Base64
import com.facebook.react.modules.network.OkHttpClientFactory
import com.facebook.react.modules.network.OkHttpClientProvider
import okhttp3.CertificatePinner
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.RequestBody.Companion.toRequestBody
import java.net.URL
import java.security.MessageDigest
import java.security.cert.Certificate
import java.security.cert.X509Certificate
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
    val indicators: List<String>
)

class SslPinning {

    companion object {
        private var globalPinner: CertificatePinner? = null

        /**
         * Globally applies SSL Pinning to React Native's network layer (fetch, XMLHttpRequest, Axios).
         * Every React Native JS fetch request will automatically enforce these pins.
         */
        @Synchronized
        fun setupGlobalPinning(domainPins: Map<String, List<String>>): Boolean {
            return try {
                val pinnerBuilder = CertificatePinner.Builder()
                for ((domain, pins) in domainPins) {
                    for (pin in pins) {
                        val cleanPin = pin.trim()
                        val formattedPin = if (cleanPin.startsWith("sha256/")) cleanPin else "sha256/$cleanPin"
                        pinnerBuilder.add(domain, formattedPin)
                    }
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
     * that at least one certificate in the chain matches the expected SHA-256 public key (SPKI) pins.
     */
    fun verifyPinning(hostname: String, pins: List<String>, port: Int = 443): SslPinResult {
        val serverPins = mutableListOf<String>()
        val indicators = mutableListOf<String>()
        var matchedPin: String? = null
        var isPinValid = false

        // Normalize expected pins (strip "sha256/" prefix if present for uniform comparison)
        val normalizedExpectedPins = pins.map { pin ->
            pin.trim().removePrefix("sha256/").replace(" ", "")
        }

        var socket: SSLSocket? = null
        try {
            val sslContext = SSLContext.getInstance("TLS")
            sslContext.init(null, null, null)
            val socketFactory = sslContext.socketFactory

            socket = socketFactory.createSocket(hostname, port) as SSLSocket
            socket.soTimeout = 10000
            socket.startHandshake()

            val session = socket.session
            val peerCertificates = session.peerCertificates

            for (cert in peerCertificates) {
                if (cert is X509Certificate) {
                    // 1. Calculate SPKI (Subject Public Key Info) SHA-256 pin
                    val spkiDigest = MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)
                    val spkiBase64 = Base64.encodeToString(spkiDigest, Base64.NO_WRAP)
                    serverPins.add(spkiBase64)

                    // 2. Also calculate Full Certificate DER SHA-256 fingerprint
                    val certDigest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
                    val certBase64 = Base64.encodeToString(certDigest, Base64.NO_WRAP)
                    serverPins.add(certBase64)

                    // Check for match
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
            indicators.add("SSL_PEER_UNVERIFIED: TLS handshake untrusted or intercepted by proxy.")
        } catch (e: Exception) {
            indicators.add("TLS_HANDSHAKE_ERROR: ${e.message ?: "Connection failed"}")
        } finally {
            try {
                socket?.close()
            } catch (_: Exception) {}
        }

        return SslPinResult(
            isPinValid = isPinValid,
            hostname = hostname,
            serverPins = serverPins.distinct(),
            matchedPin = matchedPin,
            indicators = indicators
        )
    }

    /**
     * Executes a secure HTTPS GET/POST with OkHttp and certificate pinning enforced.
     */
    fun executePinnedRequest(
        urlString: String,
        method: String = "GET",
        headers: Map<String, String>? = null,
        body: String? = null
    ): Pair<Int, String> {
        val client = OkHttpClientProvider.createClientBuilder()
            .apply {
                globalPinner?.let { certificatePinner(it) }
            }
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .build()

        val requestBuilder = okhttp3.Request.Builder().url(urlString)
        headers?.forEach { (key, value) ->
            requestBuilder.addHeader(key, value)
        }

        val mediaType = "application/json; charset=utf-8".toMediaTypeOrNull()
        val requestBody = body?.toRequestBody(mediaType)

        requestBuilder.method(method.uppercase(), if (method.equals("POST", true) && requestBody == null) {
            "".toRequestBody(mediaType)
        } else requestBody)

        val response = client.newCall(requestBuilder.build()).execute()
        val responseBody = response.body?.string() ?: ""
        return Pair(response.code, responseBody)
    }
}

