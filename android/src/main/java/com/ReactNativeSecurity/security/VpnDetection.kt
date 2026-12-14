package com.ReactNativeSecurity.security

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.ProxyInfo
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import java.net.NetworkInterface
import java.net.Proxy
import java.net.ProxySelector
import java.net.URI

data class VpnCheckResult(
    val isVpnActive: Boolean,
    val vpnInterface: String?,
    val isProxyActive: Boolean,
    val indicators: List<String>,
    val scanStatus: String = "SUCCESS",
    val scanSuccessful: Boolean = true,
    val failedChecks: List<String> = emptyList(),
    val isIndeterminate: Boolean = false,
    val isCorporateWifi: Boolean = false,
    val isCaptivePortal: Boolean = false,
    val isSecureConnectionBlocked: Boolean = false
)

class VpnDetection(private val context: Context) {

    companion object {
        private const val TAG = "VpnDetection"

        // Regex for virtual tunnel interfaces used by VPNs (OpenVPN, WireGuard, IPsec, PPTP, Shadowsocks)
        // Explicitly excludes 'p2p' (Wi-Fi Direct / Nearby Share / Quick Share) to prevent false positives
        private val VPN_INTERFACE_REGEX = Regex("^(tun|tap|ppp|ipsec|utun|wg)[0-9]*.*", RegexOption.IGNORE_CASE)

        private const val PROBE_CACHE_TTL_MS = 15_000L
        @Volatile private var lastProbeNetworkHandle: Long = -1L
        @Volatile private var lastProbeTimeMs: Long = 0L
        @Volatile private var lastProbeBlocked: Boolean = false
        @Volatile private var lastProbeIndicator: String? = null
    }

    fun checkVpn(): VpnCheckResult {
        val indicators = mutableListOf<String>()
        val failedChecks = mutableListOf<String>()
        var isVpn = false
        var activeVpnInterface: String? = null
        var isProxy = false

        // 1. Android ConnectivityManager NetworkCapabilities check (Primary OS-level transport check)
        try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            if (cm != null) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                    val activeNetwork = cm.activeNetwork
                    val caps = cm.getNetworkCapabilities(activeNetwork)
                    if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                        isVpn = true
                        indicators.add("VPN_TRANSPORT_ACTIVE")
                        Log.d(TAG, "ConnectivityManager reported active TRANSPORT_VPN on default network")
                    } else {
                        // Inspect all networks to detect bound split-tunnel or non-default VPN transports
                        val allNetworks = cm.allNetworks
                        for (net in allNetworks) {
                            val netCaps = cm.getNetworkCapabilities(net)
                            if (netCaps != null && netCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                                isVpn = true
                                indicators.add("VPN_TRANSPORT_BOUND")
                                Log.d(TAG, "ConnectivityManager reported bound TRANSPORT_VPN on secondary network")
                                break
                            }
                        }
                    }
                } else {
                    @Suppress("DEPRECATION")
                    val networkInfo = cm.getNetworkInfo(ConnectivityManager.TYPE_VPN)
                    if (networkInfo != null && networkInfo.isConnected) {
                        isVpn = true
                        indicators.add("VPN_NETWORK_INFO_CONNECTED")
                        Log.d(TAG, "Legacy ConnectivityManager reported TYPE_VPN connected")
                    }
                }
            } else {
                failedChecks.add("CONNECTIVITY_MANAGER_UNAVAILABLE")
            }
        } catch (e: Exception) {
            failedChecks.add("CONNECTIVITY_MANAGER_CHECK")
            Log.w(TAG, "ConnectivityManager VPN check encountered exception: ${e.message}", e)
        }

        // 2. Active Virtual Tunnel Network Interface check (Secondary verification)
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces()
            while (interfaces != null && interfaces.hasMoreElements()) {
                val iface = interfaces.nextElement()
                if (iface.isUp && !iface.isLoopback) {
                    val name = iface.name.lowercase()
                    if (name.matches(VPN_INTERFACE_REGEX)) {
                        val addresses = iface.inetAddresses
                        if (addresses.hasMoreElements()) {
                            isVpn = true
                            activeVpnInterface = iface.name
                            indicators.add("VPN_INTERFACE_${iface.name}")
                            Log.d(TAG, "Active VPN tunnel interface discovered: ${iface.name}")
                        }
                    }
                }
            }
        } catch (e: Exception) {
            failedChecks.add("NETWORK_INTERFACE_CHECK")
            Log.w(TAG, "NetworkInterface tunnel scan encountered exception: ${e.message}", e)
        }

        // 3. Multi-Layer HTTP, SOCKS & PAC Proxy Detection
        // 3a. Modern ConnectivityManager ProxyInfo check
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                val defaultProxy: ProxyInfo? = cm?.defaultProxy
                if (defaultProxy != null) {
                    val host = defaultProxy.host
                    val port = defaultProxy.port
                    val pacUrl = defaultProxy.pacFileUrl
                    if (!host.isNullOrEmpty() && port > 0) {
                        isProxy = true
                        indicators.add("PROXY_INFO_ACTIVE")
                        Log.d(TAG, "ConnectivityManager defaultProxy detected")
                    } else if (pacUrl != null && pacUrl.toString().isNotEmpty()) {
                        isProxy = true
                        indicators.add("PAC_PROXY_CONFIG_ACTIVE")
                        Log.d(TAG, "PAC Proxy auto-configuration detected")
                    }
                }
            }
        } catch (e: Exception) {
            failedChecks.add("PROXY_INFO_CHECK")
            Log.w(TAG, "ProxyInfo check encountered exception: ${e.message}", e)
        }

        // 3b. Android Global Settings HTTP_PROXY check (ignore cleared/residual ":0" or "null" values)
        try {
            val globalProxy = Settings.Global.getString(context.contentResolver, Settings.Global.HTTP_PROXY)?.trim()
            if (!globalProxy.isNullOrBlank() &&
                globalProxy != ":0" &&
                !globalProxy.equals("null", ignoreCase = true) &&
                !globalProxy.equals("none", ignoreCase = true)
            ) {
                isProxy = true
                indicators.add("GLOBAL_SETTINGS_HTTP_PROXY")
                Log.d(TAG, "Settings.Global.HTTP_PROXY detected")
            }
        } catch (e: Exception) {
            failedChecks.add("GLOBAL_SETTINGS_PROXY_CHECK")
            Log.w(TAG, "Global settings proxy check encountered exception: ${e.message}", e)
        }

        // 3c. JVM System Properties (http, https, socks)
        try {
            val httpHost = System.getProperty("http.proxyHost")
            val httpPort = System.getProperty("http.proxyPort")
            if (!httpHost.isNullOrEmpty() && !httpPort.isNullOrEmpty()) {
                isProxy = true
                indicators.add("JVM_HTTP_PROXY")
            }

            val httpsHost = System.getProperty("https.proxyHost")
            val httpsPort = System.getProperty("https.proxyPort")
            if (!httpsHost.isNullOrEmpty() && !httpsPort.isNullOrEmpty()) {
                isProxy = true
                indicators.add("JVM_HTTPS_PROXY")
            }

            val socksHost = System.getProperty("socksProxyHost")
            val socksPort = System.getProperty("socksProxyPort")
            if (!socksHost.isNullOrEmpty() && !socksPort.isNullOrEmpty()) {
                isProxy = true
                indicators.add("JVM_SOCKS_PROXY")
            }
        } catch (e: Exception) {
            failedChecks.add("JVM_PROPERTIES_PROXY_CHECK")
            Log.w(TAG, "JVM System properties proxy check encountered exception: ${e.message}", e)
        }

        // 3d. ProxySelector Active Probe for Outbound HTTPS
        try {
            val selector = ProxySelector.getDefault()
            if (selector != null) {
                val proxies = selector.select(URI.create("https://www.google.com"))
                for (p in proxies) {
                    if (p.type() != Proxy.Type.DIRECT) {
                        isProxy = true
                        indicators.add("PROXY_CONFIGURED")
                        Log.d(TAG, "ProxySelector probe returned configured proxy: ${p.type()}")
                        break
                    }
                }
            }
        } catch (e: Exception) {
            failedChecks.add("PROXY_SELECTOR_CHECK")
            Log.w(TAG, "ProxySelector probe encountered exception: ${e.message}", e)
        }

        // 4. Captive Portal & Corporate/Enterprise Wi-Fi Detection
        var isCorporateWifi = false
        var isCaptivePortal = false
        var isSecureConnectionBlocked = false

        try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            if (cm != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                val activeNetwork = cm.activeNetwork
                val caps = cm.getNetworkCapabilities(activeNetwork)
                if (caps != null) {
                    if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)) {
                        isCaptivePortal = true
                        indicators.add("CAPTIVE_PORTAL_ACTIVE")
                        Log.w(TAG, "Network has active captive portal wall")
                    }
                }
                val lp = cm.getLinkProperties(activeNetwork)
                if (lp != null) {
                    val domains = lp.domains
                    if (!domains.isNullOrBlank()) {
                        isCorporateWifi = true
                        indicators.add("CORPORATE_NETWORK_DOMAIN")
                        Log.d(TAG, "Corporate search domain suffix detected: $domains")
                    }
                    val dnsServers = lp.dnsServers
                    val hasPrivateDns = dnsServers.any { 
                        it.isSiteLocalAddress || 
                        it.hostAddress?.startsWith("10.") == true || 
                        it.hostAddress?.startsWith("172.") == true 
                    }
                    if (hasPrivateDns && !domains.isNullOrBlank()) {
                        isCorporateWifi = true
                        indicators.add("CORPORATE_ENTERPRISE_DNS")
                    }
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Corporate Wi-Fi inspection exception: ${e.message}", e)
        }

        // 5. Active Secure Connection Integrity Probe (detects corporate firewall TLS interception / RST)
        // Cached briefly per network handle and capped at 800ms so scans remain sub-second.
        try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val activeNet = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) cm?.activeNetwork else null
            val activeCaps = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && activeNet != null) {
                cm?.getNetworkCapabilities(activeNet)
            } else null
            val hasInternet = activeCaps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ?: true
            val netHandle = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && activeNet != null) {
                activeNet.networkHandle
            } else {
                0L
            }
            val nowMs = SystemClock.elapsedRealtime()

            if (hasInternet && !isCaptivePortal) {
                if (netHandle == lastProbeNetworkHandle && (nowMs - lastProbeTimeMs) < PROBE_CACHE_TTL_MS) {
                    if (lastProbeBlocked) {
                        isSecureConnectionBlocked = true
                        lastProbeIndicator?.let { indicators.add(it) }
                    }
                } else {
                    var blocked = false
                    var blockedIndicator: String? = null
                    var probeCompletedDeterministically = false
                    val probeUrl = java.net.URL("https://clients3.google.com/generate_204")
                    val conn = probeUrl.openConnection() as? javax.net.ssl.HttpsURLConnection
                    if (conn != null) {
                        conn.connectTimeout = 800
                        conn.readTimeout = 800
                        conn.instanceFollowRedirects = false
                        try {
                            conn.connect()
                            val certs = conn.serverCertificates
                            if (certs.isNullOrEmpty()) {
                                blocked = true
                                blockedIndicator = "SECURE_CONNECTION_BLOCKED: EMPTY_CERT_CHAIN"
                            }
                            probeCompletedDeterministically = true
                        } catch (sslEx: javax.net.ssl.SSLPeerUnverifiedException) {
                            blocked = true
                            blockedIndicator = "SECURE_CONNECTION_BLOCKED: TLS_MITM_INTERCEPTED"
                            probeCompletedDeterministically = true
                            Log.w(TAG, "TLS handshake untrusted or MITM proxy: ${sslEx.message}")
                        } catch (sslEx: javax.net.ssl.SSLException) {
                            // Only treat genuine certificate/trust chain errors as untrusted Wi-Fi;
                            // transient cellular handoff aborts/timeouts must NOT false-positive.
                            if (isCertificateTrustFailure(sslEx)) {
                                blocked = true
                                blockedIndicator = "SECURE_CONNECTION_BLOCKED: SSL_CERTIFICATE_UNTRUSTED"
                                probeCompletedDeterministically = true
                                Log.w(TAG, "TLS certificate trust failure: ${sslEx.message}")
                            } else {
                                Log.d(TAG, "Transient SSL I/O interruption ignored: ${sslEx.message}")
                            }
                        } catch (sockEx: java.net.SocketException) {
                            val msg = sockEx.message?.lowercase() ?: ""
                            if (msg.contains("reset") || msg.contains("refused")) {
                                blocked = true
                                blockedIndicator = "SECURE_CONNECTION_BLOCKED: FIREWALL_RST"
                                probeCompletedDeterministically = true
                                Log.w(TAG, "Firewall connection reset: ${sockEx.message}")
                            }
                        } finally {
                            try { conn.disconnect() } catch (_: Exception) {}
                        }
                    }
                    if (probeCompletedDeterministically) {
                        lastProbeNetworkHandle = netHandle
                        lastProbeTimeMs = nowMs
                        lastProbeBlocked = blocked
                        lastProbeIndicator = blockedIndicator
                    }
                    if (blocked) {
                        isSecureConnectionBlocked = true
                        blockedIndicator?.let { indicators.add(it) }
                    }
                }
            }
        } catch (_: Exception) {
            // Offline or non-blocking network error
        }

        val hasEssentialFailure = (failedChecks.contains("CONNECTIVITY_MANAGER_CHECK") || failedChecks.contains("CONNECTIVITY_MANAGER_UNAVAILABLE")) &&
            failedChecks.contains("NETWORK_INTERFACE_CHECK")

        val scanStatus = when {
            hasEssentialFailure -> "FAILED"
            failedChecks.isNotEmpty() -> "PARTIAL"
            else -> "SUCCESS"
        }
        val scanSuccessful = !hasEssentialFailure
        val isIndeterminate = hasEssentialFailure

        return VpnCheckResult(
            isVpnActive = isVpn,
            vpnInterface = activeVpnInterface,
            isProxyActive = isProxy,
            indicators = indicators,
            scanStatus = scanStatus,
            scanSuccessful = scanSuccessful,
            failedChecks = failedChecks,
            isIndeterminate = isIndeterminate,
            isCorporateWifi = isCorporateWifi,
            isCaptivePortal = isCaptivePortal,
            isSecureConnectionBlocked = isSecureConnectionBlocked
        )
    }

    private fun isCertificateTrustFailure(throwable: Throwable): Boolean {
        var current: Throwable? = throwable
        var depth = 0
        while (current != null && depth < 8) {
            if (current is java.security.cert.CertificateException ||
                current is java.security.cert.CertPathValidatorException ||
                current is java.security.cert.CertPathBuilderException ||
                current is javax.net.ssl.SSLPeerUnverifiedException
            ) {
                return true
            }
            val msg = current.message?.lowercase() ?: ""
            if (msg.contains("trust anchor") ||
                msg.contains("certpath") ||
                msg.contains("certificate") ||
                msg.contains("chain validation") ||
                msg.contains("hostname")
            ) {
                return true
            }
            current = current.cause
            depth++
        }
        return false
    }
}
