import Foundation
import Network
import SystemConfiguration

public struct VpnCheckResult {
    public let isVpnActive: Bool
    public let vpnInterface: String?
    public let isProxyActive: Bool
    public let indicators: [String]
    public let scanSuccessful: Bool
    public let failedChecks: [String]
    public let isCorporateWifi: Bool
    public let isCaptivePortal: Bool
    public let isSecureConnectionBlocked: Bool
}

public class VpnDetection {

    public static func checkVpn() -> VpnCheckResult {
        var indicators = [String]()
        var failedChecks = [String]()
        var isVpn = false
        var activeInterface: String? = nil

        // 1. Inspect network interface names via getifaddrs
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        if getifaddrs(&ifaddr) == 0 {
            var ptr = ifaddr
            while ptr != nil {
                let flags = Int32(ptr!.pointee.ifa_flags)
                let isUp = (flags & IFF_UP) == IFF_UP
                let isRunning = (flags & IFF_RUNNING) == IFF_RUNNING

                if isUp && isRunning {
                    let name = String(cString: ptr!.pointee.ifa_name).lowercased()
                    if name.hasPrefix("tun") ||
                        name.hasPrefix("utun") ||
                        name.hasPrefix("tap") ||
                        name.hasPrefix("ppp") ||
                        name.hasPrefix("ipsec") ||
                        name.hasPrefix("wg") {
                        isVpn = true
                        activeInterface = name
                        indicators.append("VPN_INTERFACE_\(name)")
                    }
                }
                ptr = ptr!.pointee.ifa_next
            }
            freeifaddrs(ifaddr)
        } else {
            failedChecks.append("GETIFADDRS_INTERFACE_CHECK")
        }

        // 2. Inspect System Proxy Settings (Sanitized tokens, no private proxy URLs/hosts)
        var isProxy = false
        if let proxySettings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] {
            if let scoped = proxySettings["__SCOPED__"] as? [String: Any] {
                for key in scoped.keys {
                    let lower = key.lowercased()
                    if lower.contains("tap") || lower.contains("tun") || lower.contains("ppp") || lower.contains("ipsec") {
                        isVpn = true
                        indicators.append("SCOPED_VPN_TUNNEL")
                        break
                    }
                }
            }

            if proxySettings[kCFNetworkProxiesHTTPProxy as String] != nil {
                isProxy = true
                indicators.append("HTTP_PROXY_ACTIVE")
            }

            if proxySettings[kCFNetworkProxiesSOCKSProxy as String] != nil {
                isProxy = true
                indicators.append("SOCKS_PROXY_ACTIVE")
            }

            if proxySettings[kCFNetworkProxiesAutoConfigURLString as String] != nil {
                isProxy = true
                indicators.append("PAC_PROXY_CONFIG_ACTIVE")
            }
        }

        return VpnCheckResult(
            isVpnActive: isVpn,
            vpnInterface: activeInterface,
            isProxyActive: isProxy,
            indicators: indicators,
            scanSuccessful: true,
            failedChecks: failedChecks,
            isCorporateWifi: false,
            isCaptivePortal: false,
            isSecureConnectionBlocked: false
        )
    }
}
