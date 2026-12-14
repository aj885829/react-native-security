import Foundation
import Security
import CommonCrypto

public struct SslPinResult {
    public let isPinValid: Bool
    public let hostname: String
    public let serverPins: [String]
    public let matchedPin: String?
    public let indicators: [String]
    public let isIndeterminate: Bool
    public let failedChecks: [String]

    public init(
        isPinValid: Bool,
        hostname: String,
        serverPins: [String],
        matchedPin: String?,
        indicators: [String],
        isIndeterminate: Bool = false,
        failedChecks: [String] = []
    ) {
        self.isPinValid = isPinValid
        self.hostname = hostname
        self.serverPins = serverPins
        self.matchedPin = matchedPin
        self.indicators = indicators
        self.isIndeterminate = isIndeterminate
        self.failedChecks = failedChecks
    }
}

public class SslPinning: NSObject, URLSessionDelegate {

    public static let shared = SslPinning()
    public static let maxPinsPerDomain = 3
    private var pinnedDomains: [String: [String]] = [:]

    /**
     * Normalizes a SHA-256 pin (64-char hex with optional colons/hyphens, or Base64,
     * with optional "sha256/" prefix) into canonical Base64. Returns nil if invalid.
     */
    public static func normalizePinToBase64(_ raw: String) -> String? {
        var clean = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if clean.lowercased().hasPrefix("sha256/") {
            clean = String(clean.dropFirst(7))
        }
        clean = clean.replacingOccurrences(of: "\\s+", with: "", options: .regularExpression)
        guard !clean.isEmpty else { return nil }

        let hexCandidate = clean.replacingOccurrences(of: ":", with: "").replacingOccurrences(of: "-", with: "")
        if hexCandidate.count == 64, hexCandidate.range(of: "^[0-9a-fA-F]{64}$", options: .regularExpression) != nil {
            var bytes = [UInt8]()
            bytes.reserveCapacity(32)
            var idx = hexCandidate.startIndex
            for _ in 0..<32 {
                let nextIdx = hexCandidate.index(idx, offsetBy: 2)
                guard let byte = UInt8(hexCandidate[idx..<nextIdx], radix: 16) else { return nil }
                bytes.append(byte)
                idx = nextIdx
            }
            return Data(bytes).base64EncodedString()
        }

        if let data = Data(base64Encoded: clean), data.count == 32 {
            return data.base64EncodedString()
        }
        return nil
    }

    /**
     * Configures domain pins for verification (max 3 pins per domain)
     */
    public func setupGlobalPinning(domainPins: [String: [String]]) -> Bool {
        var validated: [String: [String]] = [:]
        for (domain, pins) in domainPins {
            var uniquePins: [String] = []
            for raw in pins {
                if let normalized = Self.normalizePinToBase64(raw), !uniquePins.contains(normalized) {
                    uniquePins.append(normalized)
                }
            }
            if uniquePins.count > Self.maxPinsPerDomain {
                return false
            }
            if !uniquePins.isEmpty {
                validated[domain] = uniquePins
            }
        }
        guard !validated.isEmpty else { return false }
        self.pinnedDomains = validated
        return true
    }

    /**
     * Verifies SSL Pinning against a hostname by performing a TLS handshake
     * and computing SHA-256 SPKI public key pins of the server certificate chain.
     */
    public func verifyPinning(
        hostname: String,
        pins: [String],
        completion: @escaping (SslPinResult) -> Void
    ) {
        guard let url = URL(string: "https://\(hostname)") else {
            completion(SslPinResult(
                isPinValid: false,
                hostname: hostname,
                serverPins: [],
                matchedPin: nil,
                indicators: ["INVALID_HOSTNAME: \(hostname)"]
            ))
            return
        }

        var normalizedExpectedPins: [String] = []
        for raw in pins {
            if let clean = Self.normalizePinToBase64(raw), !normalizedExpectedPins.contains(clean) {
                normalizedExpectedPins.append(clean)
            }
        }

        if normalizedExpectedPins.isEmpty {
            completion(SslPinResult(
                isPinValid: false,
                hostname: hostname,
                serverPins: [],
                matchedPin: nil,
                indicators: ["NO_VALID_PINS: No valid SHA-256 pins provided."]
            ))
            return
        }

        if normalizedExpectedPins.count > Self.maxPinsPerDomain {
            completion(SslPinResult(
                isPinValid: false,
                hostname: hostname,
                serverPins: [],
                matchedPin: nil,
                indicators: ["MAX_PINS_EXCEEDED: At most \(Self.maxPinsPerDomain) public key pins are allowed per domain."]
            ))
            return
        }

        let delegate = PinEvaluationDelegate(expectedPins: normalizedExpectedPins)
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 4
        config.timeoutIntervalForResource = 4
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)

        let task = session.dataTask(with: url) { _, response, error in
            session.invalidateAndCancel()

            var indicators = [String]()
            var failedChecks = [String]()
            var isIndeterminate = false

            if let nsError = error as NSError?, nsError.domain == NSURLErrorDomain {
                let offlineCodes: Set<Int> = [
                    NSURLErrorNotConnectedToInternet,
                    NSURLErrorTimedOut,
                    NSURLErrorCannotFindHost,
                    NSURLErrorCannotConnectToHost,
                    NSURLErrorNetworkConnectionLost,
                    NSURLErrorDataNotAllowed,
                    NSURLErrorDNSLookupFailed
                ]
                if offlineCodes.contains(nsError.code) && !delegate.didEvaluateTrust {
                    isIndeterminate = true
                    failedChecks.append("TLS_CONNECTION_FAILED")
                }
                indicators.append("TLS_HANDSHAKE_ERROR: \(nsError.localizedDescription)")
            } else if let error = error {
                indicators.append("TLS_HANDSHAKE_ERROR: \(error.localizedDescription)")
            }

            if !delegate.isPinValid && indicators.isEmpty {
                indicators.append("SSL_PIN_MISMATCH: Server certificates did not match expected SHA-256 pins.")
            }

            let result = SslPinResult(
                isPinValid: delegate.isPinValid,
                hostname: hostname,
                serverPins: delegate.discoveredPins,
                matchedPin: delegate.matchedPin,
                indicators: indicators,
                isIndeterminate: isIndeterminate,
                failedChecks: failedChecks
            )
            completion(result)
        }
        task.resume()
    }

    private static let rsa2048Asn1Header: [UInt8] = [
        0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
        0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00
    ]
    private static let rsa4096Asn1Header: [UInt8] = [
        0x30, 0x82, 0x02, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
        0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x02, 0x0f, 0x00
    ]
    private static let ecDsaSecp256r1Asn1Header: [UInt8] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
        0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
        0x42, 0x00
    ]
    private static let ecDsaSecp384r1Asn1Header: [UInt8] = [
        0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
        0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00
    ]

    private static func sha256Base64(_ data: Data) -> String {
        var hash = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes {
            _ = CC_SHA256($0.baseAddress, CC_LONG(data.count), &hash)
        }
        return Data(hash).base64EncodedString()
    }

    /**
     * Computes the SHA-256 base64 hash of a SecCertificate's full DER bytes (matches cert.encoded / openssl x509 -fingerprint -sha256)
     */
    public static func getCertificateHash(from certificate: SecCertificate) -> String {
        let certData = SecCertificateCopyData(certificate) as Data
        return sha256Base64(certData)
    }

    /**
     * Computes the SHA-256 base64 hash of a SecCertificate's SubjectPublicKeyInfo (SPKI)
     */
    public static func getPublicKeyHash(from certificate: SecCertificate) -> String? {
        guard let publicKey = SecCertificateCopyKey(certificate) else { return nil }
        guard let publicKeyData = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else { return nil }

        var spkiData = Data()
        if let attributes = SecKeyCopyAttributes(publicKey) as? [CFString: Any],
           let keyType = attributes[kSecAttrKeyType] as? String,
           let keySize = attributes[kSecAttrKeySizeInBits] as? Int {
            if keyType == (kSecAttrKeyTypeRSA as String) {
                if keySize == 2048 {
                    spkiData.append(contentsOf: rsa2048Asn1Header)
                } else if keySize == 4096 {
                    spkiData.append(contentsOf: rsa4096Asn1Header)
                }
            } else if keyType == (kSecAttrKeyTypeECSECPrimeRandom as String) {
                if keySize == 256 {
                    spkiData.append(contentsOf: ecDsaSecp256r1Asn1Header)
                } else if keySize == 384 {
                    spkiData.append(contentsOf: ecDsaSecp384r1Asn1Header)
                }
            }
        }
        spkiData.append(publicKeyData)
        return sha256Base64(spkiData)
    }
}

private class PinEvaluationDelegate: NSObject, URLSessionDelegate {
    let expectedPins: [String]
    var discoveredPins: [String] = []
    var matchedPin: String? = nil
    var isPinValid: Bool = false
    var didEvaluateTrust: Bool = false

    init(expectedPins: [String]) {
        self.expectedPins = expectedPins
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let serverTrust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        didEvaluateTrust = true

        // Validate basic server trust
        let isTrusted: Bool
        if #available(iOS 12.0, *) {
            isTrusted = SecTrustEvaluateWithError(serverTrust, nil)
        } else {
            var secResult: SecTrustResultType = .invalid
            let status = SecTrustEvaluate(serverTrust, &secResult)
            isTrusted = (status == errSecSuccess) && (secResult == .unspecified || secResult == .proceed)
        }
        guard isTrusted else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }

        // Extract certificates from trust (checks both SPKI and full certificate SHA-256)
        let certCount = SecTrustGetCertificateCount(serverTrust)
        for i in 0..<certCount {
            if let cert = SecTrustGetCertificateAtIndex(serverTrust, i) {
                if let spkiPin = SslPinning.getPublicKeyHash(from: cert) {
                    discoveredPins.append(spkiPin)
                    if expectedPins.contains(spkiPin) {
                        matchedPin = spkiPin
                        isPinValid = true
                    }
                }
                let certPin = SslPinning.getCertificateHash(from: cert)
                discoveredPins.append(certPin)
                if expectedPins.contains(certPin) {
                    matchedPin = certPin
                    isPinValid = true
                }
            }
        }

        if isPinValid {
            completionHandler(.useCredential, URLCredential(trust: serverTrust))
        } else {
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}

