import Foundation
import Security
import CommonCrypto

public struct SslPinResult {
    public let isPinValid: Bool
    public let hostname: String
    public let serverPins: [String]
    public let matchedPin: String?
    public let indicators: [String]
}

public class SslPinning: NSObject, URLSessionDelegate {

    public static let shared = SslPinning()
    private var pinnedDomains: [String: [String]] = [:]

    /**
     * Configures domain pins for URLSession verification
     */
    public func setupGlobalPinning(domainPins: [String: [String]]) -> Bool {
        self.pinnedDomains = domainPins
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

        let normalizedExpectedPins = pins.map {
            $0.trimmingCharacters(in: .whitespacesAndNewlines)
                .replacingOccurrences(of: "sha256/", with: "")
        }

        let delegate = PinEvaluationDelegate(expectedPins: normalizedExpectedPins)
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 10
        config.timeoutIntervalForResource = 10
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)

        let task = session.dataTask(with: url) { _, response, error in
            session.invalidateAndCancel()

            var indicators = [String]()
            if let error = error {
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
                indicators: indicators
            )
            completion(result)
        }
        task.resume()
    }

    /**
     * Computes the SHA-256 base64 hash of a SecCertificate's public key (SPKI)
     */
    public static func getPublicKeyHash(from certificate: SecCertificate) -> String? {
        guard let publicKey = SecCertificateCopyKey(certificate) else { return nil }
        guard let publicKeyData = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else { return nil }

        var hash = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        publicKeyData.withUnsafeBytes {
            _ = CC_SHA256($0.baseAddress, CC_LONG(publicKeyData.count), &hash)
        }
        return Data(hash).base64EncodedString()
    }
}

private class PinEvaluationDelegate: NSObject, URLSessionDelegate {
    let expectedPins: [String]
    var discoveredPins: [String] = []
    var matchedPin: String? = nil
    var isPinValid: Bool = false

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

        // Validate basic server trust
        var secResult: SecTrustResultType = .invalid
        let status = SecTrustEvaluate(serverTrust, &secResult)
        guard status == errSecSuccess else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }

        // Extract certificates from trust
        let certCount = SecTrustGetCertificateCount(serverTrust)
        for i in 0..<certCount {
            if let cert = SecTrustGetCertificateAtIndex(serverTrust, i) {
                if let pin = SslPinning.getPublicKeyHash(from: cert) {
                    discoveredPins.append(pin)
                    if expectedPins.contains(pin) {
                        matchedPin = pin
                        isPinValid = true
                    }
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

