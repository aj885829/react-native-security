import Foundation
import UIKit

public struct RemoteAccessCheckResult {
    public let isRemoteAccessDetected: Bool
    public let isScreenSharing: Bool
    public let activePackages: [String]
    public let indicators: [String]
}

public class RemoteAccessDetection {

    private static let remoteSchemes = [
        "anydesk://",
        "teamviewer://",
        "rustdesk://",
        "airdroid://",
        "splashtop://"
    ]

    public static func checkRemoteAccess() -> RemoteAccessCheckResult {
        var indicators = [String]()
        var foundPackages = [String]()
        var isSharing = false

        // 1. Check if screen is captured or mirrored (AirPlay, Screen Recording, Screen Mirroring)
        if UIScreen.main.isCaptured {
            isSharing = true
            indicators.append("ACTIVE_SCREEN_RECORDING_OR_MIRRORING")
        }

        if UIScreen.screens.count > 1 {
            isSharing = true
            indicators.append("EXTERNAL_OR_VIRTUAL_SCREEN_CONNECTED_\(UIScreen.screens.count)")
        }

        // 2. Check for installed remote access apps via URL schemes
        let checkSchemes = {
            for scheme in remoteSchemes {
                if let url = URL(string: scheme), UIApplication.shared.canOpenURL(url) {
                    foundPackages.append(scheme)
                    indicators.append("REMOTE_APP_SCHEME_\(scheme)")
                }
            }
        }

        if Thread.isMainThread {
            checkSchemes()
        } else {
            DispatchQueue.main.sync(execute: checkSchemes)
        }

        let isDetected = isSharing || !foundPackages.isEmpty

        return RemoteAccessCheckResult(
            isRemoteAccessDetected: isDetected,
            isScreenSharing: isSharing,
            activePackages: foundPackages,
            indicators: indicators
        )
    }
}

