import Foundation
import UIKit
import MachO
import Darwin

public struct JailbreakCheckResult {
    public let isJailbroken: Bool
    public let indicators: [String]
}

public class JailbreakDetection {

    private static let suspiciousPaths = [
        // Classic Jailbreak Paths
        "/Applications/Cydia.app",
        "/Library/MobileSubstrate/MobileSubstrate.dylib",
        "/bin/bash",
        "/usr/sbin/sshd",
        "/etc/apt",
        "/usr/bin/ssh",
        "/usr/bin/su",
        "/private/var/lib/apt",
        "/private/var/lib/cydia",
        "/Applications/Sileo.app",
        "/Applications/Zebra.app",
        "/System/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist",
        "/var/checkra1n.dmg",

        // Modern Rootless Jailbreak Paths (iOS 15, 16, 17, 18 - Dopamine, Palera1n, Xina, Fugu15)
        "/var/jb",
        "/var/jb/usr/bin/su",
        "/var/jb/bin/sh",
        "/var/jb/bin/bash",
        "/var/jb/Applications/Sileo.app",
        "/var/jb/Applications/Zebra.app",
        "/var/jb/usr/lib/libsubstitute.dylib",
        "/var/jb/usr/lib/libhooker.dylib",
        "/var/jb/usr/lib/TweakInject",
        "/var/jb/Library/MobileSubstrate/MobileSubstrate.dylib",
        "/var/jb/etc/apt",
        "/cores/binpack/Applications/loader.app",
        "/var/binpack",
        "/var/Liy",
        "/Library/dpkg"
    ]

    private static let suspiciousUrlSchemes = [
        "cydia://",
        "sileo://",
        "zbra://",
        "undecimus://"
    ]

    private static let suspiciousDylibs = [
        "MobileSubstrate",
        "SubstrateLoader",
        "libsubstrate.dylib",
        "SubstrateInserter",
        "SubstrateBootstrap",
        "ABypass",
        "FlyJB",
        "Liberty",
        "Shadow",
        "TweakInject",
        "libhooker",
        "substitute"
    ]

    public static func checkJailbreak() -> JailbreakCheckResult {
        var detectedIndicators = [String]()

        #if targetEnvironment(simulator)
        // Simulator has false positives on file system checks
        return JailbreakCheckResult(isJailbroken: false, indicators: ["SIMULATOR_ENVIRONMENT"])
        #endif

        // 1. Check existence of suspicious jailbreak files (FileManager + POSIX stat)
        for path in suspiciousPaths {
            if FileManager.default.fileExists(atPath: path) || checkPosixFileExists(path: path) {
                detectedIndicators.append("SUSPICIOUS_PATH_\(path)")
            }
        }

        // 2. Check writing outside sandbox
        if canWriteOutsideSandbox() {
            detectedIndicators.append("SANDBOX_VIOLATION_WRITE_ALLOWED")
        }

        // 3. Check suspicious URL schemes (Thread-safe to prevent main thread deadlock)
        let checkSchemes = {
            for scheme in suspiciousUrlSchemes {
                if let url = URL(string: scheme), UIApplication.shared.canOpenURL(url) {
                    detectedIndicators.append("JAILBREAK_URL_SCHEME_\(scheme)")
                }
            }
        }
        if Thread.isMainThread {
            checkSchemes()
        } else {
            DispatchQueue.main.sync(execute: checkSchemes)
        }

        // 4. Check loaded dylibs
        let loadedSuspiciousLibs = checkLoadedDylibs()
        detectedIndicators.append(contentsOf: loadedSuspiciousLibs)

        // 5. Check DYLD_INSERT_LIBRARIES environment variable
        if let dyldInsert = getenv("DYLD_INSERT_LIBRARIES"), String(cString: dyldInsert).count > 0 {
            detectedIndicators.append("DYLD_INSERT_LIBRARIES_ACTIVE")
        }

        // 6. Check fork() system call
        if canFork() {
            detectedIndicators.append("FORK_CALL_PERMITTED")
        }

        // 7. Check suspicious symlinks
        if checkSuspiciousSymlinks() {
            detectedIndicators.append("SUSPICIOUS_SYMLINKS_FOUND")
        }

        return JailbreakCheckResult(
            isJailbroken: !detectedIndicators.isEmpty,
            indicators: Array(Set(detectedIndicators))
        )
    }

    private static func checkPosixFileExists(path: String) -> Bool {
        var statInfo = stat()
        return stat(path, &statInfo) == 0
    }

    private static func canWriteOutsideSandbox() -> Bool {
        let path = "/private/jailbreak_sandbox_test_\(UUID().uuidString).txt"
        do {
            try "jb_test".write(toFile: path, atomically: true, encoding: .utf8)
            try? FileManager.default.removeItem(atPath: path)
            return true
        } catch {
            return false
        }
    }

    private static func checkLoadedDylibs() -> [String] {
        var found = [String]()
        let count = _dyld_image_count()
        for i in 0..<count {
            if let cName = _dyld_get_image_name(i) {
                let name = String(cString: cName)
                for suspicious in suspiciousDylibs {
                    if name.contains(suspicious) {
                        found.append("LOADED_DYLIB_\(suspicious)")
                    }
                }
            }
        }
        return Array(Set(found))
    }

    private static func canFork() -> Bool {
        let pid = fork()
        if pid >= 0 {
            if pid > 0 {
                var status: Int32 = 0
                waitpid(pid, &status, 0)
            }
            return true
        }
        return false
    }

    private static func checkSuspiciousSymlinks() -> Bool {
        let symlinkPaths = ["/Applications", "/Library/Ringtones", "/var/stash"]
        for path in symlinkPaths {
            do {
                let destination = try FileManager.default.destinationOfSymbolicLink(atPath: path)
                if !destination.isEmpty {
                    return true
                }
            } catch {
                // Not a symlink or doesn't exist
            }
        }
        return false
    }
}
