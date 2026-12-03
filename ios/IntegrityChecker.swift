import Foundation
import MachO

public struct IntegrityCheckResult {
    public let isValid: Bool
    public let violations: [String]
    public let bundleIdentifier: String
}

public class IntegrityChecker {

    public static func verifyIntegrity(expectedBundleId: String? = nil) -> IntegrityCheckResult {
        var violations = [String]()
        let currentBundleId = Bundle.main.bundleIdentifier ?? ""

        // 1. Verify Bundle Identifier
        if let expected = expectedBundleId, !expected.isEmpty {
            if currentBundleId != expected {
                violations.append("BUNDLE_ID_MISMATCH: expected \(expected), got \(currentBundleId)")
            }
        }

        // 2. Embedded Mobile Provision Profile Check
        // App Store apps do not bundle embedded.mobileprovision. If present, it indicates re-signing (sideloaded).
        #if !DEBUG
        if hasEmbeddedProvisioningProfile() {
            violations.append("RE_SIGNED_OR_SIDELOADED_PROFILE_FOUND")
        }

        // 3. Mach-O Header Encryption Check (FairPlay DRM)
        if !isBinaryEncrypted() {
            violations.append("UNENCRYPTED_BINARY_POSSIBLE_CRACK")
        }
        #endif

        return IntegrityCheckResult(
            isValid: violations.isEmpty,
            violations: violations,
            bundleIdentifier: currentBundleId
        )
    }

    private static func hasEmbeddedProvisioningProfile() -> Bool {
        return Bundle.main.path(forResource: "embedded", ofType: "mobileprovision") != nil
    }

    /**
     * Inspects Mach-O header LC_ENCRYPTION_INFO to verify FairPlay encryption
     */
    private static func isBinaryEncrypted() -> Bool {
        guard let header = _dyld_get_image_header(0) else { return true }

        var curCmd: UnsafePointer<load_command>
        var isEncrypted = false

        if header.pointee.magic == MH_MAGIC_64 {
            let header64 = UnsafeRawPointer(header).assumingMemoryBound(to: mach_header_64.self)
            curCmd = UnsafeRawPointer(header64).advanced(by: MemoryLayout<mach_header_64>.stride).assumingMemoryBound(to: load_command.self)

            for _ in 0..<header64.pointee.ncmds {
                if curCmd.pointee.cmd == LC_ENCRYPTION_INFO_64 {
                    let encCmd = UnsafeRawPointer(curCmd).assumingMemoryBound(to: encryption_info_command_64.self)
                    if encCmd.pointee.cryptid != 0 {
                        isEncrypted = true
                    }
                    break
                }
                curCmd = UnsafeRawPointer(curCmd).advanced(by: Int(curCmd.pointee.cmdsize)).assumingMemoryBound(to: load_command.self)
            }
        } else if header.pointee.magic == MH_MAGIC {
            curCmd = UnsafeRawPointer(header).advanced(by: MemoryLayout<mach_header>.stride).assumingMemoryBound(to: load_command.self)

            for _ in 0..<header.pointee.ncmds {
                if curCmd.pointee.cmd == LC_ENCRYPTION_INFO {
                    let encCmd = UnsafeRawPointer(curCmd).assumingMemoryBound(to: encryption_info_command.self)
                    if encCmd.pointee.cryptid != 0 {
                        isEncrypted = true
                    }
                    break
                }
                curCmd = UnsafeRawPointer(curCmd).advanced(by: Int(curCmd.pointee.cmdsize)).assumingMemoryBound(to: load_command.self)
            }
        } else {
            return true
        }

        return isEncrypted
    }
}

