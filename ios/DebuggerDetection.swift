import Foundation
import Darwin

public struct DebuggerCheckResult {
    public let isDebuggerAttached: Bool
    public let indicators: [String]
}

public class DebuggerDetection {

    /**
     * Checks if a debugger is currently attached using sysctl BSD kinfo_proc
     */
    public static func checkDebugger() -> DebuggerCheckResult {
        var indicators = [String]()

        if isDebuggerAttachedBySysctl() {
            indicators.append("SYSCTL_P_TRACED_SET")
        }

        if hasMachPortDebuggerHook() {
            indicators.append("MACH_EXCEPTION_PORTS_HOOKED")
        }

        return DebuggerCheckResult(
            isDebuggerAttached: !indicators.isEmpty,
            indicators: indicators
        )
    }

    private static func isDebuggerAttachedBySysctl() -> Bool {
        var mib = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride

        let result = sysctl(&mib, u_int(mib.count), &info, &size, nil, 0)
        if result == 0 {
            return (info.kp_proc.p_flag & P_TRACED) != 0
        }
        return false
    }

    private static func hasMachPortDebuggerHook() -> Bool {
        var count: mach_msg_type_number_t = 0
        var masks = [exception_mask_t](repeating: 0, count: Int(EXC_TYPES_COUNT))
        var ports = [mach_port_t](repeating: 0, count: Int(EXC_TYPES_COUNT))
        var behaviors = [exception_behavior_t](repeating: 0, count: Int(EXC_TYPES_COUNT))
        var flavors = [thread_state_flavor_t](repeating: 0, count: Int(EXC_TYPES_COUNT))
        let exceptionMask: exception_mask_t = 0x3F

        let kr = task_get_exception_ports(
            mach_task_self_,
            exceptionMask,
            &masks,
            &count,
            &ports,
            &behaviors,
            &flavors
        )

        if kr == KERN_SUCCESS {
            for i in 0..<Int(count) {
                if ports[i] != 0 && (masks[i] & exception_mask_t(EXC_MASK_BREAKPOINT)) != 0 {
                    return true
                }
            }
        }
        return false
    }

    /**
     * Prevents debuggers from attaching using ptrace PT_DENY_ATTACH
     */
    public static func denyDebuggerAttachment() {
        typealias PtraceType = @convention(c) (CInt, pid_t, CInt, CInt) -> CInt
        let ptraceHandle = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "ptrace")
        if let ptraceHandle = ptraceHandle {
            let ptraceFunc = unsafeBitCast(ptraceHandle, to: PtraceType.self)
            _ = ptraceFunc(31, 0, 0, 0) // 31 = PT_DENY_ATTACH
        }
    }
}

