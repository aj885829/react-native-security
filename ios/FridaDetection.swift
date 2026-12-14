import Foundation
import MachO
import Darwin

public struct FridaCheckResult {
    public let isFridaDetected: Bool
    public let indicators: [String]
}

public class FridaDetection {

    private static let fridaDylibs = [
        "FridaGadget",
        "frida-agent",
        "libfrida",
        "cynject",
        "libcycript",
        "gum-js"
    ]

    private static let fridaSymbols = [
        "frida_server_main",
        "gum_init",
        "gum_interceptor_obtain",
        "frida_agent_main"
    ]

    private static let fridaPorts: [UInt16] = [27042, 27043]

    private static let fridaThreadNames = [
        "gum-js-loop",
        "pool-frida",
        "frida-agent",
        "frida-gadget",
        "frida-worker"
    ]

    public static func checkFrida() -> FridaCheckResult {
        var indicators = [String]()

        // 1. Check loaded dylibs for Frida
        let detectedDylibs = checkLoadedDylibs()
        indicators.append(contentsOf: detectedDylibs)

        // 2. Check exported symbols
        let detectedSymbols = checkFridaSymbols()
        indicators.append(contentsOf: detectedSymbols)

        // 3. Check Frida default server ports with D-Bus probe
        let detectedPorts = checkFridaPorts()
        indicators.append(contentsOf: detectedPorts)

        // 4. Check suspicious files in /tmp and /var/tmp
        let detectedFiles = checkFridaFiles()
        indicators.append(contentsOf: detectedFiles)

        // 5. Check active Frida instrumentation threads
        let detectedThreads = checkFridaThreads()
        indicators.append(contentsOf: detectedThreads)

        return FridaCheckResult(
            isFridaDetected: !indicators.isEmpty,
            indicators: Array(Set(indicators))
        )
    }

    private static func checkLoadedDylibs() -> [String] {
        var found = [String]()
        let count = _dyld_image_count()
        for i in 0..<count {
            if let cName = _dyld_get_image_name(i) {
                let name = String(cString: cName)
                for fridaLib in fridaDylibs {
                    if name.lowercased().contains(fridaLib.lowercased()) {
                        found.append("FRIDA_DYLIB_\(fridaLib)")
                    }
                }
            }
        }
        return Array(Set(found))
    }

    private static func checkFridaSymbols() -> [String] {
        var found = [String]()
        for symbol in fridaSymbols {
            if dlsym(UnsafeMutableRawPointer(bitPattern: -2), symbol) != nil {
                found.append("FRIDA_SYMBOL_\(symbol)")
            }
        }
        return found
    }

    private static func checkFridaPorts() -> [String] {
        var found = [String]()
        for port in fridaPorts {
            let socketFd = socket(AF_INET, SOCK_STREAM, 0)
            if socketFd < 0 { continue }

            var serverAddr = sockaddr_in()
            serverAddr.sin_family = sa_family_t(AF_INET)
            serverAddr.sin_port = port.bigEndian
            serverAddr.sin_addr.s_addr = inet_addr("127.0.0.1")

            var timeout = timeval(tv_sec: 0, tv_usec: 50000)
            setsockopt(socketFd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            setsockopt(socketFd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

            let connectRes = withUnsafePointer(to: &serverAddr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    connect(socketFd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }

            if connectRes == 0 {
                // Send D-Bus auth probe (\0AUTH\r\n) and only classify confirmed D-Bus responses
                var probeBytes: [UInt8] = [0x00]
                probeBytes.append(contentsOf: Array("AUTH\r\n".utf8))
                _ = probeBytes.withUnsafeBytes { buf in
                    send(socketFd, buf.baseAddress, buf.count, 0)
                }

                var buffer = [CChar](repeating: 0, count: 64)
                let bytesRead = recv(socketFd, &buffer, buffer.count - 1, 0)
                if bytesRead > 0 {
                    let resp = String(cString: buffer)
                    if resp.contains("REJECT") || resp.contains("AGREE") || resp.contains("DBus") {
                        found.append("FRIDA_DBUS_SERVER_PORT_\(port)")
                    }
                }
            }
            close(socketFd)
        }
        return found
    }

    private static func checkFridaFiles() -> [String] {
        var found = [String]()
        let paths = [
            "/tmp/frida",
            "/tmp/re.frida.server",
            "/var/tmp/frida",
            "/var/tmp/re.frida.server"
        ]
        for path in paths {
            if FileManager.default.fileExists(atPath: path) {
                found.append("FRIDA_FILE_\(path)")
            }
        }
        return found
    }

    private static func checkFridaThreads() -> [String] {
        var found = [String]()
        var threadList: thread_act_array_t?
        var threadCount: mach_msg_type_number_t = 0

        let kr = task_threads(mach_task_self_, &threadList, &threadCount)
        if kr == KERN_SUCCESS, let threads = threadList {
            for i in 0..<Int(threadCount) {
                let thread = threads[i]
                if let pthread = pthread_from_mach_thread_np(thread) {
                    var nameBuffer = [CChar](repeating: 0, count: 256)
                    if pthread_getname_np(pthread, &nameBuffer, nameBuffer.count) == 0 {
                        let threadName = String(cString: nameBuffer)
                        for pattern in fridaThreadNames {
                            if threadName.lowercased().contains(pattern) {
                                found.append("FRIDA_THREAD_\(threadName)")
                            }
                        }
                    }
                }
            }
            vm_deallocate(mach_task_self_, vm_address_t(bitPattern: threads), vm_size_t(threadCount * UInt32(MemoryLayout<thread_t>.size)))
        }
        return found
    }
}
