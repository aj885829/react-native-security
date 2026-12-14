/**
 * SecurityTranslator.ts
 * Enterprise-grade security translator.
 * Converts technical security heuristics into simple, short, plain-English
 * summaries that anyone can understand in seconds.
 */

import { SecurityThreat, SecurityCheckCategory, ThreatLevel } from './SecurityTypes';

export interface SimplifiedThreatInfo {
  title: string;
  categoryName: string;
  explanation: string;
  quickFix: string;
  severityLabel: string;
  severityType: 'critical' | 'high' | 'medium' | 'advisory';
  detailItem?: string;
  indicators: string[];
}

/**
 * Translates low-level indicator codes into short, clean phrases (3-6 words)
 */
export function translateIndicator(indicator: string): string {
  if (!indicator) return '';
  const ind = indicator.trim();

  // Native Security Core Detections
  if (ind.includes('[NATIVE CORE]')) {
    if (ind.includes('TracerPid')) return 'Native tracer/debugger attached';
    if (ind.includes('ptrace')) return 'Anti-debug tripped (ptrace attached)';
    if (ind.includes('maps')) return 'Injected hooking module in memory';
    if (ind.includes('thread')) return 'Frida runtime thread in memory';
    if (ind.includes('D-Bus')) return 'Frida D-Bus RPC listener open';
    if (ind.includes('socket')) return 'Root cloaking socket (@magisk/@ksu)';
    if (ind.includes('syscall')) return 'Root binary found via kernel syscall';
    if (ind.includes('mount')) return 'Root overlay filesystem detected';
    return ind.replace('[NATIVE CORE]', 'Native:').trim();
  }

  // 1. App Integrity & Installer
  if (ind.includes('UNAUTHORIZED_INSTALLER: com.android.shell')) {
    return 'Installed via USB developer command (ADB)';
  }
  if (ind.includes('UNAUTHORIZED_INSTALLER: null')) {
    return 'Direct APK sideload from storage';
  }
  if (ind.startsWith('UNAUTHORIZED_INSTALLER:')) {
    const installer = ind.replace('UNAUTHORIZED_INSTALLER:', '').trim();
    return `Unverified installer: ${installer}`;
  }
  if (ind === 'APP_IS_DEBUGGABLE' || ind === 'APP_FLAG_DEBUGGABLE') {
    return 'Compiled in developer Debug mode';
  }
  if (ind.startsWith('SIGNATURE_MISMATCH')) {
    return 'Unofficial signing certificate';
  }
  if (ind.startsWith('REPACKAGED_WITH_DEBUG_KEY')) {
    return 'Signed with untrusted debug certificate';
  }
  if (ind.startsWith('BUNDLE_HASH_MISMATCH') || ind.startsWith('BUNDLE_TAMPERED')) {
    return 'Modified application bundle (tampered code)';
  }
  if (ind === 'NO_SIGNATURE_FOUND') {
    return 'No digital signature certificate';
  }
  if (ind.startsWith('PACKAGE_NAME_MISMATCH')) {
    return 'Altered package identifier';
  }
  if (ind.startsWith('BUNDLE_ID_MISMATCH')) {
    return 'Altered iOS Bundle ID';
  }
  if (ind === 'RE_SIGNED_OR_SIDELOADED_PROFILE_FOUND') {
    return 'Sideloaded iOS profile (AltStore/TrollStore)';
  }
  if (ind === 'UNENCRYPTED_BINARY_POSSIBLE_CRACK') {
    return 'Missing Apple DRM encryption (cracked binary)';
  }

  // 2. Root & Jailbreak
  if (ind.includes('BUILD_TAGS_TEST_KEYS') || ind.includes('test-keys')) {
    return 'Custom ROM firmware (test-keys)';
  }
  if (ind.includes('SU_EXECUTABLE_FOUND') || ind.includes('WHICH_SU_FOUND')) {
    return 'Superuser "su" command active';
  }
  if (ind.includes('SU_PATH') || ind.includes('SU_BINARY_FOUND') || ind.includes('/bin/su')) {
    return 'Root superuser binary found';
  }
  if (ind.includes('MAGISK')) {
    return 'Magisk root framework detected';
  }
  if (ind.includes('KERNELSU') || ind.includes('ksu')) {
    return 'KernelSU root detected';
  }
  if (ind.includes('APATCH') || ind.includes('apd')) {
    return 'APatch root detected';
  }
  if (ind.includes('SYSTEM_DIR_WRITABLE')) {
    return 'System partition is writable';
  }
  if (ind.includes('SELINUX_PERMISSIVE')) {
    return 'SELinux security disabled';
  }
  if (ind.includes('ro.debuggable=1')) {
    return 'ro.debuggable enabled';
  }
  if (ind.includes('ro.secure=0')) {
    return 'ro.secure disabled';
  }
  if (ind.startsWith('ROOT_PACKAGE:')) {
    return 'Root management app installed';
  }
  if (ind.includes('Cydia')) {
    return 'Cydia jailbreak store found';
  }
  if (ind.includes('Sileo')) {
    return 'Sileo jailbreak store found';
  }
  if (ind.includes('Zebra')) {
    return 'Zebra jailbreak store found';
  }
  if (ind.includes('/var/jb')) {
    return 'iOS rootless jailbreak filesystem';
  }
  if (ind.startsWith('SUSPICIOUS_PATH_')) {
    return 'Jailbreak file found';
  }
  if (ind.includes('SANDBOX_VIOLATION')) {
    return 'iOS sandbox security bypassed';
  }
  if (ind.startsWith('SUSPICIOUS_DYLIB_')) {
    return 'Jailbreak tweak injected';
  }

  // 3. Frida & Hooking
  if (ind.includes('FRIDA_DBUS')) {
    return 'Frida D-Bus server listening';
  }
  if (ind.includes('FRIDA_SERVER_PORT_OPEN') || ind.includes('FRIDA_PORT')) {
    return 'Frida port 27042 open';
  }
  if (ind.startsWith('MAPS_SUSPICIOUS_LIB_')) {
    return 'Hooking library injected in memory';
  }
  if (ind.startsWith('THREAD_NAME_')) {
    return 'Frida background thread running';
  }
  if (ind.startsWith('FILE_SUSPICIOUS_')) {
    return 'Frida server binary on storage';
  }

  // 4. Debugger & Tracer
  if (ind.includes('DEBUGGER_CONNECTED')) {
    return 'Debugger actively attached';
  }
  if (ind.includes('WAITING_FOR_DEBUGGER')) {
    return 'Waiting for debugger';
  }
  if (ind.includes('TRACER_PID') || ind.includes('P_TRACED')) {
    return 'External process tracer attached';
  }

  // 5. Emulator
  if (ind.includes('SIMULATOR')) {
    return 'iOS Simulator';
  }
  if (ind.startsWith('HARDWARE_') || ind.includes('goldfish') || ind.includes('ranchu')) {
    return 'Virtual emulator hardware';
  }
  if (ind.startsWith('FINGERPRINT_')) {
    return 'Emulator build fingerprint';
  }
  if (ind.startsWith('QEMU_DRIVER_')) {
    return 'QEMU virtualization driver';
  }

  // 7. USB & Dev Settings
  if (ind.includes('ADB_USB_DEBUGGING_ENABLED') || ind.includes('ADB_GLOBAL_FLAG_SET') || ind.includes('ADB_USB_STATE_ACTIVE')) {
    return 'USB Debugging is turned on';
  }
  if (ind.includes('ADB_WIRELESS_DEBUGGING_ENABLED')) {
    return 'Wireless Debugging is turned on';
  }
  if (ind.includes('DEVELOPER_OPTIONS') || ind.includes('DEV_OPTIONS')) {
    return 'Developer Options menu enabled';
  }
  if (ind.includes('USB_DATA_MTP_ACTIVE')) {
    return 'USB File Transfer (MTP) active';
  }
  if (ind.includes('USB_DATA_PTP_ACTIVE')) {
    return 'USB Photo Transfer (PTP) active';
  }
  if (ind.includes('USB_DATA_TETHERING_ACTIVE')) {
    return 'USB Tethering active';
  }
  if (ind.includes('USB_DATA_MIDI_ACTIVE')) {
    return 'USB MIDI mode active';
  }
  if (ind.includes('USB_DATA_WEBCAM_ACTIVE')) {
    return 'USB Webcam mode active';
  }
  if (ind.includes('USB_ACCESSORY')) {
    return 'USB accessory connected';
  }
  if (ind.includes('USB_HOST_CONNECTED') || ind.includes('USB_DEVICE_ATTACHED')) {
    return 'External USB peripheral connected';
  }
  if (ind.includes('USB_CABLE_CONNECTED') || ind.includes('USB_HARDWARE_CONNECTED') || ind.includes('BATTERY_PLUGGED_USB') || ind.includes('USB_DATA_CONNECTION_ACTIVE')) {
    return 'USB data connection active';
  }

  // 8. Screen Sharing
  if (ind.includes('SCREEN_RECORDING') || ind.includes('SCREEN_CAPTURE') || ind.includes('SCREEN_MIRRORED')) {
    return 'Screen recording or cast active';
  }

  // 9. SSL Pinning & TLS
  if (ind.includes('SSL_PIN_MISMATCH')) {
    return 'Certificate pin mismatch';
  }
  if (ind.includes('SSL_PEER_UNVERIFIED')) {
    return 'Untrusted certificate intercepted';
  }
  if (ind.includes('TLS_HANDSHAKE_ERROR')) {
    return 'Secure connection failed';
  }

  // 10. VPN, Proxy & Untrusted Network
  if (ind.includes('SECURE_CONNECTION_BLOCKED') || ind.includes('TLS_MITM_INTERCEPTED') || ind.includes('SSL_CERTIFICATE_UNTRUSTED')) {
    return 'Untrusted Wi-Fi or SSL certificate detected';
  }
  if (ind.includes('CAPTIVE_PORTAL_ACTIVE')) {
    return 'Wi-Fi sign-in portal required';
  }
  if (ind.includes('VPN_TRANSPORT') || ind.includes('VPN_INTERFACE') || ind.includes('SCOPED_VPN') || ind.includes('VPN_NETWORK_INFO')) {
    return 'Active VPN tunnel connected';
  }
  if (ind.includes('HTTP_PROXY') || ind.includes('PROXY_INFO') || ind.includes('PROXY_CONFIGURED') || ind.includes('PAC_PROXY') || ind.includes('SOCKS_PROXY') || ind.startsWith('JVM_')) {
    return 'Active network proxy configured';
  }

  // 11. Remote Access & Anti-Scam / SMS Forwarding
  if (ind.includes('smsforward') || ind.includes('forwarder') || ind.includes('ssj')) {
    return 'SMS / OTP forwarding app installed (OTP theft risk)';
  }
  if (ind.includes('autoclick') || ind.includes('tapassistant') || ind.includes('autoswiper') || ind.includes('gclicker')) {
    return 'Auto-clicker / touch injection app installed';
  }
  if (ind.includes('anydesk')) {
    return 'AnyDesk remote control app found';
  }
  if (ind.includes('teamviewer')) {
    return 'TeamViewer remote access app found';
  }
  if (ind.includes('rustdesk') || ind.includes('flutter_hbb')) {
    return 'RustDesk remote tool found';
  }
  if (ind.includes('airdroid')) {
    return 'AirDroid remote tool found';
  }
  if (ind.includes('splashtop')) {
    return 'Splashtop remote access app found';
  }
  if (ind.includes('chromeremotedesktop')) {
    return 'Chrome Remote Desktop found';
  }
  if (ind.includes('microsoft.rdc')) {
    return 'Microsoft Remote Desktop found';
  }
  if (ind.startsWith('REMOTE_ACCESS_APP_INSTALLED_') || ind.startsWith('REMOTE_APP_SCHEME_')) {
    return 'Remote screen sharing app installed';
  }
  if (ind.includes('ACTIVE_VIRTUAL_DISPLAY')) {
    return 'External screen projection active';
  }

  // 11. Cloned & Dual Apps indicators
  if (ind.includes('CLONED') || ind.includes('CLONE')) {
    return 'Cloned app or container indicator';
  }

  return ind.replace(/_/g, ' ');
}

/**
 * Returns clean, short, punchy security threat information
 */
export function getSimplifiedThreatInfo(threat: SecurityThreat): SimplifiedThreatInfo {
  const rawIndicators = threat.indicators || [];
  const translatedIndicators = rawIndicators.map(translateIndicator);
  const primaryIndicator = translatedIndicators[0] || '';

  switch (threat.category) {
    case SecurityCheckCategory.ROOT_JAILBREAK:
      return {
        title: 'Device is Rooted',
        categoryName: 'SYSTEM INTEGRITY',
        explanation: 'Root access removes phone protections and can expose secure data.',
        quickFix: 'Use an unmodified, unrooted device.',
        severityLabel: 'Critical',
        severityType: 'critical',
        detailItem: primaryIndicator || 'Superuser access enabled',
        indicators: translatedIndicators,
      };

    case SecurityCheckCategory.FRIDA_HOOKING:
      return {
        title: 'Memory Tampering Detected',
        categoryName: 'RUNTIME INTEGRITY',
        explanation: 'A dynamic hooking tool (Frida/Xposed) is modifying app memory.',
        quickFix: 'Close tampering tools and restart your device.',
        severityLabel: 'Critical',
        severityType: 'critical',
        detailItem: primaryIndicator || 'Hooking library active',
        indicators: translatedIndicators,
      };

    case SecurityCheckCategory.INTEGRITY: {
      const isOnlyDebuggable =
        rawIndicators.length === 1 && rawIndicators[0] === 'APP_IS_DEBUGGABLE';
      const isAdbInstall =
        rawIndicators.some((i) => i.includes('UNAUTHORIZED_INSTALLER: com.android.shell'));
      const isSignatureMismatch =
        rawIndicators.some((i) => i.startsWith('SIGNATURE_MISMATCH'));

      if (isOnlyDebuggable) {
        return {
          title: 'Debug Build Active',
          categoryName: 'APP INTEGRITY',
          explanation: 'This is a developer debug version, not a production release.',
          quickFix: 'Build in Release mode for production.',
          severityLabel: 'Advisory',
          severityType: 'advisory',
          detailItem: 'Debuggable flag enabled',
          indicators: translatedIndicators,
        };
      }

      if (isAdbInstall && !isSignatureMismatch) {
        return {
          title: 'Installed via USB (ADB)',
          categoryName: 'INSTALLER SOURCE',
          explanation: 'This app was installed using a USB cable instead of Google Play.',
          quickFix: 'Install official release from Google Play Store.',
          severityLabel: 'Advisory',
          severityType: 'advisory',
          detailItem: 'ADB command line install',
          indicators: translatedIndicators,
        };
      }

      if (rawIndicators.some((i) => i.includes('BUNDLE_HASH_MISMATCH') || i.includes('BUNDLE_TAMPERED'))) {
        return {
          title: 'App Code Tampering Detected',
          categoryName: 'APP INTEGRITY',
          explanation: 'The internal application code or assets bundle has been modified or corrupted.',
          quickFix: 'Reinstall the official application from Google Play Store.',
          severityLabel: 'Tampered Build',
          severityType: 'high',
          detailItem: primaryIndicator || 'Modified application bundle',
          indicators: translatedIndicators,
        };
      }

      if (rawIndicators.some((i) => i.includes('REPACKAGED_WITH_DEBUG_KEY'))) {
        return {
          title: 'Unofficial Debug Signature',
          categoryName: 'APP INTEGRITY',
          explanation: 'This application has been repackaged and re-signed using an untrusted developer debug key.',
          quickFix: 'Reinstall the official release build from Google Play Store.',
          severityLabel: 'Repackaged Build',
          severityType: 'high',
          detailItem: primaryIndicator || 'Debug keystore detected',
          indicators: translatedIndicators,
        };
      }

      if (rawIndicators.some((i) => i.includes('UNAUTHORIZED_INSTALLER: null'))) {
        return {
          title: 'Sideloaded APK',
          categoryName: 'INSTALLER SOURCE',
          explanation: 'This app was installed directly from storage rather than Google Play.',
          quickFix: 'Install from the official Google Play Store.',
          severityLabel: 'Warning',
          severityType: 'high',
          detailItem: 'Direct APK installation',
          indicators: translatedIndicators,
        };
      }

      return {
        title: 'App Signature Mismatch',
        categoryName: 'APP INTEGRITY',
        explanation: 'The digital signature does not match the official release version.',
        quickFix: 'Install the official app from Google Play Store.',
        severityLabel: 'Violation',
        severityType: 'high',
        detailItem: primaryIndicator || 'Signature modified',
        indicators: translatedIndicators,
      };
    }

    case SecurityCheckCategory.DEBUGGER:
      return {
        title: 'Debugger Connected',
        categoryName: 'REVERSE ENGINEERING',
        explanation: 'A developer debugger is actively monitoring this application.',
        quickFix: 'Disconnect the debugger and reopen the app.',
        severityLabel: 'High Risk',
        severityType: 'high',
        detailItem: primaryIndicator || 'Process tracer attached',
        indicators: translatedIndicators,
      };

    case SecurityCheckCategory.EMULATOR:
      return {
        title: 'Emulator Detected',
        categoryName: 'ENVIRONMENT',
        explanation: 'Running in a virtual simulator, not physical smartphone hardware.',
        quickFix: 'Open this app on a real smartphone.',
        severityLabel: 'Warning',
        severityType: 'medium',
        detailItem: primaryIndicator || 'Virtual hardware architecture',
        indicators: translatedIndicators,
      };

    case SecurityCheckCategory.DEVELOPER_MODE:
      return {
        title: 'Developer Options Enabled',
        categoryName: 'SETTINGS',
        explanation: 'To protect your financial transactions and sensitive account data, this application cannot run while Developer Options are enabled on your device.',
        quickFix: 'Turn off Developer Options in Settings > System > Developer options, then return to the app.',
        severityLabel: 'Action Required',
        severityType: 'high',
        detailItem: primaryIndicator || 'Developer options active',
        indicators: translatedIndicators,
      };

    case SecurityCheckCategory.USB_DEBUGGING: {
      const isWiredOnly =
        threat.name === 'Wired Connection Restricted' ||
        (rawIndicators.some((i) => i.includes('USB') || i.includes('BATTERY')) &&
          !rawIndicators.some((i) => i.includes('ADB')));
      if (isWiredOnly) {
        return {
          title: 'Wired Connection Restricted',
          categoryName: 'CONNECTION',
          explanation: 'A USB data transfer or peripheral connection is active. Only Charging-only mode is permitted while using this app.',
          quickFix: 'Switch your USB mode to "Charging only / No data transfer" or unplug the USB cable.',
          severityLabel: 'Restricted',
          severityType: 'high',
          detailItem: primaryIndicator || 'USB data mode active',
          indicators: translatedIndicators,
        };
      }
      const isWirelessOnly =
        threat.name === 'Wireless Debugging Enabled' ||
        (rawIndicators.some((i) => i.includes('WIRELESS') || i.includes('WIFI')) &&
          !rawIndicators.some((i) => i.includes('USB_DEBUGGING') || i.includes('USB_STATE') || i.includes('GLOBAL_FLAG')));
      if (isWirelessOnly) {
        return {
          title: 'Wireless Debugging Enabled',
          categoryName: 'SETTINGS',
          explanation: 'Wireless ADB debugging allows remote computer access over Wi-Fi. For your security, this app is restricted while wireless debugging is active.',
          quickFix: 'Turn off Wireless debugging in Settings > Developer options to continue.',
          severityLabel: 'Action Required',
          severityType: 'high',
          detailItem: primaryIndicator || 'Wireless ADB enabled',
          indicators: translatedIndicators,
        };
      }
      return {
        title: 'USB Debugging Enabled',
        categoryName: 'SETTINGS',
        explanation: 'USB Debugging allows external computer access to your device. For your security, this app is restricted while debugging is active.',
        quickFix: 'Turn off USB Debugging in Settings > Developer options to continue.',
        severityLabel: 'Action Required',
        severityType: 'high',
        detailItem: primaryIndicator || 'ADB enabled',
        indicators: translatedIndicators,
      };
    }

    case SecurityCheckCategory.SCREEN_CAPTURE:
      return {
        title: 'Screen Sharing Active',
        categoryName: 'PRIVACY',
        explanation: 'Your screen is currently being recorded or mirrored to another display.',
        quickFix: 'Stop screen recording or display cast.',
        severityLabel: 'Alert',
        severityType: 'high',
        detailItem: primaryIndicator || 'Display capture active',
        indicators: translatedIndicators,
      };

    case SecurityCheckCategory.SSL_PINNING:
      return {
        title: 'Connection Unsafe',
        categoryName: 'NETWORK SECURITY',
        explanation: 'Your network traffic is being intercepted by an unauthorized proxy or server.',
        quickFix: 'Turn off proxy tools, VPNs, or disconnect from untrusted Wi-Fi.',
        severityLabel: 'Critical',
        severityType: 'critical',
        detailItem: primaryIndicator || 'Certificate mismatch / MITM',
        indicators: translatedIndicators,
      };

    case SecurityCheckCategory.VPN_DETECTED: {
      const isBlockedConnection =
        threat.name === 'Secure Connection Blocked' ||
        rawIndicators.some((i) => i.includes('SECURE_CONNECTION_BLOCKED'));
      if (isBlockedConnection) {
        return {
          title: 'Untrusted Network / SSL Error',
          categoryName: 'NETWORK SECURITY',
          explanation: 'This Wi-Fi or network is blocking or intercepting secure HTTPS connections with an untrusted certificate.',
          quickFix: 'Disconnect from this Wi-Fi and switch to mobile data or a trusted network.',
          severityLabel: 'Action Required',
          severityType: 'high',
          detailItem: primaryIndicator || 'Untrusted SSL connection',
          indicators: translatedIndicators,
        };
      }
      const isCaptive =
        threat.name === 'Captive Portal Wi-Fi Active' ||
        rawIndicators.some((i) => i.includes('CAPTIVE_PORTAL_ACTIVE'));
      if (isCaptive) {
        return {
          title: 'Wi-Fi Login Required',
          categoryName: 'NETWORK SECURITY',
          explanation: 'This Wi-Fi network requires portal sign-in or certification before secure internet access is allowed.',
          quickFix: 'Complete the Wi-Fi sign-in in your browser or switch to mobile data.',
          severityLabel: 'Action Required',
          severityType: 'medium',
          detailItem: primaryIndicator || 'Captive Wi-Fi portal',
          indicators: translatedIndicators,
        };
      }
      const isProxy = rawIndicators.some(
        (i) => i.includes('PROXY') || i.startsWith('JVM_') || i.includes('PAC_')
      );
      if (isProxy) {
        return {
          title: 'Network Proxy Active',
          categoryName: 'NETWORK SECURITY',
          explanation: 'An active HTTP proxy is configured on this device intercepting network traffic.',
          quickFix: 'Turn off the proxy in your Wi-Fi settings to protect sensitive data.',
          severityLabel: 'Action Required',
          severityType: 'high',
          detailItem: primaryIndicator || 'HTTP proxy active',
          indicators: translatedIndicators,
        };
      }
      return {
        title: 'VPN Active',
        categoryName: 'NETWORK POLICY',
        explanation: 'An active VPN tunnel or network proxy is routing your app data.',
        quickFix: 'Disconnect your VPN to proceed with sensitive transactions.',
        severityLabel: 'Policy Alert',
        severityType: 'advisory',
        detailItem: primaryIndicator || 'VPN tunnel active',
        indicators: translatedIndicators,
      };
    }

    case SecurityCheckCategory.REMOTE_ACCESS: {
      const isSmsForwarder =
        threat.name.includes('SMS') ||
        threat.details.toLowerCase().includes('forward') ||
        threat.indicators.some((i) => i.includes('smsforward') || i.includes('forwarder') || i.includes('ssj'));

      if (isSmsForwarder) {
        return {
          title: 'SMS / OTP Forwarder Detected',
          categoryName: 'ANTI-FRAUD PROTECTION',
          explanation:
            'An SMS or notification forwarding application was detected on your device. Fraudsters use this to secretly intercept OTPs and bank credentials.',
          quickFix: 'Uninstall any SMS forwarding or notification forwarder apps immediately.',
          severityLabel: 'Critical OTP Theft Risk',
          severityType: 'critical',
          detailItem: primaryIndicator || 'SMS forwarder detected',
          indicators: translatedIndicators,
        };
      }

      return {
        title: 'Screen Sharing Alert',
        categoryName: 'ANTI-FRAUD PROTECTION',
        explanation:
          'A remote desktop tool (AnyDesk, TeamViewer) or active screen sharing is detected. Someone may be trying to view your confidential credentials.',
        quickFix: 'Stop screen sharing and close or uninstall AnyDesk/TeamViewer before proceeding.',
        severityLabel: 'Critical Scam Risk',
        severityType: 'critical',
        detailItem: primaryIndicator || 'Remote access software active',
        indicators: translatedIndicators,
      };
    }

    default:
      return {
        title: threat.name || 'Security Alert',
        categoryName: 'SECURITY',
        explanation: threat.details || 'An unexpected security condition was detected.',
        quickFix: 'Run on an unmodified official device.',
        severityLabel: threat.threatLevel || 'Notice',
        severityType:
          threat.threatLevel === ThreatLevel.CRITICAL
            ? 'critical'
            : threat.threatLevel === ThreatLevel.HIGH
              ? 'high'
              : 'medium',
        detailItem: primaryIndicator,
        indicators: translatedIndicators,
      };
  }
}
