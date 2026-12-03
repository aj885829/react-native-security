import React, { useState, useEffect, useCallback } from 'react';
import {
  StyleSheet,
  Text,
  View,
  ScrollView,
  TouchableOpacity,
  ActivityIndicator,
  StatusBar,
  Platform,
  Alert,
} from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import {
  Security,
  SecurityEvents,
  RootJailbreakResult,
  FridaDetectionResult,
  EmulatorDetectionResult,
  DebuggerDetectionResult,
  UsbDetectionResult,
  TapjackingResult,
  IntegrityCheckResult,
  SslPinningResult,
  ThreatLevel,
  SecurityCheckCategory,
} from 'react-native-security-shield';

interface LogEntry {
  id: string;
  time: string;
  message: string;
  level: 'info' | 'warn' | 'critical' | 'pass';
}

export const RootTestScreen: React.FC = () => {
  const [isScanning, setIsScanning] = useState(false);
  const [lastScanTime, setLastScanTime] = useState<string | null>(null);

  // Diagnostic Results
  const [rootResult, setRootResult] = useState<RootJailbreakResult | null>(null);
  const [fridaResult, setFridaResult] = useState<FridaDetectionResult | null>(null);
  const [emulatorResult, setEmulatorResult] = useState<EmulatorDetectionResult | null>(null);
  const [debuggerResult, setDebuggerResult] = useState<DebuggerDetectionResult | null>(null);
  const [usbResult, setUsbResult] = useState<UsbDetectionResult | null>(null);
  const [tapResult, setTapResult] = useState<TapjackingResult | null>(null);
  const [integrityResult, setIntegrityResult] = useState<IntegrityCheckResult | null>(null);
  const [sslResult, setSslResult] = useState<SslPinningResult | null>(null);
  const [isVerifyingSsl, setIsVerifyingSsl] = useState(false);

  // Policy & Defense States
  const [screenProtectionOn, setScreenProtectionOn] = useState(false);
  const [tapjackingProtectionOn, setTapjackingProtectionOn] = useState(true);
  const [exitOnCritical, setExitOnCritical] = useState(false);
  const [isScreenCaptured, setIsScreenCaptured] = useState(false);
  const [isProductionMode, setIsProductionMode] = useState(false);
  const [isLockdownActive, setIsLockdownActive] = useState(false);
  const [lockdownThreats, setLockdownThreats] = useState<string[]>([]);
  const [logs, setLogs] = useState<LogEntry[]>([]);

  const addLog = useCallback((message: string, level: LogEntry['level'] = 'info') => {
    const now = new Date();
    const timeStr = `${now.getHours().toString().padStart(2, '0')}:${now.getMinutes().toString().padStart(2, '0')}:${now.getSeconds().toString().padStart(2, '0')}`;
    setLogs((prev) => [
      {
        id: `${Date.now()}_${Math.random()}`,
        time: timeStr,
        message,
        level,
      },
      ...prev.slice(0, 49),
    ]);
  }, []);

  const runAllChecks = useCallback(async () => {
    setIsScanning(true);
    addLog('[AUDIT] Security inspection initiated.', 'info');

    try {
      // 1. Root / Jailbreak Check
      const root = await Security.checkRootOrJailbreak();
      setRootResult(root);
      if (root.isRootedOrJailbroken) {
        addLog(
          `[CRITICAL] Privilege escalation detected: ${root.indicators.join(', ')}`,
          'critical'
        );
      } else {
        addLog('[PASS] System integrity check passed (Unrooted).', 'pass');
      }

      // 2. Frida & Memory Hooking Check
      const frida = await Security.checkFrida();
      setFridaResult(frida);
      if (frida.isFridaDetected) {
        addLog(
          `[CRITICAL] Dynamic instrumentation (Frida) detected: ${frida.indicators.join(', ')}`,
          'critical'
        );
      }

      // 3. Virtualization & Emulator Check
      const emu = await Security.checkEmulator();
      setEmulatorResult(emu);
      if (emu.isEmulator) {
        addLog(
          `[WARN] Virtualized environment detected (Confidence: ${(emu.confidenceScore * 100).toFixed(0)}%)`,
          'warn'
        );
      }

      // 4. Debugger & Reverse Engineering Check
      const debug = await Security.checkDebugger();
      setDebuggerResult(debug);
      if (debug.isDebuggerAttached) {
        addLog(`[WARN] Active debugger / tracer attached: ${debug.indicators.join(', ')}`, 'warn');
      }

      // 5. App Tamper & Certificate Integrity Check
      const integrity = await Security.checkIntegrity();
      setIntegrityResult(integrity);
      if (!integrity.isValid) {
        addLog(`[AUDIT] Integrity audit: ${integrity.violations.join(', ')}`, 'info');
      }

      // 6. USB & Tapjacking Check (Android)
      if (Platform.OS === 'android') {
        const usb = await Security.checkUsbDebugging();
        setUsbResult(usb);
        if (usb.isUsbDebuggingEnabled) {
          addLog('[INFO] USB debugging (ADB) active on device.', 'warn');
        }

        const tap = await Security.checkTapjacking();
        setTapResult(tap);
        if (tap.hasOverlayDetected) {
          addLog(`[WARN] Window overlay detected (Tapjacking risk): ${tap.indicators.join(', ')}`, 'warn');
        }
      }

      // 7. SSL Pinning Validation
      try {
        const ssl = await Security.checkSslPinning('google.com', [
          'qucbYX8NMZNxtHka0AFzEy2wb1l/RcPHLxKAaklEcjc=',
          'vh78KSg1Ry4NaqGDV10w/cTb9VH3BQUZoCWNa93W/EY=',
          '+wpQaMYwaT0eM1pIx9ILM4QBKxPd0PxewoyhGsfrq6s=',
          'bdouggzEk3O21WBi61OTd1tj2wtxNIm60rW1CoqTGUA=',
          'mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c=',
          'K87oWBWM9UZfyddvDfoxL+8lpNyoUB2ptGtn0fv6G2Q=',
        ]);
        setSslResult(ssl);
        if (ssl.isPinValid) {
          addLog('[PASS] SSL certificate pinning verified (google.com).', 'pass');
        } else if (ssl.indicators.length > 0) {
          addLog(`[WARN] SSL pin check: ${ssl.indicators.join(', ')}`, 'warn');
        }
      } catch (sslErr) {
        addLog(`[WARN] SSL validation error: ${sslErr instanceof Error ? sslErr.message : String(sslErr)}`, 'warn');
      }

      // 8. Remote Access & Screen Sharing Check
      const remote = await Security.checkRemoteAccess();
      if (remote.isRemoteAccessDetected) {
        addLog(`[CRITICAL] Remote desktop / screen-sharing tool active: ${remote.indicators.join(', ')}`, 'critical');
      } else {
        addLog('[PASS] Remote access check passed (No remote tools).', 'pass');
      }

      // Policy Evaluation: Exit on Critical / High-Security Enforcement
      if (exitOnCritical || isProductionMode) {
        const detectedThreats: string[] = [];
        if (root.isRootedOrJailbroken) {
          detectedThreats.push(`Privilege Escalation (${root.indicators.join(', ')})`);
        }
        if (frida.isFridaDetected) {
          detectedThreats.push(`Dynamic Instrumentation (${frida.indicators.join(', ')})`);
        }
        if (debug.isDebuggerAttached) {
          detectedThreats.push(`Tracer / Debugger (${debug.indicators.join(', ')})`);
        }
        if (
          integrity &&
          !integrity.isValid &&
          integrity.violations.some((v) => v.includes('MISMATCH') || v.includes('UNAUTHORIZED'))
        ) {
          detectedThreats.push(`Application Tampering (${integrity.violations.join(', ')})`);
        }
        if (detectedThreats.length > 0) {
          setLockdownThreats(detectedThreats);
          setIsLockdownActive(true);
          addLog('[ENFORCEMENT] Critical threat detected; execution suspended.', 'critical');
        }
      }

      setLastScanTime(new Date().toLocaleTimeString());
      addLog('[INFO] Security inspection completed.', 'info');
    } catch (err: any) {
      addLog(`[WARN] Scan execution error: ${err?.message || err}`, 'warn');
    } finally {
      setIsScanning(false);
    }
  }, [addLog, exitOnCritical, isProductionMode]);

  useEffect(() => {
    runAllChecks();

    const threatSub = Security.addThreatListener((threat) => {
      addLog(
        `[THREAT_EVENT] ${threat.name} (${threat.threatLevel}): ${threat.indicators.join(', ')}`,
        threat.threatLevel === ThreatLevel.CRITICAL ? 'critical' : 'warn'
      );
    });

    const screenSub = Security.addScreenCaptureListener((isCaptured) => {
      setIsScreenCaptured(isCaptured);
      addLog(
        isCaptured
          ? '[ALERT] Display capture / screen recording started.'
          : '[INFO] Display capture / screen recording ended.',
        isCaptured ? 'warn' : 'info'
      );
    });

    const screenshotSub = Security.addScreenshotListener(() => {
      addLog('[ALERT] Screenshot attempt blocked by policy.', 'critical');
      Alert.alert('Security Policy', 'Screenshots are prohibited by security policy.');
    });

    Security.setScreenProtection(false).then((success) => {
      if (success) {
        setScreenProtectionOn(false);
      }
    });

    return () => {
      threatSub.remove();
      screenSub.remove();
      screenshotSub.remove();
    };
  }, [runAllChecks, addLog]);

  const toggleScreenProtection = async () => {
    const nextState = !screenProtectionOn;
    const success = await Security.setScreenProtection(nextState);
    if (success) {
      setScreenProtectionOn(nextState);
      addLog(
        `[POLICY] Screen capture mask ${nextState ? 'ACTIVATED' : 'DEACTIVATED'}.`,
        nextState ? 'pass' : 'info'
      );
    } else {
      Alert.alert('Notice', 'Unable to toggle screen protection.');
    }
  };

  const toggleTapjacking = async () => {
    const nextState = !tapjackingProtectionOn;
    const success = await Security.enableTapjackingProtection(nextState);
    if (success) {
      setTapjackingProtectionOn(nextState);
      addLog(
        `[POLICY] Touch filter defense ${nextState ? 'ACTIVATED' : 'DEACTIVATED'}.`,
        nextState ? 'pass' : 'warn'
      );
    } else {
      Alert.alert('Notice', 'Unable to toggle tapjacking protection.');
    }
  };

  const toggleExitOnCritical = () => {
    const next = !exitOnCritical;
    setExitOnCritical(next);
    Security.setExitOnCritical(next);
    addLog(
      `[POLICY] Exit on Critical policy set to ${next ? 'ARMED' : 'DISARMED'}.`,
      next ? 'critical' : 'info'
    );
    if (next) {
      runAllChecks();
    }
  };

  const toggleProductionMode = async () => {
    const nextState = !isProductionMode;
    setIsProductionMode(nextState);
    if (nextState) {
      addLog('[POLICY] OWASP MASVS L2 enforcement mode ACTIVATED.', 'critical');
      await Security.setScreenProtection(true);
      setScreenProtectionOn(true);
      await Security.enableTapjackingProtection(true);
      setTapjackingProtectionOn(true);
      Security.startPeriodicChecks(15000);
      runAllChecks();
    } else {
      addLog('[POLICY] Switched to Diagnostic Audit mode.', 'info');
      await Security.setScreenProtection(false);
      setScreenProtectionOn(false);
      setIsLockdownActive(false);
    }
  };

  const dismissLockdown = async () => {
    setIsLockdownActive(false);
    setIsProductionMode(false);
    setExitOnCritical(false);
    Security.setExitOnCritical(false);
    await Security.setScreenProtection(false);
    setScreenProtectionOn(false);
    addLog('[POLICY] Lockdown cleared. Returned to Diagnostic Audit mode.', 'info');
  };

  const testSslPinning = useCallback(
    async (testInvalid: boolean = false) => {
      setIsVerifyingSsl(true);
      addLog(
        `[NETWORK] ${testInvalid
          ? 'Simulating MITM attack (invalid pin)...'
          : 'Verifying SSL pinning against google.com...'
        }`,
        testInvalid ? 'warn' : 'info'
      );
      try {
        const pins = testInvalid
          ? ['AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=']
          : [
            'qucbYX8NMZNxtHka0AFzEy2wb1l/RcPHLxKAaklEcjc=',
            'vh78KSg1Ry4NaqGDV10w/cTb9VH3BQUZoCWNa93W/EY=',
            '+wpQaMYwaT0eM1pIx9ILM4QBKxPd0PxewoyhGsfrq6s=',
            'bdouggzEk3O21WBi61OTd1tj2wtxNIm60rW1CoqTGUA=',
            'mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c=',
            'K87oWBWM9UZfyddvDfoxL+8lpNyoUB2ptGtn0fv6G2Q=',
          ];

        const res = await Security.checkSslPinning('google.com', pins);
        console.log('[SSL_PINS_RECEIVED]', JSON.stringify(res.serverPins));
        setSslResult(res);

        if (res.serverPins && res.serverPins.length > 0) {
          addLog(`[SERVER_PINS] ${res.serverPins.join(' | ')}`, 'info');
        }

        if (res.isPinValid) {
          addLog(
            `[PASS] SSL Pin verified for google.com (Matched: ${res.matchedPin?.substring(0, 16)}...)`,
            'pass'
          );
        } else {
          addLog(`[CRITICAL] SSL Pin mismatch: ${res.indicators.join(', ')}`, 'critical');
          // Trigger AppGuard Action Sheet for the threat
          SecurityEvents.emitThreat({
            id: `ssl_mitm_${Date.now()}`,
            category: SecurityCheckCategory.SSL_PINNING,
            name: 'SSL Pinning Verification Failed',
            threatLevel: ThreatLevel.CRITICAL,
            details: 'TLS certificate mismatch on google.com. Man-in-the-Middle proxy detected.',
            indicators: res.indicators,
            timestamp: Date.now(),
          });
        }
      } catch (err) {
        addLog(`[ERROR] SSL verification error: ${err}`, 'critical');
      } finally {
        setIsVerifyingSsl(false);
      }
    },
    [addLog]
  );

  const getDevicePlatformString = () => {
    if (Platform.OS === 'android') {
      const constants = Platform.constants as any;
      const release = constants?.Release ? `Android ${constants.Release}` : 'Android';
      const api = Platform.Version ? `API ${Platform.Version}` : '';
      const model = constants?.Model ? constants.Model : '';
      return [release, api ? `(${api})` : '', model ? `• ${model}` : ''].filter(Boolean).join(' ');
    } else if (Platform.OS === 'ios') {
      return `iOS ${Platform.Version}`;
    }
    return `${Platform.OS} ${Platform.Version}`;
  };

  const isDeviceRooted = rootResult?.isRootedOrJailbroken ?? false;

  return (
    <SafeAreaView style={styles.container}>
      <StatusBar barStyle="light-content" backgroundColor="#0F172A" />
      <ScrollView contentContainerStyle={styles.scrollContent}>
        {/* Header */}
        <View style={styles.header}>
          <Text style={styles.headerSubtitle}>ENTERPRISE SECURITY ASSESSMENT</Text>
          <Text style={styles.headerTitle}>Threat & Vulnerability Suite</Text>
          <Text style={styles.deviceMeta}>
            Host: {getDevicePlatformString()} | Last Scan: {lastScanTime || 'Pending'}
          </Text>

          {/* Mode Selector */}
          <View style={styles.modeSelectorBar}>
            <TouchableOpacity
              style={[
                styles.modeButton,
                !isProductionMode ? styles.modeButtonActiveAudit : null,
              ]}
              onPress={() => isProductionMode && toggleProductionMode()}
            >
              <Text
                style={[
                  styles.modeButtonText,
                  !isProductionMode ? styles.modeButtonTextActive : null,
                ]}
              >
                Diagnostic Audit
              </Text>
            </TouchableOpacity>

            <TouchableOpacity
              style={[
                styles.modeButton,
                isProductionMode ? styles.modeButtonActiveProd : null,
              ]}
              onPress={() => !isProductionMode && toggleProductionMode()}
            >
              <Text
                style={[
                  styles.modeButtonText,
                  isProductionMode ? styles.modeButtonTextActiveProd : null,
                ]}
              >
                Enforcement Mode (L2)
              </Text>
            </TouchableOpacity>
          </View>
        </View>

        {/* Primary Status Card */}
        <View
          style={[
            styles.statusBanner,
            isDeviceRooted ? styles.bannerRooted : styles.bannerClean,
          ]}
        >
          <View
            style={[
              styles.statusAccentLine,
              isDeviceRooted ? styles.accentLineDanger : styles.accentLineSuccess,
            ]}
          />
          <View style={styles.bannerTextContainer}>
            <View style={styles.bannerHeaderRow}>
              <Text style={styles.bannerHeading}>
                {isDeviceRooted ? 'DEVICE INTEGRITY: COMPROMISED' : 'DEVICE INTEGRITY: SECURE'}
              </Text>
              <View
                style={[
                  styles.badge,
                  isDeviceRooted ? styles.badgeDanger : styles.badgeSuccess,
                ]}
              >
                <Text style={styles.badgeText}>
                  {isDeviceRooted ? 'UNTRUSTED' : 'VERIFIED'}
                </Text>
              </View>
            </View>
            <Text style={styles.bannerDescription}>
              {isDeviceRooted
                ? 'Privilege escalation binaries, superuser access, Magisk mounts, or test-keys identified.'
                : 'No root binaries, SU paths, or known privilege escalation artifacts detected.'}
            </Text>
          </View>
        </View>

        {/* Screen Capture Alert */}
        {isScreenCaptured && (
          <View style={styles.recordingAlert}>
            <Text style={styles.recordingAlertText}>
              ALERT: Active display capture or mirroring in progress.
            </Text>
          </View>
        )}

        {/* Diagnostic Actions */}
        <View style={styles.actionRow}>
          <TouchableOpacity
            style={[styles.primaryButton, isScanning && styles.buttonDisabled]}
            onPress={runAllChecks}
            disabled={isScanning}
          >
            {isScanning ? (
              <ActivityIndicator color="#FFFFFF" size="small" />
            ) : (
              <Text style={styles.buttonText}>Run Diagnostics</Text>
            )}
          </TouchableOpacity>

          <TouchableOpacity
            style={[
              styles.secondaryButton,
              screenProtectionOn && styles.secondaryButtonActive,
            ]}
            onPress={toggleScreenProtection}
          >
            <Text
              style={[
                styles.secondaryButtonText,
                screenProtectionOn && styles.secondaryButtonTextActive,
              ]}
            >
              {screenProtectionOn ? 'Screen Mask: ACTIVE' : 'Screen Mask: INACTIVE'}
            </Text>
          </TouchableOpacity>
        </View>

        {/* Policy Enforcement Card */}
        <View style={styles.policyCard}>
          <View style={styles.policyCardHeader}>
            <View style={styles.policyCardTextCol}>
              <View style={styles.policyTitleRow}>
                <Text style={styles.policyCardTitle}>Exit on Critical Threat</Text>
                <View
                  style={[
                    styles.badge,
                    exitOnCritical ? styles.badgeDanger : styles.badgeSecondary,
                  ]}
                >
                  <Text style={styles.badgeText}>
                    {exitOnCritical ? 'ARMED' : 'DISABLED'}
                  </Text>
                </View>
              </View>
              <Text style={styles.policyCardSubtext}>
                Enforces immediate process termination (native exitProcess) upon detection of Root, Frida, or Tampering.
              </Text>
            </View>
            <TouchableOpacity
              style={[
                styles.policyToggleBtn,
                exitOnCritical ? styles.policyToggleBtnActive : null,
              ]}
              onPress={toggleExitOnCritical}
            >
              <Text
                style={[
                  styles.policyToggleBtnText,
                  exitOnCritical ? styles.policyToggleBtnTextActive : null,
                ]}
              >
                {exitOnCritical ? 'ARMED' : 'DISARMED'}
              </Text>
            </TouchableOpacity>
          </View>
        </View>

        {/* Section 1: Root / Privilege Escalation */}
        <View style={styles.section}>
          <Text style={styles.sectionTitle}>System Integrity & Privilege Escalation</Text>
          {rootResult ? (
            <View style={styles.card}>
              <View style={styles.cardHeader}>
                <Text style={styles.cardLabel}>Superuser & Binary Inspection</Text>
                <View
                  style={[
                    styles.badge,
                    isDeviceRooted ? styles.badgeDanger : styles.badgeSuccess,
                  ]}
                >
                  <Text style={styles.badgeText}>
                    {isDeviceRooted ? 'FAIL' : 'PASS'}
                  </Text>
                </View>
              </View>

              {rootResult.indicators.length > 0 ? (
                <View style={styles.indicatorList}>
                  <Text style={styles.indicatorTitle}>Triggered Heuristics:</Text>
                  {rootResult.indicators.map((ind, i) => (
                    <Text key={i} style={styles.indicatorItem}>
                      • {ind}
                    </Text>
                  ))}
                </View>
              ) : (
                <Text style={styles.cardEmptyText}>
                  All system binary paths, mounts, and properties validated.
                </Text>
              )}
            </View>
          ) : (
            <ActivityIndicator color="#38BDF8" style={styles.loader} />
          )}
        </View>

        {/* Section 2: Dynamic Instrumentation & Memory */}
        <View style={styles.section}>
          <Text style={styles.sectionTitle}>Runtime Instrumentation & Memory Integrity</Text>

          {/* Frida */}
          <View style={styles.card}>
            <View style={styles.cardHeader}>
              <Text style={styles.cardLabel}>Dynamic Memory Hooking (Frida / Xposed)</Text>
              <View
                style={[
                  styles.badge,
                  fridaResult?.isFridaDetected ? styles.badgeDanger : styles.badgeSuccess,
                ]}
              >
                <Text style={styles.badgeText}>
                  {fridaResult?.isFridaDetected ? 'DETECTED' : 'CLEAN'}
                </Text>
              </View>
            </View>
            {fridaResult?.indicators && fridaResult.indicators.length > 0 ? (
              <View style={styles.indicatorList}>
                {fridaResult.indicators.map((ind, i) => (
                  <Text key={i} style={styles.indicatorItem}>
                    • {ind}
                  </Text>
                ))}
              </View>
            ) : (
              <Text style={styles.cardEmptyText}>
                Memory maps, worker threads, and communication ports clean.
              </Text>
            )}
          </View>

          {/* Debugger */}
          <View style={styles.card}>
            <View style={styles.cardHeader}>
              <Text style={styles.cardLabel}>Debugger Attachment & TracerPid</Text>
              <View
                style={[
                  styles.badge,
                  debuggerResult?.isDebuggerAttached ? styles.badgeWarning : styles.badgeSuccess,
                ]}
              >
                <Text style={styles.badgeText}>
                  {debuggerResult?.isDebuggerAttached ? 'ATTACHED' : 'DETACHED'}
                </Text>
              </View>
            </View>
            <Text style={styles.cardSubtext}>
              Process status inspection (/proc/self/status TracerPid, JDWP, Mach exception ports).
            </Text>
            {debuggerResult?.indicators && debuggerResult.indicators.length > 0 && (
              <View style={styles.indicatorList}>
                {debuggerResult.indicators.map((ind, i) => (
                  <Text key={i} style={styles.indicatorItem}>
                    • {ind}
                  </Text>
                ))}
              </View>
            )}
          </View>
        </View>

        {/* Section 3: App Integrity & Code Signing */}
        <View style={styles.section}>
          <Text style={styles.sectionTitle}>Package Integrity & Code Signing</Text>
          {integrityResult && (
            <View style={styles.card}>
              <View style={styles.cardHeader}>
                <Text style={styles.cardLabel}>Signature & Installer Origin</Text>
                <View
                  style={[
                    styles.badge,
                    integrityResult.violations.some((v) => v.includes('MISMATCH') || v.includes('UNAUTHORIZED'))
                      ? styles.badgeDanger
                      : integrityResult.violations.includes('APP_IS_DEBUGGABLE')
                        ? styles.badgeWarning
                        : styles.badgeSuccess,
                  ]}
                >
                  <Text style={styles.badgeText}>
                    {integrityResult.violations.some((v) => v.includes('MISMATCH') || v.includes('UNAUTHORIZED'))
                      ? 'TAMPERED'
                      : integrityResult.violations.includes('APP_IS_DEBUGGABLE')
                        ? 'DEVELOPMENT BUILD'
                        : 'VALIDATED'}
                  </Text>
                </View>
              </View>
              <Text style={styles.cardSubtext}>
                Cert SHA-256: {integrityResult.signatureHash ? `${integrityResult.signatureHash.substring(0, 24)}...` : 'N/A'}
              </Text>
              <Text style={styles.cardSubtext}>
                Source: {integrityResult.installerPackage || 'Direct Install (ADB / Sideload)'}
              </Text>
              {integrityResult.violations.length > 0 && (
                <View style={styles.indicatorList}>
                  {integrityResult.violations.map((v, i) => (
                    <Text key={i} style={styles.indicatorItem}>
                      • {v}
                    </Text>
                  ))}
                </View>
              )}
            </View>
          )}
        </View>

        {/* Section 4: Interaction & Display Security */}
        <View style={styles.section}>
          <Text style={styles.sectionTitle}>Interaction & Display Security</Text>
          {Platform.OS === 'android' && (
            <View style={styles.card}>
              <View style={styles.cardHeader}>
                <Text style={styles.cardLabel}>Touch Obscuration Filter (Tapjacking)</Text>
                <View
                  style={[
                    styles.badge,
                    tapResult?.hasOverlayDetected
                      ? styles.badgeWarning
                      : tapjackingProtectionOn
                        ? styles.badgeSuccess
                        : styles.badgeWarning,
                  ]}
                >
                  <Text style={styles.badgeText}>
                    {tapResult?.hasOverlayDetected
                      ? 'OVERLAY DETECTED'
                      : tapjackingProtectionOn
                        ? 'PROTECTED'
                        : 'UNPROTECTED'}
                  </Text>
                </View>
              </View>
              <Text style={styles.cardSubtext}>
                View-level filterTouchesWhenObscured dropping obscured touch input.
              </Text>
              <TouchableOpacity
                style={[
                  styles.miniButton,
                  tapjackingProtectionOn ? styles.miniButtonActive : null,
                ]}
                onPress={toggleTapjacking}
              >
                <Text
                  style={[
                    styles.miniButtonText,
                    tapjackingProtectionOn ? styles.miniButtonTextActive : null,
                  ]}
                >
                  {tapjackingProtectionOn ? 'Touch Filter: ENABLED' : 'Touch Filter: DISABLED'}
                </Text>
              </TouchableOpacity>
              {tapResult?.indicators && tapResult.indicators.length > 0 && (
                <View style={styles.indicatorList}>
                  {tapResult.indicators.map((ind, i) => (
                    <Text key={i} style={styles.indicatorItem}>
                      • {ind}
                    </Text>
                  ))}
                </View>
              )}
            </View>
          )}

          {/* Virtualization / Emulator */}
          <View style={styles.card}>
            <View style={styles.cardHeader}>
              <Text style={styles.cardLabel}>Hardware Virtualization (Emulator)</Text>
              <View
                style={[
                  styles.badge,
                  emulatorResult?.isEmulator ? styles.badgeWarning : styles.badgeSuccess,
                ]}
              >
                <Text style={styles.badgeText}>
                  {emulatorResult?.isEmulator ? 'VIRTUAL MACHINE' : 'PHYSICAL HARDWARE'}
                </Text>
              </View>
            </View>
            {emulatorResult && (
              <Text style={styles.cardSubtext}>
                Confidence Score: {(emulatorResult.confidenceScore * 100).toFixed(0)}%
              </Text>
            )}
            {emulatorResult?.indicators && emulatorResult.indicators.length > 0 && (
              <View style={styles.indicatorList}>
                {emulatorResult.indicators.map((ind, i) => (
                  <Text key={i} style={styles.indicatorItem}>
                    • {ind}
                  </Text>
                ))}
              </View>
            )}
          </View>

          {/* USB Debugging (Android) */}
          {Platform.OS === 'android' && usbResult && (
            <View style={styles.card}>
              <View style={styles.cardHeader}>
                <Text style={styles.cardLabel}>USB Debugging (ADB Bridge)</Text>
                <View
                  style={[
                    styles.badge,
                    usbResult.isUsbDebuggingEnabled ? styles.badgeWarning : styles.badgeSuccess,
                  ]}
                >
                  <Text style={styles.badgeText}>
                    {usbResult.isUsbDebuggingEnabled ? 'ACTIVE' : 'INACTIVE'}
                  </Text>
                </View>
              </View>
              <Text style={styles.cardSubtext}>
                Developer Options: {usbResult.isDeveloperOptionsEnabled ? 'Enabled' : 'Disabled'} | Cable: {usbResult.isUsbConnected ? 'Connected' : 'Disconnected'}
              </Text>
            </View>
          )}
        </View>

        {/* Section 5: Network & Transport Layer Security */}
        <View style={styles.section}>
          <Text style={styles.sectionTitle}>Transport Layer & SSL Pinning</Text>
          <View style={styles.card}>
            <View style={styles.cardHeader}>
              <Text style={styles.cardLabel}>Public Key Pinning (SPKI SHA-256)</Text>
              <View
                style={[
                  styles.badge,
                  isVerifyingSsl
                    ? styles.badgeWarning
                    : sslResult?.isPinValid
                      ? styles.badgeSuccess
                      : sslResult?.indicators && sslResult.indicators.length > 0
                        ? styles.badgeDanger
                        : styles.badgeSecondary,
                ]}
              >
                {isVerifyingSsl ? (
                  <ActivityIndicator size="small" color="#F59E0B" />
                ) : (
                  <Text style={styles.badgeText}>
                    {sslResult?.isPinValid
                      ? 'PIN VERIFIED'
                      : sslResult?.indicators && sslResult.indicators.length > 0
                        ? 'MITM DETECTED'
                        : 'READY TO TEST'}
                  </Text>
                )}
              </View>
            </View>

            <Text style={styles.cardSubtext}>
              Host: google.com:443 | TLS 1.3 SPKI Validation
            </Text>
            {sslResult?.matchedPin ? (
              <Text style={styles.cardSubtext}>
                Matched: {sslResult.matchedPin.substring(0, 32)}...
              </Text>
            ) : null}
            {sslResult?.serverPins && sslResult.serverPins.length > 0 && !sslResult.isPinValid ? (
              <Text style={styles.cardSubtext}>
                Server SPKI: {sslResult.serverPins[0].substring(0, 32)}...
              </Text>
            ) : null}

            {sslResult?.indicators && sslResult.indicators.length > 0 && (
              <View style={styles.indicatorList}>
                {sslResult.indicators.map((ind, i) => (
                  <Text key={i} style={styles.indicatorItem}>
                    • {ind}
                  </Text>
                ))}
              </View>
            )}

            <View style={styles.sslButtonGroup}>
              <TouchableOpacity
                style={styles.sslVerifyBtn}
                onPress={() => testSslPinning(false)}
                disabled={isVerifyingSsl}
              >
                <Text style={styles.sslVerifyBtnText}>Verify Live Pin</Text>
              </TouchableOpacity>

              <TouchableOpacity
                style={styles.sslMitmBtn}
                onPress={() => testSslPinning(true)}
                disabled={isVerifyingSsl}
              >
                <Text style={styles.sslMitmBtnText}>Simulate MITM Attack</Text>
              </TouchableOpacity>
            </View>
          </View>
        </View>

        {/* Section 5: Real-Time Audit Log */}
        <View style={styles.section}>
          <Text style={styles.sectionTitle}>System Security Audit Log</Text>
          <View style={styles.logConsole}>
            {logs.length === 0 ? (
              <Text style={styles.emptyLogText}>Audit log initialized; awaiting telemetry.</Text>
            ) : (
              logs.map((log) => (
                <View key={log.id} style={styles.logRow}>
                  <Text style={styles.logTime}>[{log.time}]</Text>
                  <Text
                    style={[
                      styles.logMessage,
                      log.level === 'critical' && styles.logCritical,
                      log.level === 'warn' && styles.logWarn,
                      log.level === 'pass' && styles.logPass,
                    ]}
                  >
                    {log.message}
                  </Text>
                </View>
              ))
            )}
          </View>
        </View>
      </ScrollView>
    </SafeAreaView>
  );
};

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: '#0A0F1D',
  },
  scrollContent: {
    padding: 16,
    paddingBottom: 40,
  },
  header: {
    marginBottom: 20,
    marginTop: 6,
  },
  headerSubtitle: {
    color: '#0284C7',
    fontSize: 11,
    fontWeight: '800',
    letterSpacing: 1.5,
    marginBottom: 4,
  },
  headerTitle: {
    color: '#F1F5F9',
    fontSize: 24,
    fontWeight: '800',
    letterSpacing: -0.3,
  },
  deviceMeta: {
    color: '#64748B',
    fontSize: 12,
    marginTop: 4,
    fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace',
  },
  modeSelectorBar: {
    flexDirection: 'row',
    backgroundColor: '#111827',
    borderRadius: 8,
    padding: 3,
    marginTop: 14,
    borderWidth: 1,
    borderColor: '#1E293B',
  },
  modeButton: {
    flex: 1,
    paddingVertical: 9,
    alignItems: 'center',
    borderRadius: 6,
  },
  modeButtonActiveAudit: {
    backgroundColor: '#0369A1',
  },
  modeButtonActiveProd: {
    backgroundColor: '#B91C1C',
  },
  modeButtonText: {
    color: '#64748B',
    fontSize: 12,
    fontWeight: '700',
  },
  modeButtonTextActive: {
    color: '#FFFFFF',
    fontWeight: '800',
  },
  modeButtonTextActiveProd: {
    color: '#FFFFFF',
    fontWeight: '800',
  },
  statusBanner: {
    flexDirection: 'row',
    borderRadius: 8,
    padding: 14,
    marginBottom: 16,
    borderWidth: 1,
    backgroundColor: '#0F172A',
  },
  statusAccentLine: {
    width: 4,
    borderRadius: 2,
    marginRight: 12,
  },
  accentLineDanger: {
    backgroundColor: '#EF4444',
  },
  accentLineSuccess: {
    backgroundColor: '#10B981',
  },
  bannerRooted: {
    borderColor: 'rgba(239, 68, 68, 0.4)',
    backgroundColor: 'rgba(239, 68, 68, 0.08)',
  },
  bannerClean: {
    borderColor: 'rgba(16, 185, 129, 0.3)',
    backgroundColor: 'rgba(16, 185, 129, 0.06)',
  },
  bannerTextContainer: {
    flex: 1,
  },
  bannerHeaderRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginBottom: 4,
  },
  bannerHeading: {
    color: '#F8FAFC',
    fontSize: 13,
    fontWeight: '800',
    letterSpacing: 0.5,
  },
  bannerDescription: {
    color: '#94A3B8',
    fontSize: 12,
    lineHeight: 17,
  },
  recordingAlert: {
    backgroundColor: 'rgba(244, 63, 94, 0.15)',
    borderColor: '#F43F5E',
    borderWidth: 1,
    padding: 10,
    borderRadius: 6,
    marginBottom: 14,
  },
  recordingAlertText: {
    color: '#FDA4AF',
    fontWeight: '700',
    fontSize: 12,
    textAlign: 'center',
    fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace',
  },
  actionRow: {
    flexDirection: 'row',
    gap: 10,
    marginBottom: 20,
  },
  primaryButton: {
    flex: 2,
    backgroundColor: '#0284C7',
    paddingVertical: 12,
    borderRadius: 8,
    alignItems: 'center',
    justifyContent: 'center',
  },
  secondaryButton: {
    flex: 1.6,
    backgroundColor: '#1E293B',
    borderColor: '#334155',
    borderWidth: 1,
    paddingVertical: 12,
    borderRadius: 8,
    alignItems: 'center',
    justifyContent: 'center',
  },
  secondaryButtonActive: {
    backgroundColor: 'rgba(16, 185, 129, 0.15)',
    borderColor: '#10B981',
  },
  buttonDisabled: {
    opacity: 0.6,
  },
  buttonText: {
    color: '#FFFFFF',
    fontWeight: '700',
    fontSize: 13,
  },
  secondaryButtonText: {
    color: '#94A3B8',
    fontWeight: '700',
    fontSize: 12,
  },
  secondaryButtonTextActive: {
    color: '#34D399',
  },
  policyCard: {
    backgroundColor: '#111827',
    borderRadius: 8,
    padding: 14,
    marginBottom: 20,
    borderWidth: 1,
    borderColor: '#1E293B',
  },
  policyCardHeader: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 12,
  },
  policyCardTextCol: {
    flex: 1,
  },
  policyTitleRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
    marginBottom: 4,
  },
  policyCardTitle: {
    color: '#F8FAFC',
    fontSize: 13,
    fontWeight: '700',
  },
  policyCardSubtext: {
    color: '#64748B',
    fontSize: 11,
    lineHeight: 15,
  },
  policyToggleBtn: {
    backgroundColor: '#1E293B',
    borderColor: '#334155',
    borderWidth: 1,
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderRadius: 6,
    alignItems: 'center',
    justifyContent: 'center',
  },
  policyToggleBtnActive: {
    backgroundColor: 'rgba(239, 68, 68, 0.15)',
    borderColor: '#EF4444',
  },
  policyToggleBtnText: {
    color: '#64748B',
    fontSize: 11,
    fontWeight: '800',
    letterSpacing: 0.5,
  },
  policyToggleBtnTextActive: {
    color: '#EF4444',
  },
  section: {
    marginBottom: 20,
  },
  sectionTitle: {
    color: '#64748B',
    fontSize: 11,
    fontWeight: '800',
    textTransform: 'uppercase',
    letterSpacing: 1.0,
    marginBottom: 8,
  },
  card: {
    backgroundColor: '#111827',
    borderRadius: 8,
    padding: 14,
    marginBottom: 10,
    borderWidth: 1,
    borderColor: '#1E293B',
  },
  cardHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  cardLabel: {
    color: '#F8FAFC',
    fontSize: 14,
    fontWeight: '700',
  },
  cardSubtext: {
    color: '#64748B',
    fontSize: 11,
    marginTop: 5,
    fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace',
  },
  cardEmptyText: {
    color: '#475569',
    fontSize: 12,
    marginTop: 6,
  },
  badge: {
    paddingHorizontal: 7,
    paddingVertical: 3,
    borderRadius: 4,
  },
  badgeSuccess: {
    backgroundColor: 'rgba(16, 185, 129, 0.15)',
  },
  badgeDanger: {
    backgroundColor: 'rgba(239, 68, 68, 0.15)',
  },
  badgeWarning: {
    backgroundColor: 'rgba(245, 158, 11, 0.15)',
  },
  badgeSecondary: {
    backgroundColor: 'rgba(71, 85, 105, 0.25)',
  },
  badgeText: {
    fontSize: 10,
    fontWeight: '800',
    color: '#FFFFFF',
    letterSpacing: 0.5,
  },
  indicatorList: {
    marginTop: 10,
    paddingTop: 8,
    borderTopWidth: 1,
    borderTopColor: '#1E293B',
  },
  indicatorTitle: {
    color: '#F87171',
    fontSize: 11,
    fontWeight: '700',
    marginBottom: 4,
  },
  indicatorItem: {
    color: '#FCA5A5',
    fontSize: 11,
    fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace',
    marginVertical: 1,
  },
  logConsole: {
    backgroundColor: '#030712',
    borderRadius: 6,
    padding: 12,
    borderWidth: 1,
    borderColor: '#1E293B',
    minHeight: 120,
    maxHeight: 220,
  },
  emptyLogText: {
    color: '#475569',
    fontSize: 11,
    fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace',
  },
  logRow: {
    flexDirection: 'row',
    marginBottom: 3,
  },
  logTime: {
    color: '#475569',
    fontSize: 10,
    fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace',
    marginRight: 6,
  },
  logMessage: {
    color: '#94A3B8',
    fontSize: 10,
    fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace',
    flex: 1,
  },
  logCritical: {
    color: '#EF4444',
    fontWeight: 'bold',
  },
  logWarn: {
    color: '#F59E0B',
  },
  logPass: {
    color: '#10B981',
  },
  miniButton: {
    marginTop: 8,
    alignSelf: 'flex-start',
    backgroundColor: '#0F172A',
    borderColor: '#334155',
    borderWidth: 1,
    paddingHorizontal: 10,
    paddingVertical: 5,
    borderRadius: 5,
  },
  miniButtonActive: {
    borderColor: '#10B981',
    backgroundColor: 'rgba(6, 95, 70, 0.25)',
  },
  miniButtonText: {
    color: '#94A3B8',
    fontSize: 10,
    fontWeight: '700',
  },
  miniButtonTextActive: {
    color: '#34D399',
    fontSize: 10,
    fontWeight: '700',
  },
  lockdownContainer: {
    backgroundColor: '#030712',
    justifyContent: 'center',
    alignItems: 'center',
    padding: 24,
  },
  lockdownContent: {
    width: '100%',
    alignItems: 'center',
  },
  lockdownPill: {
    backgroundColor: 'rgba(239, 68, 68, 0.2)',
    paddingHorizontal: 12,
    paddingVertical: 5,
    borderRadius: 20,
    borderWidth: 1,
    borderColor: '#EF4444',
    marginBottom: 16,
  },
  lockdownPillText: {
    color: '#EF4444',
    fontSize: 11,
    fontWeight: '800',
    letterSpacing: 1.2,
  },
  lockdownTitle: {
    color: '#F8FAFC',
    fontSize: 22,
    fontWeight: '900',
    letterSpacing: 1.0,
    textAlign: 'center',
  },
  lockdownSubtitle: {
    color: '#EF4444',
    fontSize: 12,
    fontWeight: '800',
    letterSpacing: 1.0,
    marginTop: 4,
    marginBottom: 20,
    textAlign: 'center',
  },
  lockdownBox: {
    backgroundColor: '#111827',
    borderColor: '#334155',
    borderWidth: 1,
    borderRadius: 8,
    padding: 16,
    width: '100%',
    marginBottom: 24,
  },
  lockdownText: {
    color: '#CBD5E1',
    fontSize: 12,
    lineHeight: 18,
    marginBottom: 14,
  },
  lockdownReasonTitle: {
    color: '#EF4444',
    fontSize: 11,
    fontWeight: '800',
    textTransform: 'uppercase',
    letterSpacing: 0.5,
    marginBottom: 6,
  },
  lockdownThreatItem: {
    color: '#FCA5A5',
    fontSize: 11,
    fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace',
    marginVertical: 2,
  },
  lockdownButton: {
    backgroundColor: '#DC2626',
    paddingVertical: 14,
    paddingHorizontal: 24,
    borderRadius: 8,
    width: '100%',
    alignItems: 'center',
    marginBottom: 12,
  },
  lockdownButtonText: {
    color: '#FFFFFF',
    fontWeight: '800',
    fontSize: 13,
    letterSpacing: 0.5,
  },
  lockdownSecondaryButton: {
    paddingVertical: 12,
    paddingHorizontal: 20,
    borderRadius: 8,
    borderWidth: 1,
    borderColor: '#334155',
  },
  lockdownSecondaryButtonText: {
    color: '#94A3B8',
    fontSize: 12,
    fontWeight: '600',
  },
  sslButtonGroup: {
    flexDirection: 'row',
    gap: 8,
    marginTop: 12,
  },
  sslVerifyBtn: {
    flex: 1,
    backgroundColor: 'rgba(14, 165, 233, 0.15)',
    borderColor: '#0284C7',
    borderWidth: 1,
    paddingVertical: 9,
    borderRadius: 6,
    alignItems: 'center',
    justifyContent: 'center',
  },
  sslVerifyBtnText: {
    color: '#38BDF8',
    fontSize: 11,
    fontWeight: '800',
    letterSpacing: 0.3,
  },
  sslMitmBtn: {
    flex: 1,
    backgroundColor: 'rgba(239, 68, 68, 0.12)',
    borderColor: '#EF4444',
    borderWidth: 1,
    paddingVertical: 9,
    borderRadius: 6,
    alignItems: 'center',
    justifyContent: 'center',
  },
  sslMitmBtnText: {
    color: '#F87171',
    fontSize: 11,
    fontWeight: '800',
    letterSpacing: 0.3,
  },
  loader: {
    padding: 20,
  },
});

export default RootTestScreen;
