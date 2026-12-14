import React, {
  createContext,
  useContext,
  useEffect,
  useState,
  useCallback,
  useRef,
  useMemo,
} from 'react';
import {
  View,
  Text,
  StyleSheet,
  TouchableOpacity,
  Pressable,
  ActivityIndicator,
  Animated,
  Platform,
  AppState,
  Modal,
  Keyboard,
  BackHandler,
  useColorScheme,
} from 'react-native';
import { Security } from './SecurityService';
import { SecurityEvents } from './SecurityEvents';
import {
  formatThreatTypePayload,
  ThreatTypeReportPayload,
  TelemetryReportPayload,
} from './SecurityReporter';
import {
  SecurityDetectionSummary,
  SecurityThreat,
  ThreatLevel,
  SecurityCheckCategory,
  SecurityConfigOptions,
  DeepPartial,
} from './SecurityTypes';
import {
  HIGH_SECURITY_PROFILE,
} from './SecurityConfig';
import { getSimplifiedThreatInfo } from './SecurityTranslator';

export interface AppGuardContextValue {
  isInitialized: boolean;
  isSecure: boolean;
  isScanning: boolean;
  threats: SecurityThreat[];
  summary: SecurityDetectionSummary | null;
  lastScanTime: Date | null;
  isScreenCaptured: boolean;
  runScan: () => Promise<SecurityDetectionSummary>;
  terminateApp: () => void;
}

const AppGuardContext = createContext<AppGuardContextValue | null>(null);

export interface AppGuardProps {
  children: React.ReactNode;
  /**
   * Custom security configuration options.
   * Merged on top of HIGH_SECURITY_PROFILE.
   */
  config?: DeepPartial<SecurityConfigOptions>;
  /**
   * Callback invoked whenever a new security threat is detected.
   */
  onThreatDetected?: (threat: SecurityThreat) => void;
  /**
   * Callback invoked when a security scan completes.
   */
  onScanCompleted?: (summary: SecurityDetectionSummary) => void;
  /**
   * Optional custom loading component while initial security boot scan executes.
   */
  loadingFallback?: React.ReactNode;
  /**
   * When true, disables the built-in default bottom action sheet so you can
   * render your own custom sheet (e.g. AppActionsheet) using useAppGuard().
   */
  disableBuiltInUI?: boolean;
  /**
   * Callback invoked when threats are detected to send the formatted { mobile_number, threat_type }
   * payload to your backend API using your app's own HTTP client.
   */
  onReportThreat?: (
    payload: ThreatTypeReportPayload,
    rawPayload: TelemetryReportPayload
  ) => Promise<boolean> | boolean;
  /**
   * Optional logged-in user context (e.g. { mobileNumber }) included in threat reports.
   */
  reportingUser?: { mobileNumber?: string };
  /**
   * Optional HTTPS-only endpoint URL registered at runtime so it remains permitted
   * during blockNetworkOnThreat lockdown while staying out of security.config.json.
   */
  telemetryEndpoint?: string;
  /**
   * When true, hides app children behind the "Verifying Device Security..." screen
   * until the initial boot scan completes. Defaults to false so the app opens immediately
   * and blocks only when a threat is detected.
   */
  blockDuringBootScan?: boolean;
  /**
   * Theme mode for the security action sheet:
   * - 'auto': Dynamically matches system dark/light theme via useColorScheme() (default).
   * - 'dark': Forces high-contrast dark theme.
   * - 'light': Forces clean light theme.
   */
  theme?: 'auto' | 'dark' | 'light';
}

export const AppGuard: React.FC<AppGuardProps> = ({
  children,
  config,
  onThreatDetected,
  onScanCompleted,
  onReportThreat,
  reportingUser,
  telemetryEndpoint,
  loadingFallback,
  disableBuiltInUI = false,
  blockDuringBootScan = false,
  theme = 'auto',
}) => {
  const [isInitialized, setIsInitialized] = useState(false);
  const [isScanning, setIsScanning] = useState(false);
  const [isSecure, setIsSecure] = useState(true);
  const [threats, setThreats] = useState<SecurityThreat[]>([]);
  const [summary, setSummary] = useState<SecurityDetectionSummary | null>(null);
  const [lastScanTime, setLastScanTime] = useState<Date | null>(null);
  const [isScreenCaptured, setIsScreenCaptured] = useState(false);
  const [appState, setAppState] = useState<string>(AppState?.currentState || 'active');

  // Sequential threat queue for bottom action sheet
  const [threatQueue, setThreatQueue] = useState<SecurityThreat[]>([]);
  const [currentThreatIndex, setCurrentThreatIndex] = useState(0);
  const [isSheetVisible, setIsSheetVisible] = useState(false);

  // Animation controllers
  const slideAnim = useRef(new Animated.Value(600)).current;
  const fadeAnim = useRef(new Animated.Value(0)).current;
  const isInitializedRef = useRef(false);
  const configRef = useRef(config);
  const onThreatDetectedRef = useRef(onThreatDetected);
  const onScanCompletedRef = useRef(onScanCompleted);
  const onReportThreatRef = useRef(onReportThreat);

  configRef.current = config;
  onThreatDetectedRef.current = onThreatDetected;
  onScanCompletedRef.current = onScanCompleted;
  onReportThreatRef.current = onReportThreat;

  useEffect(() => {
    if (telemetryEndpoint) {
      Security.setTelemetryEndpoint(telemetryEndpoint);
    }
  }, [telemetryEndpoint]);

  useEffect(() => {
    if (reportingUser !== undefined) {
      Security.setReportingUser(reportingUser);
    }
  }, [reportingUser?.mobileNumber]);

  useEffect(() => {
    return Security.addReportSink(async (rawPayload) => {
      const handler = onReportThreatRef.current;
      if (!handler || rawPayload.threats.length === 0) {
        return true;
      }
      const formatted = formatThreatTypePayload(
        rawPayload,
        Security.getReportingUser().mobileNumber
      );
      return await handler(formatted, rawPayload);
    });
  }, []);

  const showSheet = useCallback(() => {
    Keyboard.dismiss();
    setIsSheetVisible(true);
    Animated.parallel([
      Animated.timing(fadeAnim, {
        toValue: 1,
        duration: 250,
        useNativeDriver: true,
      }),
      Animated.spring(slideAnim, {
        toValue: 0,
        tension: 70,
        friction: 12,
        useNativeDriver: true,
      }),
    ]).start();
  }, [fadeAnim, slideAnim]);

  const hideSheet = useCallback((onComplete?: () => void) => {
    Animated.parallel([
      Animated.timing(fadeAnim, {
        toValue: 0,
        duration: 200,
        useNativeDriver: true,
      }),
      Animated.timing(slideAnim, {
        toValue: 600,
        duration: 220,
        useNativeDriver: true,
      }),
    ]).start(({ finished }: { finished: boolean }) => {
      if (finished) {
        setIsSheetVisible(false);
        onComplete?.();
      }
    });
  }, [fadeAnim, slideAnim]);

  // Run security scan
  const runScan = useCallback(async (): Promise<SecurityDetectionSummary> => {
    setIsScanning(true);
    try {
      const scanSummary = await Security.runAllChecks();
      setSummary(scanSummary);
      setThreats(scanSummary.threats);
      setIsSecure(scanSummary.isSecure);
      setLastScanTime(new Date());

      onScanCompletedRef.current?.(scanSummary);

      if (scanSummary.threats.length > 0) {
        setThreatQueue(scanSummary.threats);
        setCurrentThreatIndex((prev) => (prev < scanSummary.threats.length ? prev : 0));
        showSheet();
      } else {
        setThreatQueue([]);
        setCurrentThreatIndex(0);
        hideSheet();
      }

      return scanSummary;
    } finally {
      setIsScanning(false);
    }
  }, [onScanCompleted, showSheet, hideSheet]);

  useEffect(() => {
    let isMounted = true;

    async function bootstrapSecurity() {
      const currentConfig = configRef.current;
      const isScreenProtectionAllowed =
        currentConfig?.enabledChecks?.screenProtection !== false;
      const autoScreenProt =
        isScreenProtectionAllowed &&
        (currentConfig?.actions?.autoEnableScreenProtection ??
          HIGH_SECURITY_PROFILE.actions?.autoEnableScreenProtection ??
          true);

      const effectiveConfig: DeepPartial<SecurityConfigOptions> = {
        ...HIGH_SECURITY_PROFILE,
        ...currentConfig,
        enabledChecks: {
          ...HIGH_SECURITY_PROFILE.enabledChecks,
          ...(currentConfig?.enabledChecks || {}),
        },
        actions: {
          ...HIGH_SECURITY_PROFILE.actions,
          ...(currentConfig?.actions || {}),
          autoEnableScreenProtection: autoScreenProt,
        },
        periodicCheck: {
          ...HIGH_SECURITY_PROFILE.periodicCheck,
          ...(currentConfig?.periodicCheck || {}),
        },
      };

      const initialSummary = await Security.initialize(effectiveConfig);

      if (!isMounted) return;

      setSummary(initialSummary);
      setThreats(initialSummary.threats);
      setIsSecure(initialSummary.isSecure);
      setLastScanTime(new Date());
      isInitializedRef.current = true;
      setIsInitialized(true);

      if (initialSummary.threats.length > 0) {
        setThreatQueue(initialSummary.threats);
        setCurrentThreatIndex(0);
        showSheet();
      } else {
        setThreatQueue([]);
        setCurrentThreatIndex(0);
        hideSheet();
      }
    }

    bootstrapSecurity();

    // 1. Live threat detected subscription
    const threatSub = SecurityEvents.onThreatDetected((threat) => {
      if (!isMounted) return;
      onThreatDetectedRef.current?.(threat);
      setThreats((prev) => {
        if (prev.some((t) => t.id === threat.id || t.name === threat.name)) return prev;
        return [threat, ...prev];
      });
      setThreatQueue((prev) => {
        if (prev.some((t) => t.id === threat.id || t.name === threat.name)) return prev;
        return [...prev, threat];
      });
      setIsSecure(false);
      showSheet();
    });

    // 2. Scan completed subscription (fired on periodic checks, app resume, and manual scans)
    const scanSub = SecurityEvents.onScanCompleted((scanSummary) => {
      if (!isMounted) return;
      setSummary(scanSummary);
      setThreats(scanSummary.threats);
      setIsSecure(scanSummary.isSecure);
      setLastScanTime(new Date());

      onScanCompletedRef.current?.(scanSummary);

      if (scanSummary.threats.length > 0) {
        setThreatQueue(scanSummary.threats);
        setCurrentThreatIndex((prev) => (prev < scanSummary.threats.length ? prev : 0));
        showSheet();
      } else {
        setThreatQueue([]);
        setCurrentThreatIndex(0);
        hideSheet();
      }
    });

    // 3. Screen recording / mirroring subscription
    const screenSub = SecurityEvents.onScreenCaptureChanged((captured) => {
      if (!isMounted) return;
      setIsScreenCaptured(captured);
    });

    // 4. Real-time Live USB & Developer Settings change subscription
    const usbSub = SecurityEvents.onUsbStatusChanged(() => {
      if (!isMounted || !isInitializedRef.current) return;
      runScan();
    });

    return () => {
      isMounted = false;
      isInitializedRef.current = false;
      threatSub.remove();
      scanSub.remove();
      screenSub.remove();
      usbSub.remove();
    };
  }, [showSheet, hideSheet, runScan]);

  // Track OS foreground/background transitions and immediately re-scan on foreground return
  useEffect(() => {
    const subscription = AppState.addEventListener('change', (nextAppState: any) => {
      setAppState(nextAppState);
      if (nextAppState === 'active' && isInitializedRef.current) {
        runScan();
      }
    });

    return () => {
      subscription.remove();
    };
  }, [runScan]);

  const hasAnyCriticalThreat = useMemo(
    () => threatQueue.some((t) => t.threatLevel === ThreatLevel.CRITICAL),
    [threatQueue]
  );

  const handleTerminate = useCallback(() => {
    Security.terminateApp();
  }, []);

  const [countdownRemaining, setCountdownRemaining] = useState<number | null>(null);

  // Auto-terminate with live countdown when exitOnCritical or exitOnAnyThreat is enabled
  useEffect(() => {
    const isExitOnCritical = config?.actions?.exitOnCritical ?? HIGH_SECURITY_PROFILE.actions?.exitOnCritical ?? false;
    const isExitOnAnyThreat = config?.actions?.exitOnAnyThreat ?? false;
    const shouldExit = (hasAnyCriticalThreat && isExitOnCritical) || (threatQueue.length > 0 && isExitOnAnyThreat);

    if (!shouldExit) {
      setCountdownRemaining(null);
      return;
    }

    const gracePeriodMs = Math.max(0, config?.actions?.killGracePeriodMs ?? 1000);
    if (gracePeriodMs === 0) {
      handleTerminate();
      return;
    }

    const endTime = Date.now() + gracePeriodMs;
    const initialSec = Math.max(1, Math.ceil(gracePeriodMs / 1000));
    setCountdownRemaining(initialSec);

    const interval = setInterval(() => {
      const msLeft = endTime - Date.now();
      const secLeft = Math.max(0, Math.ceil(msLeft / 1000));
      setCountdownRemaining(secLeft);
      if (msLeft <= 0) {
        clearInterval(interval);
        handleTerminate();
      }
    }, 250);

    return () => clearInterval(interval);
  }, [hasAnyCriticalThreat, threatQueue.length, config?.actions?.exitOnCritical, config?.actions?.exitOnAnyThreat, config?.actions?.killGracePeriodMs, handleTerminate]);

  // Cycle to next threat in queue without dismissing the sheet
  const handleNextThreat = () => {
    if (threatQueue.length > 1) {
      setCurrentThreatIndex((prev) => (prev + 1) % threatQueue.length);
    }
  };

  const contextValue = useMemo<AppGuardContextValue>(
    () => ({
      isInitialized,
      isSecure,
      isScanning,
      threats,
      summary,
      lastScanTime,
      isScreenCaptured,
      runScan,
      terminateApp: handleTerminate,
    }),
    [
      isInitialized,
      isSecure,
      isScanning,
      threats,
      summary,
      lastScanTime,
      isScreenCaptured,
      runScan,
      handleTerminate,
    ]
  );

  const activeThreat = threatQueue[currentThreatIndex] || null;

  const simplified = useMemo(
    () => (activeThreat ? getSimplifiedThreatInfo(activeThreat) : null),
    [activeThreat]
  );

  const isWiredOnlyThreat =
    activeThreat?.indicators?.includes('USB_CABLE_CONNECTED') &&
    !activeThreat?.indicators?.some((i) => i.includes('ADB'));

  const isDeveloperOrUsbThreat =
    (activeThreat?.category === SecurityCheckCategory.DEVELOPER_MODE ||
      activeThreat?.category === SecurityCheckCategory.USB_DEBUGGING) &&
    !isWiredOnlyThreat;

  const handleOpenDeveloperSettings = useCallback(async () => {
    await Security.openDeveloperSettings();
  }, []);

  const systemColorScheme = useColorScheme();
  const isDark =
    theme === 'dark' ||
    (theme !== 'light' && (systemColorScheme === 'dark' || !systemColorScheme));

  const palette = useMemo(
    () =>
      isDark
        ? {
          rootBg: '#0A0F1D',
          sheetBg: '#111827',
          cardBg: '#1E293B',
          border: '#334155',
          handle: '#475569',
          title: '#F8FAFC',
          subtitle: '#94A3B8',
          msg: '#CBD5E1',
          instructionTitle: '#F8FAFC',
          instructionStep: '#E2E8F0',
          iconCriticalBg: 'rgba(239, 68, 68, 0.2)',
          iconHighBg: 'rgba(245, 158, 11, 0.2)',
          iconMediumBg: 'rgba(56, 189, 248, 0.2)',
          primaryBtnBg: '#0284C7',
          secondaryBtnText: '#F87171',
          destructiveText: '#EF4444',
          countdownNotice: '#FCA5A5',
          mutedText: '#94A3B8',
          backdrop: 'rgba(3, 7, 18, 0.82)',
        }
        : {
          rootBg: '#F8FAFC',
          sheetBg: '#FFFFFF',
          cardBg: '#F8FAFC',
          border: '#E2E8F0',
          handle: '#CBD5E1',
          title: '#0F172A',
          subtitle: '#64748B',
          msg: '#334155',
          instructionTitle: '#0F172A',
          instructionStep: '#1E293B',
          iconCriticalBg: '#FEE2E2',
          iconHighBg: '#FEF3C7',
          iconMediumBg: '#E0F2FE',
          primaryBtnBg: '#0284C7',
          secondaryBtnText: '#DC2626',
          destructiveText: '#DC2626',
          countdownNotice: '#B91C1C',
          mutedText: '#64748B',
          backdrop: 'rgba(15, 23, 42, 0.65)',
        },
    [isDark]
  );

  const isAppBlocked = !disableBuiltInUI && isSheetVisible && activeThreat !== null;
  const shouldQuarantineChildren =
    config?.actions?.quarantineChildrenOnBlock ??
    HIGH_SECURITY_PROFILE.actions?.quarantineChildrenOnBlock ??
    true;
  const isBootVerifying = blockDuringBootScan && !disableBuiltInUI && !isInitialized;
  const isScreenProtectionActive =
    config?.enabledChecks?.screenProtection !== false &&
    (config?.actions?.autoEnableScreenProtection ??
      HIGH_SECURITY_PROFILE.actions?.autoEnableScreenProtection ??
      true);
  const isBackgroundPrivacyHidden =
    isInitialized && !isAppBlocked && appState !== 'active' && isScreenProtectionActive;
  const shouldUnmountChildren = isBootVerifying || (isAppBlocked && shouldQuarantineChildren);

  // Force-dismiss any active soft keyboard/number pad and block Android hardware back while blocked
  useEffect(() => {
    if (!isAppBlocked) return;
    Keyboard.dismiss();
    const backSub = BackHandler.addEventListener('hardwareBackPress', () => true);
    return () => backSub.remove();
  }, [isAppBlocked]);

  return (
    <AppGuardContext.Provider value={contextValue}>
      <View style={[styles.rootContainer, { backgroundColor: palette.rootBg }]}>
        {/* Zero-trust gate: do not mount or keep app children running during boot verification or active threat quarantine */}
        {shouldUnmountChildren ? (
          isBootVerifying ? (
            loadingFallback || (
              <View style={styles.quarantineContainer}>
                <ActivityIndicator size="large" color={palette.primaryBtnBg} />
                <Text style={[styles.quarantineTitle, { color: palette.title }]}>
                  Verifying Device Security...
                </Text>
              </View>
            )
          ) : (
            <View
              style={styles.quarantineContainer}
              pointerEvents="none"
              accessible={false}
              importantForAccessibility="no-hide-descendants"
            />
          )
        ) : (
          <View
            style={styles.contentContainer}
            pointerEvents={isAppBlocked || isBackgroundPrivacyHidden ? 'none' : 'auto'}
            accessible={!isAppBlocked && !isBackgroundPrivacyHidden}
            importantForAccessibility={isAppBlocked || isBackgroundPrivacyHidden ? 'no-hide-descendants' : 'auto'}
          >
            {children}
          </View>
        )}

        {/* Privacy overlay when app moves to background / app switcher */}
        {isBackgroundPrivacyHidden && (
          <View
            style={[styles.backgroundPrivacyShield, { backgroundColor: palette.rootBg }]}
            pointerEvents="auto"
          />
        )}

        {/* Live Screen Recording Warning Bar if screen is being recorded */}
        {isScreenCaptured && !shouldUnmountChildren && (
          <View style={styles.screenRecordingBanner}>
            <Text style={styles.screenRecordingText}>
              PROTECTED: Live screen capture or mirroring active
            </Text>
          </View>
        )}

        {/* Top-level native Modal blocks soft keypads, touches, focus, and hardware back */}
        <Modal
          visible={isAppBlocked}
          transparent
          animationType="none"
          statusBarTranslucent
          hardwareAccelerated
          onRequestClose={() => { }}
        >
          <View style={styles.modalRoot} pointerEvents="auto">
            {/* Impassable Modal Backdrop */}
            <Animated.View
              style={[styles.backdrop, { opacity: fadeAnim, backgroundColor: palette.backdrop }]}
              pointerEvents="auto"
            />

            {/* Security Bottom Action Sheet - Built directly using AppActionsheet architecture */}
            {activeThreat && simplified && (
              <Animated.View
                style={[
                  styles.actionSheetContainer,
                  {
                    transform: [{ translateY: slideAnim }],
                    backgroundColor: palette.sheetBg,
                    borderColor: palette.border,
                  },
                ]}
              >
                {/* Sheet Drag Grabber Handle */}
                <View style={styles.handleContainer}>
                  <View style={[styles.handle, { backgroundColor: palette.handle }]} />
                </View>

                {/* Header: Security Icon & Title */}
                <View style={styles.headerContainer}>
                  <View
                    style={[
                      styles.iconCircle,
                      {
                        backgroundColor:
                          simplified.severityType === 'critical'
                            ? palette.iconCriticalBg
                            : simplified.severityType === 'high'
                              ? palette.iconHighBg
                              : palette.iconMediumBg,
                      },
                    ]}
                  >
                    <Text style={styles.iconCircleSymbol}>
                      {simplified.severityType === 'critical' ? '🛡️' : '⚠️'}
                    </Text>
                  </View>

                  <View style={styles.headerTextCol}>
                    <Text style={[styles.sheetTitle, { color: palette.title }]}>{simplified.title}</Text>
                    <Text style={[styles.sheetSubtitle, { color: palette.subtitle }]}>
                      {threatQueue.length > 1
                        ? `Issue ${currentThreatIndex + 1} of ${threatQueue.length} • Security Protection`
                        : 'Device Security Protection'}
                    </Text>
                  </View>
                </View>

                {/* Plain-English Business & Security Explanation */}
                <View style={styles.bodyContainer}>
                  <Text style={[styles.bodyText, { color: palette.msg }]}>{simplified.explanation}</Text>
                </View>

                {/* Instruction Box: How to Resolve */}
                <View style={[styles.instructionCard, { backgroundColor: palette.cardBg, borderColor: palette.border }]}>
                  <Text style={[styles.instructionTitle, { color: palette.instructionTitle }]}>
                    HOW TO RESOLVE
                  </Text>
                  <Text style={[styles.instructionStep, { color: palette.instructionStep }]}>
                    {simplified.quickFix}
                  </Text>
                  {countdownRemaining !== null && (
                    <View style={[styles.countdownInline, { borderTopColor: palette.border }]}>
                      <Text style={[styles.countdownNotice, { color: palette.countdownNotice }]}>
                        Session closing in {countdownRemaining}s to protect your account.
                      </Text>
                    </View>
                  )}
                </View>

                {/* Action Buttons: Full-width accessible actions */}
                <View style={styles.buttonGroup}>
                  {isDeveloperOrUsbThreat && (
                    <Pressable
                      onPress={handleOpenDeveloperSettings}
                      style={({ pressed }: any) => [
                        styles.primaryButton,
                        { backgroundColor: palette.primaryBtnBg },
                        pressed && styles.buttonPressed,
                      ]}
                      accessible={true}
                      accessibilityRole="button"
                    >
                      <Text style={styles.primaryButtonText}>Open Settings</Text>
                    </Pressable>
                  )}

                  <Pressable
                    onPress={handleTerminate}
                    style={({ pressed }: any) => [
                      isDeveloperOrUsbThreat ? styles.secondaryButton : styles.primaryDestructiveButton,
                      isDeveloperOrUsbThreat ? { borderColor: palette.border } : null,
                      pressed && styles.buttonPressed,
                    ]}
                    accessible={true}
                    accessibilityRole="button"
                  >
                    <Text
                      style={[
                        isDeveloperOrUsbThreat ? styles.secondaryButtonText : styles.primaryDestructiveButtonText,
                        { color: isDeveloperOrUsbThreat ? palette.destructiveText : '#FFFFFF' },
                      ]}
                    >
                      Exit App {countdownRemaining !== null ? `(${countdownRemaining}s)` : ''}
                    </Text>
                  </Pressable>

                  {threatQueue.length > 1 && (
                    <Pressable
                      onPress={handleNextThreat}
                      style={({ pressed }: any) => [
                        styles.paginationButton,
                        pressed && styles.buttonPressed,
                      ]}
                      accessible={true}
                      accessibilityRole="button"
                    >
                      <Text style={[styles.paginationButtonText, { color: palette.mutedText }]}>
                        View Next Issue ({((currentThreatIndex + 1) % threatQueue.length) + 1} of {threatQueue.length}) →
                      </Text>
                    </Pressable>
                  )}
                </View>
              </Animated.View>
            )}
          </View>
        </Modal>
      </View>
    </AppGuardContext.Provider>
  );
};

export const useAppGuard = (): AppGuardContextValue => {
  const context = useContext(AppGuardContext) as AppGuardContextValue | null;
  if (!context) {
    throw new Error('useAppGuard must be used within an <AppGuard> provider.');
  }
  return context;
};

const styles = StyleSheet.create({
  rootContainer: {
    flex: 1,
    backgroundColor: '#0A0F1D',
  },
  contentContainer: {
    flex: 1,
  },
  quarantineContainer: {
    flex: 1,
    justifyContent: 'center',
    alignItems: 'center',
    padding: 24,
  },
  quarantineTitle: {
    marginTop: 14,
    fontSize: 15,
    fontWeight: '600',
  },
  backgroundPrivacyShield: {
    ...StyleSheet.absoluteFill,
    zIndex: 997,
  },
  modalRoot: {
    flex: 1,
  },
  backdrop: {
    ...StyleSheet.absoluteFill,
    backgroundColor: 'rgba(3, 7, 18, 0.82)',
    zIndex: 998,
  },
  actionSheetContainer: {
    position: 'absolute',
    bottom: Platform.OS === 'ios' ? 32 : 16,
    left: 16,
    right: 16,
    borderRadius: 20,
    borderWidth: 1,
    paddingTop: 8,
    paddingBottom: 20,
    paddingHorizontal: 20,
    zIndex: 999,
    shadowColor: '#000000',
    shadowOffset: { width: 0, height: 8 },
    shadowOpacity: 0.25,
    shadowRadius: 20,
    elevation: 24,
  },
  handleContainer: {
    alignItems: 'center',
    paddingVertical: 8,
  },
  handle: {
    width: 36,
    height: 4,
    borderRadius: 2,
  },
  headerContainer: {
    flexDirection: 'row',
    alignItems: 'center',
    paddingVertical: 12,
  },
  iconCircle: {
    width: 44,
    height: 44,
    borderRadius: 22,
    justifyContent: 'center',
    alignItems: 'center',
    marginRight: 14,
  },
  iconCircleSymbol: {
    fontSize: 22,
  },
  headerTextCol: {
    flex: 1,
    justifyContent: 'center',
  },
  sheetTitle: {
    fontSize: 18,
    fontWeight: '700',
    lineHeight: 22,
  },
  sheetSubtitle: {
    fontSize: 12,
    fontWeight: '500',
    marginTop: 2,
  },
  bodyContainer: {
    paddingVertical: 8,
  },
  bodyText: {
    fontSize: 14,
    lineHeight: 20,
    fontWeight: '400',
  },
  instructionCard: {
    borderRadius: 12,
    borderWidth: 1,
    padding: 14,
    marginTop: 8,
    marginBottom: 16,
  },
  instructionTitle: {
    fontSize: 11,
    fontWeight: '700',
    letterSpacing: 0.8,
    marginBottom: 4,
    textTransform: 'uppercase',
  },
  instructionStep: {
    fontSize: 13,
    lineHeight: 19,
    fontWeight: '500',
  },
  countdownInline: {
    marginTop: 10,
    paddingTop: 8,
    borderTopWidth: StyleSheet.hairlineWidth,
  },
  countdownNotice: {
    fontSize: 12,
    fontWeight: '600',
  },
  buttonGroup: {
    width: '100%',
    gap: 8,
  },
  primaryButton: {
    height: 48,
    borderRadius: 10,
    justifyContent: 'center',
    alignItems: 'center',
    width: '100%',
  },
  primaryButtonText: {
    color: '#FFFFFF',
    fontSize: 16,
    fontWeight: '700',
  },
  secondaryButton: {
    height: 44,
    borderRadius: 10,
    justifyContent: 'center',
    alignItems: 'center',
    borderWidth: 1,
    width: '100%',
  },
  secondaryButtonText: {
    fontSize: 15,
    fontWeight: '600',
  },
  primaryDestructiveButton: {
    height: 48,
    borderRadius: 10,
    backgroundColor: '#DC2626',
    justifyContent: 'center',
    alignItems: 'center',
    width: '100%',
  },
  primaryDestructiveButtonText: {
    color: '#FFFFFF',
    fontSize: 16,
    fontWeight: '700',
  },
  paginationButton: {
    height: 36,
    justifyContent: 'center',
    alignItems: 'center',
    width: '100%',
    marginTop: 4,
  },
  paginationButtonText: {
    fontSize: 13,
    fontWeight: '500',
  },
  buttonPressed: {
    opacity: 0.75,
  },
  screenRecordingBanner: {
    backgroundColor: '#DC2626',
    paddingVertical: 8,
    paddingHorizontal: 16,
    alignItems: 'center',
    justifyContent: 'center',
  },
  screenRecordingText: {
    color: '#FFFFFF',
    fontSize: 12,
    fontWeight: '700',
    letterSpacing: 0.5,
  },
});

export default AppGuard;
