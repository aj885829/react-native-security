/**
 * SecurityEvents.ts
 * Event handling and native bridge notifications for security events.
 */

import { NativeEventEmitter, NativeModules, Platform } from 'react-native';
import {
  SecurityThreat,
  SecurityDetectionSummary,
  SecurityThreatListener,
  SecurityScanCompletedListener,
  ScreenCaptureListener,
} from './SecurityTypes';

// Native module name convention
const LINKED_MODULE = NativeModules.SecurityModule;

export const SECURITY_EVENT_NAMES = {
  THREAT_DETECTED: 'onSecurityThreatDetected',
  SCAN_COMPLETED: 'onSecurityScanCompleted',
  SCREEN_CAPTURE_CHANGED: 'onScreenCaptureStatusChanged',
  USB_STATUS_CHANGED: 'onUsbStatusChanged',
  SCREENSHOT_ATTEMPTED: 'onScreenshotAttempted',
} as const;

export type SecurityEventName =
  (typeof SECURITY_EVENT_NAMES)[keyof typeof SECURITY_EVENT_NAMES];

export interface EventSubscription {
  remove: () => void;
}

export class SecurityEventManager {
  private static instance: SecurityEventManager;
  private nativeEmitter: NativeEventEmitter | null = null;
  private threatListeners: Set<SecurityThreatListener> = new Set();
  private scanListeners: Set<SecurityScanCompletedListener> = new Set();
  private screenCaptureListeners: Set<ScreenCaptureListener> = new Set();
  private screenshotListeners: Set<() => void> = new Set();
  private usbStatusListeners: Set<(status: any) => void> = new Set();
  private nativeSubscriptions: EventSubscription[] = [];

  private constructor() {
    this.setupNativeBridge();
  }

  public static getInstance(): SecurityEventManager {
    if (!SecurityEventManager.instance) {
      SecurityEventManager.instance = new SecurityEventManager();
    }
    return SecurityEventManager.instance;
  }

  private setupNativeBridge(): void {
    if (Platform.OS !== 'android' && Platform.OS !== 'ios') {
      return;
    }

    if (!LINKED_MODULE) {
      console.warn(
        '[SecurityEvents] SecurityModule native module is not linked. Native security events will not be received.'
      );
      return;
    }

    try {
      this.nativeEmitter = new NativeEventEmitter(LINKED_MODULE);

      const threatSub = this.nativeEmitter.addListener(
        SECURITY_EVENT_NAMES.THREAT_DETECTED,
        (threat: any) => {
          this.emitThreat(threat as SecurityThreat);
        }
      );
      this.nativeSubscriptions.push(threatSub);

      const screenSub = this.nativeEmitter.addListener(
        SECURITY_EVENT_NAMES.SCREEN_CAPTURE_CHANGED,
        (payload: any) => {
          this.emitScreenCaptureChange(Boolean(payload?.isCaptured));
        }
      );
      this.nativeSubscriptions.push(screenSub);

      const screenshotSub = this.nativeEmitter.addListener(
        SECURITY_EVENT_NAMES.SCREENSHOT_ATTEMPTED,
        () => {
          this.emitScreenshotAttempt();
        }
      );
      this.nativeSubscriptions.push(screenshotSub);

      if (Platform.OS === 'android') {
        const usbSub = this.nativeEmitter.addListener(
          SECURITY_EVENT_NAMES.USB_STATUS_CHANGED,
          (payload: any) => {
            this.emitUsbStatusChange(payload);
          }
        );
        this.nativeSubscriptions.push(usbSub);
      }
    } catch (error) {
      console.error('[SecurityEvents] Failed to initialize NativeEventEmitter:', error);
    }
  }

  public onThreatDetected(listener: SecurityThreatListener): EventSubscription {
    this.threatListeners.add(listener);
    return {
      remove: () => {
        this.threatListeners.delete(listener);
      },
    };
  }

  public onScanCompleted(listener: SecurityScanCompletedListener): EventSubscription {
    this.scanListeners.add(listener);
    return {
      remove: () => {
        this.scanListeners.delete(listener);
      },
    };
  }

  public onScreenCaptureChanged(listener: ScreenCaptureListener): EventSubscription {
    this.screenCaptureListeners.add(listener);
    return {
      remove: () => {
        this.screenCaptureListeners.delete(listener);
      },
    };
  }

  public onScreenshotAttempted(listener: () => void): EventSubscription {
    this.screenshotListeners.add(listener);
    return {
      remove: () => {
        this.screenshotListeners.delete(listener);
      },
    };
  }

  public onUsbStatusChanged(listener: (status: any) => void): EventSubscription {
    this.usbStatusListeners.add(listener);
    return {
      remove: () => {
        this.usbStatusListeners.delete(listener);
      },
    };
  }

  public emitUsbStatusChange(status: any): void {
    this.usbStatusListeners.forEach((listener) => {
      try {
        listener(status);
      } catch (err) {
        console.error('[SecurityEvents] Error in USB status listener:', err);
      }
    });
  }

  public emitScreenshotAttempt(): void {
    this.screenshotListeners.forEach((listener) => {
      try {
        listener();
      } catch (err) {
        console.error('[SecurityEvents] Error in screenshot listener:', err);
      }
    });
  }

  public emitThreat(threat: SecurityThreat): void {
    this.threatListeners.forEach((listener) => {
      try {
        listener(threat);
      } catch (err) {
        console.error('[SecurityEvents] Error in threat listener:', err);
      }
    });
  }

  public emitScanCompleted(summary: SecurityDetectionSummary): void {
    this.scanListeners.forEach((listener) => {
      try {
        listener(summary);
      } catch (err) {
        console.error('[SecurityEvents] Error in scan completed listener:', err);
      }
    });
  }

  public emitScreenCaptureChange(isCaptured: boolean): void {
    this.screenCaptureListeners.forEach((listener) => {
      try {
        listener(isCaptured);
      } catch (err) {
        console.error('[SecurityEvents] Error in screen capture listener:', err);
      }
    });
  }

  public cleanup(): void {
    this.threatListeners.clear();
    this.scanListeners.clear();
    this.screenCaptureListeners.clear();
    this.screenshotListeners.clear();
    this.usbStatusListeners.clear();
    this.nativeSubscriptions.forEach((sub) => {
      try {
        sub.remove();
      } catch {
        // Ignored
      }
    });
    this.nativeSubscriptions = [];
  }
}

export const SecurityEvents = SecurityEventManager.getInstance();

