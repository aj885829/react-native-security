/**
 * Jest setup file for security library tests
 */

// Mock React Native modules
jest.mock('react-native', () => ({
  Platform: {
    OS: 'android',
    Version: 29,
  },
  NativeModules: {
    SecurityModule: {
      checkJailbreak: jest.fn(),
      checkFrida: jest.fn(),
      checkDebugger: jest.fn(),
      checkIntegrity: jest.fn(),
      checkEmulator: jest.fn(),
      checkVpn: jest.fn(),
      checkRemoteAccess: jest.fn(),
      checkNativeSecurity: jest.fn(),
      checkUsbDebugging: jest.fn(),
      checkSslPinning: jest.fn(),
      setupSslPinning: jest.fn(),
      setScreenProtection: jest.fn(),
      isScreenRecording: jest.fn(),
      denyDebuggerAttachment: jest.fn(),
      terminateApp: jest.fn(),
    },
  },
  NativeEventEmitter: jest.fn().mockImplementation(() => ({
    addListener: jest.fn(),
    removeAllListeners: jest.fn(),
  })),
}));

// Suppress console errors during tests (optional)
const originalError = console.error;
beforeAll(() => {
  console.error = (...args: any[]) => {
    if (
      typeof args[0] === 'string' &&
      (args[0].includes('RCTBridge') || args[0].includes('NativeModule'))
    ) {
      return;
    }
    originalError.call(console, ...args);
  };
});

afterAll(() => {
  console.error = originalError;
});
