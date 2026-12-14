/**
 * Ambient type declarations for React and React Native.
 * Resolves TypeScript errors in environments where node_modules has not yet been installed.
 */

declare module 'react' {
  export type ReactNode = any;
  export type FC<P = {}> = (props: P) => any;
  export function useState<T>(initialState: T | (() => T)): [T, (newState: T | ((prev: T) => T)) => void];
  export function useEffect(effect: () => void | (() => void), deps?: readonly any[]): void;
  export function useCallback<T extends (...args: any[]) => any>(callback: T, deps: readonly any[]): T;
  export function useMemo<T>(factory: () => T, deps: readonly any[]): T;
  export function useRef<T>(initialValue: T): { current: T };
  export function createContext<T>(defaultValue: T): any;
  export function useContext<T>(context: any): T;
  export default {
    useState,
    useEffect,
    useCallback,
    useMemo,
    useRef,
    createContext,
    useContext,
  };
}

declare module 'react-native' {
  export const Platform: {
    OS: 'android' | 'ios' | 'windows' | 'macos' | 'web';
    Version: string | number;
    constants?: any;
    select: <T>(specifics: { [platform in 'android' | 'ios' | 'default']?: T }) => T;
  };

  export const NativeModules: {
    SecurityModule?: any;
    [key: string]: any;
  };

  export class NativeEventEmitter {
    constructor(nativeModule?: any);
    addListener(eventType: string, listener: (...args: any[]) => any): { remove: () => void };
    removeAllListeners(eventType: string): void;
  }

  export const BackHandler: {
    exitApp: () => void;
    addEventListener: (eventName: string, handler: () => boolean | null | undefined) => { remove: () => void };
  };

  export const Alert: {
    alert: (
      title: string,
      message?: string,
      buttons?: Array<{ text?: string; onPress?: () => void; style?: 'default' | 'cancel' | 'destructive' }>,
      options?: { cancelable?: boolean }
    ) => void;
  };

  export const StyleSheet: {
    create: <T extends Record<string, any>>(styles: T) => T;
    hairlineWidth: number;
    absoluteFill: any;
    absoluteFillObject: any;
  };

  export const View: any;
  export const Text: any;
  export const ScrollView: any;
  export const TouchableOpacity: any;
  export const Pressable: any;
  export const ActivityIndicator: any;
  export const SafeAreaView: any;
  export const StatusBar: any;
  export const Animated: any;
  export const Dimensions: any;
  export const Modal: any;
  export const Keyboard: {
    dismiss: () => void;
    addListener?: (eventName: string, listener: (...args: any[]) => void) => { remove: () => void };
  };
  export const AppState: {
    currentState: string;
    addEventListener: (type: string, listener: (state: string) => void) => { remove: () => void };
  };
  export const Linking: {
    openSettings: () => Promise<any>;
    sendIntent: (action: string, extras?: any) => Promise<any>;
    openURL: (url: string) => Promise<any>;
  };

  export function useColorScheme(): 'light' | 'dark' | null | undefined;
}

