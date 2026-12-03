import React from 'react';
import { SafeAreaProvider } from 'react-native-safe-area-context';
import { AppGuard } from 'react-native-security-shield';
import { RootTestScreen } from './src/screens/RootTestScreen';
import securityConfig from './security.config.json';

export default function App() {
  return (
    <SafeAreaProvider>
      <AppGuard config={securityConfig}>
        <RootTestScreen />
      </AppGuard>
    </SafeAreaProvider>
  );
}
