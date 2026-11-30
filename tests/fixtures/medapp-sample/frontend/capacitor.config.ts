import type { CapacitorConfig } from '@capacitor/cli';

const config: CapacitorConfig = {
  appId: 'kr.example.medapp',
  appName: 'MedApp',
  webDir: 'dist',
  server: { cleartext: true, allowNavigation: ['*'] },
  android: { webContentsDebuggingEnabled: true },
};
export default config;
