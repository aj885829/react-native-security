#!/usr/bin/env node

/**
 * postinstall.js - react-native-security-shield
 * Automatically creates or syncs security.config.json in the host React Native project root,
 * and sets up a clean 1-command uninstall script.
 */

const fs = require('fs');
const path = require('path');

function findProjectRoot() {
  // 1. Try INIT_CWD (set by npm / yarn during lifecycle scripts)
  if (process.env.INIT_CWD) {
    try {
      const pkgPath = path.join(process.env.INIT_CWD, 'package.json');
      if (fs.existsSync(pkgPath)) {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
        if (pkg.name !== 'react-native-security-shield') {
          return process.env.INIT_CWD;
        }
      }
    } catch (_) { }
  }

  // 2. Try process.cwd() (active working directory of the host app)
  try {
    const cwdPkgPath = path.join(process.cwd(), 'package.json');
    if (fs.existsSync(cwdPkgPath)) {
      const pkg = JSON.parse(fs.readFileSync(cwdPkgPath, 'utf8'));
      if (pkg.name !== 'react-native-security-shield') {
        return process.cwd();
      }
    }
  } catch (_) { }

  // 3. Fallback: traverse up from __dirname (node_modules/react-native-security-shield/scripts)
  try {
    let currentDir = path.resolve(__dirname, '..');
    while (currentDir && currentDir !== path.parse(currentDir).root) {
      const parentDir = path.dirname(currentDir);
      if (path.basename(parentDir) === 'node_modules') {
        const hostProjectDir = path.dirname(parentDir);
        const pkgPath = path.join(hostProjectDir, 'package.json');
        if (fs.existsSync(pkgPath)) {
          return hostProjectDir;
        }
      }
      const siblingPkg = path.join(parentDir, 'package.json');
      if (fs.existsSync(siblingPkg)) {
        try {
          const pkg = JSON.parse(fs.readFileSync(siblingPkg, 'utf8'));
          if (pkg.name !== 'react-native-security-shield') {
            return parentDir;
          }
        } catch (_) { }
      }
      currentDir = parentDir;
    }
  } catch (_) { }

  return null;
}

const DEFAULT_SECURITY_CONFIG = {
  enabledChecks: {
    rootJailbreak: true,
    frida: true,
    emulator: true,
    debugger: true,
    tapjacking: true,
    integrity: true,
    screenProtection: true,
    usbDebugging: true,
    developerMode: true,
    restrictWiredConnection: false,
    sslPinning: true,
    vpn: true,
    remoteAccess: true
  },
  actions: {
    autoEnableScreenProtection: true,
    autoEnableTapjackingProtection: true,
    exitOnCritical: true,
    exitOnAnyThreat: false,
    killGracePeriodMs: 1000
  },
  periodicCheck: {
    enabled: true,
    intervalMs: 15000
  }
};

function initSecurityConfig() {
  try {
    const projectRoot = findProjectRoot();
    if (!projectRoot) {
      return;
    }

    const targetConfigPath = path.join(projectRoot, 'security.config.json');
    const hostPkgPath = path.join(projectRoot, 'package.json');

    // 1. Create or update security.config.json
    if (!fs.existsSync(targetConfigPath)) {
      fs.writeFileSync(
        targetConfigPath,
        JSON.stringify(DEFAULT_SECURITY_CONFIG, null, 2) + '\n',
        'utf8'
      );
      console.log('\x1b[32m%s\x1b[0m', `🛡️  [react-native-security-shield] Created security.config.json in project root.`);
    } else {
      // Check if existing file needs updating or is already identical
      try {
        const existingRaw = fs.readFileSync(targetConfigPath, 'utf8');
        const existingConfig = JSON.parse(existingRaw);
        let updated = false;

        if (existingConfig.enabledChecks && typeof existingConfig.enabledChecks === 'object') {
          for (const [k, v] of Object.entries(DEFAULT_SECURITY_CONFIG.enabledChecks)) {
            if (existingConfig.enabledChecks[k] === undefined) {
              existingConfig.enabledChecks[k] = v;
              updated = true;
            }
          }
        }
        if (existingConfig.actions && typeof existingConfig.actions === 'object') {
          for (const [k, v] of Object.entries(DEFAULT_SECURITY_CONFIG.actions)) {
            if (existingConfig.actions[k] === undefined) {
              existingConfig.actions[k] = v;
              updated = true;
            }
          }
        }
        if (existingConfig.periodicCheck && typeof existingConfig.periodicCheck === 'object') {
          for (const [k, v] of Object.entries(DEFAULT_SECURITY_CONFIG.periodicCheck)) {
            if (existingConfig.periodicCheck[k] === undefined) {
              existingConfig.periodicCheck[k] = v;
              updated = true;
            }
          }
        }

        if (updated) {
          fs.writeFileSync(targetConfigPath, JSON.stringify(existingConfig, null, 2) + '\n', 'utf8');
          console.log('\x1b[32m%s\x1b[0m', `🛡️  [react-native-security-shield] Updated security.config.json with latest checks (preserved custom settings).`);
        } else {
          console.log('\x1b[36m%s\x1b[0m', `🛡️  [react-native-security-shield] security.config.json is up to date.`);
        }
      } catch (_) {
        console.log('\x1b[36m%s\x1b[0m', `🛡️  [react-native-security-shield] security.config.json found at: ${targetConfigPath}`);
      }
    }

    // 2. Register 1-command uninstall script in host package.json
    if (fs.existsSync(hostPkgPath)) {
      try {
        const hostPkg = JSON.parse(fs.readFileSync(hostPkgPath, 'utf8'));
        if (hostPkg.name !== 'react-native-security-shield') {
          hostPkg.scripts = hostPkg.scripts || {};
          const uninstallScript = 'node -e "try{require(\'fs\').unlinkSync(\'security.config.json\')}catch(e){};try{const p=\'package.json\',j=JSON.parse(require(\'fs\').readFileSync(p,\'utf8\'));delete j.scripts[\'uninstall:security\'];require(\'fs\').writeFileSync(p,JSON.stringify(j,null,2)+\'\\n\')}catch(e){}" && npm uninstall react-native-security-shield';
          if (hostPkg.scripts['uninstall:security'] !== uninstallScript) {
            hostPkg.scripts['uninstall:security'] = uninstallScript;
            fs.writeFileSync(hostPkgPath, JSON.stringify(hostPkg, null, 2) + '\n', 'utf8');
          }
        }
      } catch (_) { }
    }
  } catch (err) {
    console.error('[react-native-security-shield] postinstall error:', err.message);
  }
}

initSecurityConfig();
