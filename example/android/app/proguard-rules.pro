# Host app ProGuard / R8 hardening rules
# Keep only external RN/JNI bridge entrypoints; allow R8 to obfuscate all internal detectors.
-include ../../../android/proguard-hardened.pro
