# ProGuard / R8 consumer rules for react-native-security-shield
# Automatically merged into the host application when building release APKs

# Keep only ReactPackage instantiation entrypoint
-keep class com.ReactNativeSecurity.SecurityPackage {
    public <init>();
}

# Keep only RN NativeModule constructor, name, and @ReactMethod entrypoints;
# internal fields, helpers, and detector classes remain obfuscable by R8.
-keep class com.ReactNativeSecurity.security.SecurityModule {
    public <init>(com.facebook.react.bridge.ReactApplicationContext);
    public java.lang.String getName();
    @com.facebook.react.bridge.ReactMethod <methods>;
}

# Preserve only native JNI method names bound to libnative_security.so
-keep class com.ReactNativeSecurity.security.NativeSecuritySentinel {
    native <methods>;
}

# Suppress harmless warnings for optional dependencies
-dontwarn com.ReactNativeSecurity.security.**
