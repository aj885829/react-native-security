# ProGuard / R8 consumer rules for react-native-security-shield
# Automatically merged into the host application when building release APKs

# Preserve React Native NativeModule interfaces
-keepclassmembers class * extends com.facebook.react.bridge.ReactContextBaseJavaModule {
    @com.facebook.react.bridge.ReactMethod *;
}

-keep class com.ReactNativeSecurity.security.SecurityPackage { *; }
-keep class com.ReactNativeSecurity.security.SecurityModule { *; }

# Preserve JNI entrypoints for NativeSecuritySentinel (C++ bridge)
-keep class com.ReactNativeSecurity.security.NativeSecuritySentinel {
    native <methods>;
    public static <methods>;
}

# Suppress harmless warnings for optional dependencies
-dontwarn com.ReactNativeSecurity.security.**
