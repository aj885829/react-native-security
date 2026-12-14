# ==============================================================================
# Hardened R8 / ProGuard Configuration for Production React Native Apps
# Include in android/app/build.gradle -> buildTypes.release.proguardFiles:
#   proguardFiles getDefaultProguardFile("proguard-android-optimize.txt"),
#                 "proguard-rules.pro",
#                 "../../node_modules/react-native-security-shield/android/proguard-hardened.pro"
# (Ensure minifyEnabled true and shrinkResources true are enabled in release!)
# ==============================================================================

# 1. Flatten all non-kept package hierarchies into a single short package "a"
#    so classes appear as a.a, a.b, a.c, ... instead of readable app/library trees.
-repackageclasses 'a'
-allowaccessmodification
-useuniqueclassmembernames
-optimizationpasses 5

# 2. Replace real .kt / .java SourceFile names in stack traces & JADX with "a"
-renamesourcefileattribute a

# 3. Preserve ONLY attributes required for Gson/Retrofit/Moshi/Coroutines/RN reflection
-keepattributes Signature,InnerClasses,EnclosingMethod,SourceFile,LineNumberTable,*Annotation*,AnnotationDefault

# 4. Strip verbose Android runtime logs from release DEX bytecode
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int d(...);
    public static int i(...);
    public static int w(...);
}

# 5. Safe React Native, Hermes, Yoga, Fresco (com.facebook.*), Kotlin & Networking Guards
-keep,allowobfuscation @interface com.facebook.proguard.annotations.DoNotStrip
-keep @com.facebook.proguard.annotations.DoNotStrip class *
-keepclassmembers class * {
    @com.facebook.proguard.annotations.DoNotStrip *;
}
-keep @com.facebook.proguard.annotations.DoNotStripAny class * {
    *;
}
-keep @com.facebook.jni.annotations.DoNotStrip class *
-keepclassmembers class * {
    @com.facebook.jni.annotations.DoNotStrip *;
}
-keep @com.facebook.jni.annotations.DoNotStripAny class * {
    *;
}

-keep class * implements com.facebook.react.ReactPackage {
    public <init>();
}
-keep class * implements com.facebook.react.bridge.JavaScriptModule { *; }
-keep class * implements com.facebook.react.bridge.NativeModule { *; }
-keepclassmembers,includedescriptorclasses class * { native <methods>; }
-keepclassmembers class * extends com.facebook.react.bridge.ReactContextBaseJavaModule {
    public <init>(com.facebook.react.bridge.ReactApplicationContext);
    public java.lang.String getName();
    @com.facebook.react.bridge.ReactMethod <methods>;
}
-keepclassmembers class * {
    @com.facebook.react.uimanager.annotations.ReactProp <methods>;
    @com.facebook.react.uimanager.annotations.ReactPropGroup <methods>;
    @android.webkit.JavascriptInterface <methods>;
}

-dontwarn com.facebook.react.**
-keep,includedescriptorclasses class com.facebook.react.bridge.** { *; }
-keep,includedescriptorclasses class com.facebook.react.turbomodule.core.** { *; }
-keep,includedescriptorclasses class com.facebook.react.internal.turbomodule.core.** { *; }

# Hermes & JNI
-keep class com.facebook.jni.** { *; }

# Yoga layout engine
-keep,allowobfuscation @interface com.facebook.yoga.annotations.DoNotStrip
-keep @com.facebook.yoga.annotations.DoNotStrip class *
-keepclassmembers class * {
    @com.facebook.yoga.annotations.DoNotStrip *;
}

# Fresco image pipeline
-keep public class com.facebook.imageutils.** {
    public *;
}
-keepclassmembers class com.facebook.imagepipeline.** {
    native <methods>;
}
-keepclassmembers class com.facebook.fresco.** {
    native <methods>;
}
-dontwarn com.facebook.fresco.**
-dontwarn com.facebook.imagepipeline.**

# Preserve enums, Parcelables, and @Keep-annotated API models safely
-keepclassmembers enum * {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}
-keepclassmembers class * implements android.os.Parcelable {
    public static final android.os.Parcelable$Creator CREATOR;
}
-keep @androidx.annotation.Keep class *
-keepclassmembers class * {
    @androidx.annotation.Keep <fields>;
    @androidx.annotation.Keep <methods>;
}

# Okio / Unsafe / Kotlin Serialization / Coroutines / OkHttp
-keep class sun.misc.Unsafe { *; }
-dontwarn java.nio.file.*
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn javax.annotation.**
-dontwarn org.codehaus.mojo.animal_sniffer.**
-dontwarn kotlin.reflect.**
