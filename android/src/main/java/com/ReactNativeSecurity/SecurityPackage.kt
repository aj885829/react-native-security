package com.ReactNativeSecurity

import com.facebook.react.ReactPackage
import com.facebook.react.bridge.NativeModule
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.uimanager.ViewManager
import com.ReactNativeSecurity.security.SecurityModule

@Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
class SecurityPackage : ReactPackage {
    @Deprecated("Deprecated in ReactPackage", ReplaceWith("createNativeModules(reactContext)"))
    override fun createNativeModules(reactContext: ReactApplicationContext): List<NativeModule> {
        return listOf(SecurityModule(reactContext))
    }

    override fun createViewManagers(reactContext: ReactApplicationContext): List<ViewManager<*, *>> {
        return emptyList()
    }
}

