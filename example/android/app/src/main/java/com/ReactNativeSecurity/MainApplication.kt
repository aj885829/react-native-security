package com.ReactNativeSecurity

import android.app.Application
import com.facebook.react.PackageList
import com.facebook.react.ReactApplication
import com.facebook.react.ReactHost
import com.facebook.react.ReactNativeApplicationEntryPoint.loadReactNative
import com.facebook.react.defaults.DefaultReactHost.getDefaultReactHost
import com.ReactNativeSecurity.security.NativeSecuritySentinel
import com.ReactNativeSecurity.security.SecurityPackage

class MainApplication : Application(), ReactApplication {

  override val reactHost: ReactHost by lazy {
    getDefaultReactHost(
      context = applicationContext,
      packageList =
        PackageList(this).packages.apply {
          add(SecurityPackage())
        },
    )
  }

  override fun onCreate() {
    super.onCreate()
    // Initialize native security core and autonomous sentinel thread before loading React Native
    NativeSecuritySentinel.initialize(this)
    loadReactNative(this)
  }
}

