package com.ReactNativeSecurity.security

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.display.DisplayManager
import android.provider.Settings
import android.view.Display

data class RemoteAccessCheckResult(
    val isRemoteAccessDetected: Boolean,
    val isScreenSharing: Boolean,
    val activePackages: List<String>,
    val indicators: List<String>,
    val scanStatus: String = "SUCCESS",
    val scanSuccessful: Boolean = true,
    val failedChecks: List<String> = emptyList(),
    val isIndeterminate: Boolean = false
)

class RemoteAccessDetection(private val context: Context) {

    companion object {
        // High-risk remote access tools commonly used in Indian fintech/UPI social engineering scams
        private val REMOTE_DESKTOP_PACKAGES = arrayOf(
            // AnyDesk
            "com.anydesk.anydeskandroid",
            "com.anydesk.adcontrol.ad1",
            // TeamViewer
            "com.teamviewer.teamviewer.market.mobile",
            "com.teamviewer.host.market",
            "com.teamviewer.quicksupport.market",
            "com.teamviewer.quicksupport.market.samsung",
            "com.teamviewer.quicksupport.market.huawei",
            // RustDesk
            "com.carriez.flutter_hbb",
            "com.carusto.rustdesk",
            // AirDroid
            "com.sand.airdroid",
            "com.sand.airmirror",
            // Splashtop
            "com.splashtop.sos",
            "com.splashtop.remote.pad.v2",
            "com.splashtop.remote",
            "com.splashtop.remote.pad",
            // LogMeIn
            "com.logmein.joinme",
            "com.logmein.ignite",
            // VNC
            "com.realvnc.viewer.android",
            "com.iiordanov.freebVNC",
            // Other Remote Support
            "com.remoteutilities.viewer",
            "com.zoho.assist",
            "com.zoho.assist.agent",
            "com.bomgar.android.bomgarclient",
            "org.remotedroid.client",
            // Additional Remote Desktop
            "com.google.chromeremotedesktop",
            "com.microsoft.rdc.androidx",
            "com.idrive.remote.desktop",
            // SMS & Notification Forwarders (Fraud / OTP Interception)
            "com.frzinapps.smsforward",
            "com.ssj.forwarder.base",
            "com.gawk.smsforwarder"
        )
    }

    fun checkRemoteAccess(): RemoteAccessCheckResult {
        val indicators = mutableListOf<String>()
        val foundPackages = mutableListOf<String>()
        val failedChecks = mutableListOf<String>()
        var isSharing = false

        // 1. Check for installed remote access applications
        val pm = context.packageManager
        for (pkg in REMOTE_DESKTOP_PACKAGES) {
            try {
                pm.getPackageInfo(pkg, 0)
                foundPackages.add(pkg)
                indicators.add("REMOTE_ACCESS_APP_INSTALLED_$pkg")
            } catch (_: PackageManager.NameNotFoundException) {
            } catch (e: SecurityException) {
                if (!failedChecks.contains("PACKAGE_VISIBILITY_RESTRICTED")) {
                    failedChecks.add("PACKAGE_VISIBILITY_RESTRICTED")
                }
            } catch (_: Exception) {}
        }

        // 2. Check for active accessibility services from remote control packages
        try {
            val enabledServices = Settings.Secure.getString(
                context.contentResolver,
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
            ) ?: ""
            if (enabledServices.isNotEmpty()) {
                for (pkg in REMOTE_DESKTOP_PACKAGES) {
                    if (enabledServices.contains(pkg)) {
                        if (!foundPackages.contains(pkg)) {
                            foundPackages.add(pkg)
                        }
                        indicators.add("ACTIVE_REMOTE_CONTROL_ACCESSIBILITY_$pkg")
                    }
                }
            }
        } catch (_: Exception) {}

        // 3. Check for active secondary/virtual screen projection (Screen mirroring / AirPlay / Miracast / Cast)
        try {
            val dm = context.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
            val displays = dm?.displays ?: emptyArray()
            for (display in displays) {
                if (display.displayId != Display.DEFAULT_DISPLAY) {
                    val flags = display.flags
                    val isPresentation = (flags and Display.FLAG_PRESENTATION) != 0
                    val isPrivate = (flags and Display.FLAG_PRIVATE) != 0
                    val displayName = display.name ?: ""

                    isSharing = true
                    indicators.add("ACTIVE_VIRTUAL_DISPLAY_${display.displayId}_NAME_${displayName}_FLAGS_${flags}")
                }
            }
        } catch (e: Exception) {
            failedChecks.add("DISPLAY_SERVICE_CHECK_FAILED")
        }

        val isCompromised = foundPackages.isNotEmpty() || isSharing
        val scanStatus = if (failedChecks.isEmpty()) "SUCCESS" else "PARTIAL"

        return RemoteAccessCheckResult(
            isRemoteAccessDetected = isCompromised,
            isScreenSharing = isSharing,
            activePackages = foundPackages,
            indicators = indicators,
            scanStatus = scanStatus,
            scanSuccessful = true,
            failedChecks = failedChecks,
            isIndeterminate = false
        )
    }
}
