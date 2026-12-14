package com.ReactNativeSecurity.security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.os.Build
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Locale

data class IntegrityCheckResult(
    val isValid: Boolean,
    val signatureHash: String,
    val installerPackage: String?,
    val violations: List<String>,
    val scanStatus: String = "SUCCESS",
    val scanSuccessful: Boolean = true,
    val failedChecks: List<String> = emptyList(),
    val isIndeterminate: Boolean = false,
    val bundleChecksum: String = "",
    val isDebugSigned: Boolean = false
)

class IntegrityChecker(private val context: Context) {

    /**
     * Verifies package name, app signing certificate SHA-256, debug certificate re-signing,
     * installer source, and Hermes/JS bundle cryptographic checksum.
     */
    fun verifyIntegrity(
        expectedSignatureHash: String? = null,
        expectedPackageName: String? = null,
        allowedInstallers: List<String>? = null,
        expectedBundleChecksum: String? = null,
        allowDebugKey: Boolean = false
    ): IntegrityCheckResult {
        val violations = mutableListOf<String>()
        val failedChecks = mutableListOf<String>()

        // 1. Package Name Verification
        val currentPackageName = context.packageName
        if (!expectedPackageName.isNullOrEmpty() && currentPackageName != expectedPackageName) {
            violations.add("PACKAGE_NAME_MISMATCH: expected $expectedPackageName, got $currentPackageName")
        }

        // 2. Signing Certificate Hash (SHA-256)
        val currentSignatureHash = getAppSignatureSHA256(failedChecks)
        if (!expectedSignatureHash.isNullOrEmpty()) {
            val normalizedExpected = expectedSignatureHash.replace(":", "").uppercase(Locale.ROOT)
            val normalizedCurrent = currentSignatureHash.replace(":", "").uppercase(Locale.ROOT)
            if (normalizedCurrent != normalizedExpected) {
                violations.add("SIGNATURE_MISMATCH: expected $expectedSignatureHash, got $currentSignatureHash")
            }
        }

        // 3. Debug Keystore / Unauthorized Re-signing Check
        val isDebuggable = (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val isDebugSigned = isSignedWithDebugKey(failedChecks)
        if (!allowDebugKey && !isDebuggable && isDebugSigned) {
            violations.add("REPACKAGED_WITH_DEBUG_KEY: App is signed with an untrusted debug certificate")
        }

        // 4. Installer Verification
        val installerPackage = getInstallerPackage(failedChecks)
        if (allowedInstallers != null && allowedInstallers.isNotEmpty()) {
            if (installerPackage == null || !allowedInstallers.contains(installerPackage)) {
                violations.add("UNAUTHORIZED_INSTALLER: $installerPackage")
            }
        }

        // 5. Debuggable check
        if (isDebuggable) {
            violations.add("APP_IS_DEBUGGABLE")
        }

        // 6. JavaScript / Hermes Bundle Checksum Verification
        val currentBundleChecksum = getBundleChecksum(failedChecks)
        if (!expectedBundleChecksum.isNullOrEmpty()) {
            val normalizedExpected = expectedBundleChecksum.trim().uppercase(Locale.ROOT)
            val normalizedCurrent = currentBundleChecksum.trim().uppercase(Locale.ROOT)
            if (normalizedCurrent.isEmpty()) {
                violations.add("BUNDLE_TAMPERED: Assets bundle missing or unreadable")
            } else if (normalizedCurrent != normalizedExpected) {
                violations.add("BUNDLE_HASH_MISMATCH: expected $expectedBundleChecksum, got $currentBundleChecksum")
            }
        }

        val hasEssentialFailure = failedChecks.contains("SIGNATURE_EXTRACTION_FAILED")
        val scanStatus = when {
            hasEssentialFailure -> "FAILED"
            failedChecks.isNotEmpty() -> "PARTIAL"
            else -> "SUCCESS"
        }
        val scanSuccessful = !hasEssentialFailure
        val isIndeterminate = hasEssentialFailure

        return IntegrityCheckResult(
            isValid = violations.isEmpty(),
            signatureHash = currentSignatureHash,
            installerPackage = installerPackage,
            violations = violations,
            scanStatus = scanStatus,
            scanSuccessful = scanSuccessful,
            failedChecks = failedChecks,
            isIndeterminate = isIndeterminate,
            bundleChecksum = currentBundleChecksum,
            isDebugSigned = isDebugSigned
        )
    }

    /**
     * Extracts SHA-256 fingerprint of the app's signing certificate
     */
    fun getAppSignatureSHA256(failedChecks: MutableList<String>? = null): String {
        return try {
            val signatures = getSignatures()
            if (signatures.isNotEmpty()) {
                val cert = signatures[0].toByteArray()
                val md = MessageDigest.getInstance("SHA-256")
                val digest = md.digest(cert)
                bytesToHex(digest)
            } else {
                failedChecks?.add("SIGNATURE_EXTRACTION_FAILED")
                "NO_SIGNATURE_FOUND"
            }
        } catch (e: Exception) {
            failedChecks?.add("SIGNATURE_EXTRACTION_FAILED")
            "SIGNATURE_CALCULATION_ERROR"
        }
    }

    /**
     * Inspects signing certificates to determine if the APK is signed with a standard debug certificate
     */
    fun isSignedWithDebugKey(failedChecks: MutableList<String>? = null): Boolean {
        return try {
            val signatures = getSignatures()
            if (signatures.isEmpty()) {
                failedChecks?.add("NO_SIGNATURES_TO_VERIFY")
                return false
            }
            val cf = CertificateFactory.getInstance("X.509")
            for (sig in signatures) {
                val cert = cf.generateCertificate(ByteArrayInputStream(sig.toByteArray())) as? X509Certificate
                val subject = cert?.subjectX500Principal?.name ?: ""
                val issuer = cert?.issuerX500Principal?.name ?: ""
                if (subject.contains("Android Debug", ignoreCase = true) ||
                    subject.contains("AndroidDebugKey", ignoreCase = true) ||
                    issuer.contains("Android Debug", ignoreCase = true)
                ) {
                    return true
                }
            }
            false
        } catch (e: Exception) {
            failedChecks?.add("DEBUG_KEY_CHECK_EXCEPTION")
            false
        }
    }

    companion object {
        @Volatile
        private var cachedBundleChecksum: String? = null
    }

    /**
     * Calculates SHA-256 hash of the bundled JavaScript / Hermes bytecode (assets/index.android.bundle)
     */
    fun getBundleChecksum(failedChecks: MutableList<String>? = null): String {
        cachedBundleChecksum?.let { cached ->
            if (cached.isNotEmpty()) return cached
        }
        return try {
            context.assets.open("index.android.bundle").use { inputStream ->
                val md = MessageDigest.getInstance("SHA-256")
                val buffer = ByteArray(65536)
                var bytesRead: Int
                while (inputStream.read(buffer).also { bytesRead = it } != -1) {
                    md.update(buffer, 0, bytesRead)
                }
                val checksum = bytesToHex(md.digest())
                cachedBundleChecksum = checksum
                checksum
            }
        } catch (e: Exception) {
            // In development mode with Metro, index.android.bundle is served over network
            failedChecks?.add("BUNDLE_NOT_IN_ASSETS")
            ""
        }
    }

    @Suppress("DEPRECATION")
    private fun getSignatures(): Array<Signature> {
        return try {
            val pm = context.packageManager
            val packageName = context.packageName

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val packageInfo = pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                val signingInfo = packageInfo.signingInfo ?: return emptyArray()
                if (signingInfo.hasMultipleSigners()) {
                    signingInfo.apkContentsSigners
                } else {
                    signingInfo.signingCertificateHistory
                }
            } else {
                val packageInfo = pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES)
                packageInfo.signatures ?: emptyArray()
            }
        } catch (e: Exception) {
            emptyArray()
        }
    }

    @Suppress("DEPRECATION")
    fun getInstallerPackage(failedChecks: MutableList<String>? = null): String? {
        return try {
            val pm = context.packageManager
            val packageName = context.packageName
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val sourceInfo = pm.getInstallSourceInfo(packageName)
                sourceInfo.installingPackageName ?: sourceInfo.initiatingPackageName
            } else {
                pm.getInstallerPackageName(packageName)
            }
        } catch (e: Exception) {
            failedChecks?.add("INSTALLER_LOOKUP_FAILED")
            null
        }
    }

    private fun bytesToHex(bytes: ByteArray): String {
        val hexChars = "0123456789ABCDEF"
        val result = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val i = b.toInt() and 0xFF
            result.append(hexChars[i shr 4])
            result.append(hexChars[i and 0x0F])
        }
        return result.toString()
    }
}
