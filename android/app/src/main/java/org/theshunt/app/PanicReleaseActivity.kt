package org.theshunt.app

import android.app.Activity
import android.app.AlertDialog
import android.app.KeyguardManager
import android.content.Intent
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.util.Log
import android.widget.Toast
import androidx.annotation.RequiresApi

/**
 * The only way out of panic: asks for the phone's PIN, pattern or password, also when the phone
 * is unlocked right now (it may have been handed over unlocked), and not for a fingerprint or
 * face, which can be forced. Android 10 has no such question without biometrics: its own
 * dialog may offer the fingerprint there. Cancelled or failed: panic stays.
 */
class PanicReleaseActivity : Activity() {
    private var confirming = false // Android's own confirm screen is open (survives a new process)
    private val cancel = CancellationSignal()

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        confirming = b?.getBoolean(KEY_CONFIRMING) ?: false
        if (!Panic.on.value) return finish()
        if (!confirming) window.decorView.post { if (!isFinishing) ask() }
    }

    override fun onSaveInstanceState(out: Bundle) {
        super.onSaveInstanceState(out)
        out.putBoolean(KEY_CONFIRMING, confirming)
    }

    override fun onDestroy() {
        cancel.cancel()
        super.onDestroy()
    }

    private fun ask() = when {
        !getSystemService(KeyguardManager::class.java).isDeviceSecure -> askWithoutLock()
        Build.VERSION.SDK_INT >= 30 -> askCredential()
        else -> askConfirm()
    }

    /** No PIN, pattern or password on this phone: nothing to ask for, so say it and take a confirmation. */
    private fun askWithoutLock() {
        AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setTitle(T("Lift panic?"))
            .setMessage(T("This phone has no screen lock, so anyone can lift panic. Set a PIN, pattern or password in Android's settings."))
            .setPositiveButton(T("Lift panic")) { _, _ -> released() }
            .setNegativeButton(T("Stay blocked")) { _, _ -> kept() }
            .setOnCancelListener { kept() }
            .show()
    }

    @RequiresApi(30)
    private fun askCredential() {
        try {
            BiometricPrompt.Builder(this)
                .setTitle(T("Lift panic?"))
                .setDescription(T("Everything is blocked until you enter the PIN, pattern or password of this phone."))
                .setAllowedAuthenticators(BiometricManager.Authenticators.DEVICE_CREDENTIAL)
                .build()
                .authenticate(cancel, mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) = released()
                    override fun onAuthenticationError(code: Int, msg: CharSequence) {
                        if (isFinishing || isDestroyed) return
                        // the prompt itself is not usable on this phone: Android's older screen, so nobody is locked out
                        if (code in UNUSABLE) askConfirm() else kept()
                    }
                })
        } catch (e: Exception) {
            Log.w("Shunt", "panic release: no credential prompt: ${e.javaClass.simpleName}")
            askConfirm()
        }
    }

    @Suppress("DEPRECATION") // the only one Android 10 has
    private fun askConfirm() {
        val i = getSystemService(KeyguardManager::class.java).createConfirmDeviceCredentialIntent(
            T("Lift panic?"), T("Everything is blocked until you enter the PIN, pattern or password of this phone."),
        ) ?: return kept()
        try {
            startActivityForResult(i, REQUEST)
            confirming = true
        } catch (e: Exception) {
            Log.w("Shunt", "panic release: no confirm screen: ${e.javaClass.simpleName}")
            kept()
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(request: Int, result: Int, data: Intent?) {
        super.onActivityResult(request, result, data)
        if (request != REQUEST) return
        confirming = false
        if (result == RESULT_OK) released() else kept()
    }

    private fun released() {
        Panic.turnOff(applicationContext)
        Toast.makeText(applicationContext, T("Panic lifted."), Toast.LENGTH_SHORT).show()
        finish()
    }

    private fun kept() {
        if (Panic.on.value) Toast.makeText(applicationContext, T("Not lifted: panic stays on."), Toast.LENGTH_SHORT).show()
        finish()
    }

    private companion object {
        const val REQUEST = 1
        const val KEY_CONFIRMING = "confirming"
        val UNUSABLE = setOf(
            BiometricPrompt.BIOMETRIC_ERROR_HW_UNAVAILABLE, BiometricPrompt.BIOMETRIC_ERROR_HW_NOT_PRESENT,
            BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS, BiometricPrompt.BIOMETRIC_ERROR_NO_DEVICE_CREDENTIAL,
        )
    }
}

/**
 * The notification's "Stop" before Android 12, which cannot ask for the unlock itself: only
 * with the lock screen gone. From Android 12 on the action asks (setAuthenticationRequired).
 */
class StopActivity : Activity() {
    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        getSystemService(KeyguardManager::class.java).let { km ->
            if (!km.isKeyguardLocked) return stop()
            km.requestDismissKeyguard(this, object : KeyguardManager.KeyguardDismissCallback() {
                override fun onDismissSucceeded() = stop()
                override fun onDismissCancelled() = finish()
                override fun onDismissError() = finish()
            })
        }
    }

    private fun stop() {
        ShuntVpnService.stop(this) // refused there while panic is on
        finish()
    }
}
