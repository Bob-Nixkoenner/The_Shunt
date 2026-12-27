package org.theshunt.app

import android.app.Activity
import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.UserManager
import android.util.Log
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext

/** Device admin with one single right (res/xml/device_admin.xml): lock the screen. Not in the Play version. */
class LockAdmin : DeviceAdminReceiver()

/**
 * "Also lock the screen" on panic, off by default. The switch is Android's own: on = The Shunt is
 * a device admin. After DevicePolicyManager.lockNow Android wants the PIN, pattern or password,
 * no fingerprint or face.
 */
object LockScreen {
    private fun admin(ctx: Context) = ComponentName(ctx, LockAdmin::class.java)
    private fun dpm(ctx: Context) = ctx.getSystemService(DevicePolicyManager::class.java)

    /** Not in the Play version (no receiver in its manifest), not in a work profile (it would lock only that). */
    fun available(ctx: Context): Boolean {
        val pm = ctx.packageManager
        if (!pm.hasSystemFeature(PackageManager.FEATURE_DEVICE_ADMIN)) return false
        if (Build.VERSION.SDK_INT >= 30 && ctx.getSystemService(UserManager::class.java)?.isManagedProfile == true) return false
        return runCatching { pm.getReceiverInfo(admin(ctx), 0) }.isSuccess
    }

    fun on(ctx: Context) = runCatching { dpm(ctx).isAdminActive(admin(ctx)) }.getOrDefault(false)

    /** Android's own question, with what the app may do then. */
    fun request(ctx: Context) = Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN)
        .putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, admin(ctx))
        .putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION, T("PANIC then also locks the screen. The Shunt gets this one right only: it cannot erase the phone or change its PIN."))

    fun off(ctx: Context) { runCatching { dpm(ctx).removeActiveAdmin(admin(ctx)) } }

    /** Locks the screen if the user switched that on; never fails, panic itself is done already. */
    fun lock(ctx: Context) {
        if (!on(ctx)) return
        runCatching { dpm(ctx).lockNow() }.onFailure { Log.w("Shunt", "panic: screen not locked: ${it.javaClass.simpleName}") }
    }
}

@Composable
fun LockScreenRow() {
    val ctx = LocalContext.current
    if (!remember { LockScreen.available(ctx) }) return
    val started = rememberStarted()
    var on by remember { mutableStateOf(LockScreen.on(ctx)) }
    var refused by remember { mutableStateOf(false) }
    LaunchedEffect(started) { if (started) on = LockScreen.on(ctx) } // changed in Android's settings meanwhile
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        on = LockScreen.on(ctx)
        refused = it.resultCode != Activity.RESULT_OK && !on
    }
    SwitchRow("Also lock the screen", on, { want ->
        when {
            want -> runCatching { ask.launch(LockScreen.request(ctx)) }.onFailure { refused = true }
            Panic.on.value -> ctx.startActivity(Panic.release(ctx)) // not while panic is on
            else -> { LockScreen.off(ctx); on = false }
        }
    }, desc = "On PANIC the screen locks, and Android then asks for the PIN, pattern or password instead of the fingerprint.")
    Hint("For this The Shunt becomes a “device admin app” in Android, with the one right to lock the screen. Android uninstalls such an app only after that is switched off: here, or in Android's settings under Security → Device admin apps.")
    if (refused) Hint("Not switched on: you declined, or this phone's administration (work phone) does not allow it.")
}
