package org.theshunt.app

import android.appwidget.AppWidgetManager
import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import android.widget.Toast
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import org.json.JSONObject

/** What panic shows and what a tap does; no Android in here, see PanicTest. */
object PanicLogic {
    enum class State {
        /** Panic off, no VPN: a tap starts it blocked. */ VPN_OFF,
        /** Panic off, the VPN is up. */ READY,
        /** Panic on, the VPN comes up (in panic). */ STARTING,
        /** Panic on and everything is blocked. */ ACTIVE,
        /** Panic on, but no VPN is there to block anything. */ NOT_BLOCKING,
    }

    enum class Action { TURN_ON, RELEASE, OPEN_APP }

    /**
     * [stored]: panic is on in the settings; [enginePanic]: the running core says it blocks.
     * ACTIVE only when something really blocks: the core in panic, or a TUN nobody reads
     * ([blocked] after a failed start, or [running] without an engine while it restarts).
     */
    fun state(stored: Boolean, engine: Boolean, enginePanic: Boolean, running: Boolean, blocked: Boolean, starting: Boolean): State = when {
        !stored -> if (running || blocked) State.READY else State.VPN_OFF
        blocked -> State.ACTIVE
        engine -> if (enginePanic) State.ACTIVE else State.NOT_BLOCKING
        running -> State.ACTIVE
        starting -> State.STARTING
        else -> State.NOT_BLOCKING
    }

    /** A tap on widget, tile or notification: never lifts panic, at most it leads to the release (which asks for the PIN). */
    fun action(s: State): Action = when (s) {
        State.VPN_OFF, State.READY -> Action.TURN_ON
        State.STARTING, State.ACTIVE -> Action.RELEASE
        State.NOT_BLOCKING -> Action.OPEN_APP // tries again there, with Android's VPN question if needed
    }

    /** "Tap twice": the second tap must come within [ARM_MS]. [armedAt] null: no first tap yet. */
    fun fires(twice: Boolean, armedAt: Long?, now: Long) = !twice || (armedAt != null && now - armedAt in 0..ARM_MS)

    const val ARM_MS = 3000L

    /** The core's config with its start option "panic": it blocks from the first packet on. */
    fun coreConfig(conf: String, panic: Boolean): String = if (panic) JSONObject(conf).put("panic", true).toString() else conf

    /** Whether panic had to start the VPN: its release then switches the VPN off again. */
    fun startedVpn(engine: Boolean, blocked: Boolean, starting: Boolean, wanted: Boolean) = !engine && !blocked && !starting && !wanted
}

/**
 * Panic: everything blocked until someone who knows the phone's PIN, pattern or password
 * lifts it. Kept on the phone (stored before it takes effect), so it survives a restart of the
 * VPN, of the app and of the phone. Everything switches it on through [turnOn], which never
 * toggles; the only caller of [turnOff] is [PanicReleaseActivity], after the PIN.
 */
object Panic {
    private const val TAG = "Shunt"
    private const val PREFS = "panic"
    private const val KEY_ON = "on"
    private const val KEY_STARTED_VPN = "started_vpn"
    private const val KEY_TWICE = "widget_twice"
    private const val TAKE_BACK_EVERY_MS = 30_000L

    /** Held while the stored switch and the core's one change, so that they never end up different. */
    private val lock = Any()
    /** Only for [refresh]: the core's answer may take a moment, and switching on must never wait for it. */
    private val showLock = Any()
    private val _on = MutableStateFlow(false)
    private val _state = MutableStateFlow(PanicLogic.State.VPN_OFF)

    /** Panic is switched on (it may not block yet, see [state]). */
    val on: StateFlow<Boolean> = _on
    /** What to show: "active" only while something blocks. */
    val state: StateFlow<PanicLogic.State> = _state

    /** At process start, before any service, tile or widget runs. */
    fun init(ctx: Context) {
        _on.value = stored(ctx)
        refresh()
    }

    /** The stored switch, read anew when another process changed it: [GuardService] has no [on]. */
    @Suppress("DEPRECATION")
    fun stored(ctx: Context) = runCatching { ctx.getSharedPreferences(PREFS, Context.MODE_MULTI_PROCESS).getBoolean(KEY_ON, false) }.getOrDefault(false)

    /** Keeps [state] and the widget up to date while the process lives. */
    fun watch(ctx: Context, scope: CoroutineScope) {
        scope.launch { combine(on, VpnState.running, VpnState.blocked, VpnState.starting) { _, _, _, _ -> }.collect { refresh() } }
        scope.launch { state.collect { PanicWidget.update(ctx) } }
    }

    /** Asks the core what it does and updates [state]. */
    fun refresh(): PanicLogic.State = synchronized(showLock) {
        val e = VpnState.engine
        val enginePanic = _on.value && e != null &&
            runCatching { JSONObject(e.status()).optJSONObject("override")?.optBoolean("panic") }.getOrNull() == true
        PanicLogic.state(_on.value, e != null, enginePanic, VpnState.running.value, VpnState.blocked.value, VpnState.starting.value)
            .also { _state.value = it }
    }

    /** What a tap on widget, tile or notification does now. */
    fun action(): PanicLogic.Action = if (_on.value) PanicLogic.action(refresh()) else PanicLogic.Action.TURN_ON

    /** Gives a running core the stored switch; also called right after a start (panic may have come meanwhile). */
    fun sync() = synchronized(lock) { VpnState.engine?.setPanic(_on.value) ?: Unit }

    /**
     * Blocks everything now. Never toggles; called again it only tries to start a VPN that is
     * missing. Returns what came out: NOT_BLOCKING when Android gives no VPN (not allowed yet).
     */
    fun turnOn(ctx: Context): PanicLogic.State {
        synchronized(lock) {
            if (!_on.value) {
                val started = PanicLogic.startedVpn(VpnState.engine != null, VpnState.blocked.value, VpnState.startRequested, Watchdog.wanted(ctx))
                val saved = prefs(ctx).edit().putBoolean(KEY_ON, true).putBoolean(KEY_STARTED_VPN, started).commit()
                if (!saved) Log.e(TAG, "panic: could not be stored, it holds only until the app restarts")
                _on.value = true
            }
            sync()
            VpnState.engine?.pass(0) // else a pass that still runs would open everything on release
        }
        start(ctx)
        VpnState.refreshNotification()
        // not when nothing blocks: the user must see that, and allow the VPN
        return refresh().also { if (it != PanicLogic.State.NOT_BLOCKING) LockScreen.lock(ctx) }
    }

    /** Starts the VPN (in panic) when none is up or when one is just being switched off. */
    private fun start(ctx: Context) {
        val up = VpnState.engine != null || VpnState.blocked.value
        if (up && Watchdog.wanted(ctx)) return
        if (!up && VpnState.startRequested) return
        // prepare: null = allowed; it ends the VPN of another app, which is what panic wants
        if (!Consent.given(ctx) || runCatching { VpnService.prepare(ctx) == null }.getOrDefault(false).not()) {
            Log.w(TAG, "panic: Android has not allowed the VPN, nothing blocks")
            return
        }
        try {
            ShuntVpnService.start(ctx)
        } catch (e: Exception) {
            Log.e(TAG, "panic: VPN start refused", e)
        }
    }

    /** Lifts panic. Only for [PanicReleaseActivity], after the phone's PIN, pattern or password. */
    fun turnOff(ctx: Context) {
        val stop = synchronized(lock) {
            val started = prefs(ctx).getBoolean(KEY_STARTED_VPN, false)
            prefs(ctx).edit().putBoolean(KEY_ON, false).remove(KEY_STARTED_VPN).commit()
            _on.value = false
            sync()
            started
        }
        // back to how it was: a VPN that only panic switched on goes off again
        val up = VpnState.engine != null || VpnState.blocked.value || VpnState.startRequested
        if (!up) ctx.getSystemService(NotificationManager::class.java).cancel(ShuntVpnService.NOTIFY_ID) // "nothing is blocked" of a failed start
        else if (stop && !VpnState.alwaysOn.value) ShuntVpnService.stop(ctx)
        else VpnState.refreshNotification()
        refresh()
    }

    private var lastTakeBack: Long? = null

    /**
     * Android ended our VPN during panic (another VPN app, or "Disconnect" in Android's VPN
     * dialog): take it back a moment later, as long as Android still allows us the VPN. Not at
     * once twice in a row: two apps would take it from each other without end; then the
     * watchdog's job does it.
     */
    fun takeBack(ctx: Context) {
        Handler(Looper.getMainLooper()).postDelayed({
            if (!_on.value) return@postDelayed
            val now = SystemClock.elapsedRealtime()
            if (lastTakeBack?.let { now - it < TAKE_BACK_EVERY_MS } == true) return@postDelayed Watchdog.push(ctx)
            lastTakeBack = now
            Watchdog.restartIfNeeded(ctx, "panic, VPN revoked")
        }, 1000)
    }

    fun release(ctx: Context) = Intent(ctx, PanicReleaseActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

    fun widgetTwice(ctx: Context) = prefs(ctx).getBoolean(KEY_TWICE, false)
    fun setWidgetTwice(ctx: Context, on: Boolean) = prefs(ctx).edit().putBoolean(KEY_TWICE, on).apply()

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}

/**
 * Not exported. Panic on from the notification and the widget; and after a reboot or an app
 * update the VPN comes back while panic is on, also without Android's always-on.
 */
class PanicReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        when (intent.action) {
            ACTION_ON -> turnOn(ctx)
            ACTION_TAP -> tap(ctx)
            Intent.ACTION_BOOT_COMPLETED, Intent.ACTION_MY_PACKAGE_REPLACED -> {
                if (Panic.on.value) Watchdog.restartIfNeeded(ctx, "panic, ${intent.action}")
                PanicWidget.update(ctx)
            }
        }
    }

    private fun turnOn(ctx: Context) {
        if (Panic.turnOn(ctx) == PanicLogic.State.NOT_BLOCKING) {
            Toast.makeText(ctx.applicationContext, T("PANIC could not block: open The Shunt and allow the VPN."), Toast.LENGTH_LONG).show()
        }
    }

    /** A tap on the widget's button. The widget may show an old state: when panic is on already, only its picture is renewed. */
    private fun tap(ctx: Context) {
        val now = SystemClock.elapsedRealtime()
        if (Panic.action() != PanicLogic.Action.TURN_ON) {
            PanicWidget.update(ctx)
        } else if (PanicLogic.fires(Panic.widgetTwice(ctx), PanicWidget.armedAt, now)) {
            PanicWidget.armedAt = null
            turnOn(ctx)
            PanicWidget.update(ctx)
        } else {
            PanicWidget.armedAt = now
            PanicWidget.update(ctx)
            // no goAsync(): Android delivers the next broadcast only after this one is finished, so
            // the second tap would come too late. If the process dies before the button is back to
            // normal, only its picture is old: a tap then counts as the first one
            val app = ctx.applicationContext
            Handler(Looper.getMainLooper()).postDelayed({
                if (PanicWidget.armedAt == now) { PanicWidget.armedAt = null; PanicWidget.update(app) }
            }, PanicLogic.ARM_MS)
        }
    }

    companion object {
        const val ACTION_ON = "org.theshunt.app.PANIC_ON"
        const val ACTION_TAP = "org.theshunt.app.PANIC_TAP"
    }
}

/** Settings tab: the widget, and what panic can and cannot do. */
@Composable
fun PanicSection() {
    val ctx = LocalContext.current
    var twice by remember { mutableStateOf(Panic.widgetTwice(ctx)) }
    val secure = remember { ctx.getSystemService(KeyguardManager::class.java).isDeviceSecure }
    val widgets = remember { AppWidgetManager.getInstance(ctx) }
    Section("Panic") {
        Hint("PANIC blocks everything at once: from the button at the top, the quick settings tile, the notification or the widget, also on a locked phone. It stays on when the app or the phone restarts. Only the phone's PIN, pattern or password lifts it.")
        if (!secure) Hint("This phone has no screen lock, so anyone can lift panic. Set a PIN, pattern or password in Android's settings.")
        if (widgets?.isRequestPinAppWidgetSupported == true) {
            ShuntButton("Add PANIC widget", { widgets.requestPinAppWidget(ComponentName(ctx, PanicWidget::class.java), null, null) }, kind = Tone.Bad)
        } else {
            Hint("The PANIC widget: press and hold the home screen, choose “Widgets” and drag The Shunt's one out.")
        }
        SwitchRow("Widget: tap twice", twice, { twice = it; Panic.setWidgetTwice(ctx, it) }, desc = "Against taps by accident: the second tap must follow within 3 seconds.")
        LockScreenRow()
        Hint(PANIC_LIMITS)
    }
}

/** T() finds it as the text of the hint above and of the panic banner. */
val PANIC_LIMITS get() = T("An app cannot stop someone who holds the unlocked phone from force-stopping or uninstalling it, or from taking away its VPN in Android's settings. With “Always-on VPN” and “Block connections without VPN” the phone then stays offline as long as nobody switches those two off.")
