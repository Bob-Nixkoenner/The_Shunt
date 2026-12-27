package org.theshunt.app

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.app.StatusBarManager
import android.content.ComponentName
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import androidx.annotation.RequiresApi
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** What the VPN tile shows and does; no Android in here, see VpnTileTest. */
object VpnTileLogic {
    enum class State { OFF, STARTING, ON, BLOCKED, UNAVAILABLE }
    enum class Action { NONE, START, STOP, OPEN_APP, RELEASE }

    /**
     * What is up comes first: a VPN that Android started (always-on) shows as on and can be
     * switched off, also without a tunnel. [running] stays true during a restart.
     */
    fun state(running: Boolean, blocked: Boolean, starting: Boolean, consent: Boolean, hasTunnel: Boolean): State = when {
        blocked -> State.BLOCKED
        running -> State.ON
        starting -> State.STARTING
        !consent || !hasTunnel -> State.UNAVAILABLE
        else -> State.OFF
    }

    /**
     * What a tap does. [prepared] (VpnService.prepare) is only asked when the tap would start:
     * for an app the user allowed before, asking already ends the VPN of another app.
     */
    fun tap(s: State, prepared: () -> Boolean): Action = when (s) {
        State.OFF -> if (prepared()) Action.START else Action.OPEN_APP
        State.ON -> Action.STOP
        State.STARTING -> Action.NONE
        State.BLOCKED, State.UNAVAILABLE -> Action.OPEN_APP
    }

    /** During panic switching off is no way out: the tap leads to the release (PIN). Starting is fine, the VPN comes up blocked. */
    fun inPanic(a: Action) = if (a == Action.STOP) Action.RELEASE else a

    /** Protection off only by who can unlock the phone; on from the lock screen is fine. */
    fun needsUnlock(a: Action, locked: Boolean, secure: Boolean) = a == Action.STOP && (locked || secure)

    /** The core's status in short: [special] = panic or pass, the tile must not look like normal protection. */
    data class On(val panic: Boolean, val pass: Boolean, val tunnels: Int) {
        val special get() = panic || pass
    }

    fun on(status: JSONObject): On {
        val ov = status.optJSONObject("override")
        return On(ov?.optBoolean("panic") == true, (ov?.optLong("pass_left") ?: 0) > 0, workingTunnels(status))
    }

    /** Tunnels that work: up and answering, or asleep (on demand, made on first use). */
    fun workingTunnels(status: JSONObject): Int {
        val ts = status.optJSONArray("tunnels") ?: return 0
        return (0 until ts.length()).map { ts.getJSONObject(it) }.count { t ->
            val health = t.optJSONObject("health")?.optString("state")
            t.optBoolean("idle") || (t.optBoolean("up") && (health == "ok" || health == "idle"))
        }
    }
}

/**
 * Quick settings tile: VPN on/off, over the same service calls as the switch in the app (the
 * service keeps [Watchdog.wanted]). Not an "active" tile on purpose: Android asks it each time
 * the panel opens and starts the process for it, so it is right after a crash or a reboot too,
 * where an active tile would keep showing the last state the dead process sent. While the panel
 * is open it follows [VpnState].
 */
class VpnTile : TileService() {
    private data class Face(val state: VpnTileLogic.State, val warn: Boolean, val subtitle: String)

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var watch: Job? = null

    override fun onStartListening() {
        watch?.cancel()
        watch = scope.launch {
            var shown: Face? = null
            combine(VpnState.running, VpnState.blocked, VpnState.starting) { r, b, s -> Triple(r, b, s) }.collectLatest {
                while (true) { // tunnels, panic and pass change without an event of ours
                    val f = withContext(Dispatchers.IO) { face() }
                    if (f != shown) { show(f); shown = f }
                    delay(REFRESH_MS)
                }
            }
        }
    }

    override fun onStopListening() {
        watch?.cancel()
        watch = null
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    override fun onClick() {
        scope.launch {
            val s = withContext(Dispatchers.IO) { state() }
            val action = VpnTileLogic.tap(s) { runCatching { VpnService.prepare(this@VpnTile) == null }.getOrDefault(false) }
                .let { if (Panic.on.value) VpnTileLogic.inPanic(it) else it }
            if (VpnTileLogic.needsUnlock(action, isLocked, isSecure)) {
                // the VPN may have failed (blocked) while the phone was being unlocked: that is not switched off here
                unlockAndRun { if (VpnState.running.value && !VpnState.blocked.value) act(action) }
            } else act(action)
        }
    }

    private fun act(a: VpnTileLogic.Action) {
        when (a) {
            VpnTileLogic.Action.NONE -> {}
            VpnTileLogic.Action.OPEN_APP -> openApp()
            VpnTileLogic.Action.RELEASE -> openApp(Panic.release(this))
            VpnTileLogic.Action.STOP -> ShuntVpnService.stop(this)
            VpnTileLogic.Action.START -> try {
                ShuntVpnService.start(this)
            } catch (e: Exception) { // Android refused the start from here
                Log.w("Shunt", "tile: start failed", e)
                openApp()
            }
        }
    }

    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun openApp(i: Intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) {
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
        } else {
            @Suppress("DEPRECATION") startActivityAndCollapse(i)
        }
    }

    private fun state() = VpnTileLogic.state(
        VpnState.running.value, VpnState.blocked.value, VpnState.starting.value, Consent.given(this), Store.hasTunnels(this),
    )

    private fun face(): Face {
        val s = state()
        return when (s) {
            VpnTileLogic.State.OFF -> Face(s, false, T("Off"))
            VpnTileLogic.State.STARTING -> Face(s, false, T("Starting…"))
            VpnTileLogic.State.BLOCKED -> Face(s, true, T("Failed – no internet"))
            VpnTileLogic.State.UNAVAILABLE -> Face(s, false, if (Consent.given(this)) T("No tunnel") else T("Open the app first"))
            VpnTileLogic.State.ON -> {
                val on = runCatching { VpnState.engine?.status()?.let { VpnTileLogic.on(JSONObject(it)) } }.getOrNull()
                    ?: return Face(s, false, T("Starting…")) // a restart between the old and the new engine
                Face(s, on.special, when {
                    on.panic -> T("everything blocked")
                    on.pass -> T("PASS – unprotected")
                    else -> Tn(on.tunnels, "{n} tunnel ready", "{n} tunnels ready")
                })
            }
        }
    }

    private fun show(f: Face) {
        qsTile?.apply {
            // Android has no fourth state, and an unavailable tile takes no taps: blocked is
            // "inactive" with its own icon and text
            state = when (f.state) {
                VpnTileLogic.State.ON -> Tile.STATE_ACTIVE
                VpnTileLogic.State.UNAVAILABLE -> Tile.STATE_UNAVAILABLE
                else -> Tile.STATE_INACTIVE
            }
            icon = Icon.createWithResource(this@VpnTile, if (f.warn) R.drawable.ic_tile_vpn_warn else R.drawable.ic_notify)
            subtitle = f.subtitle
            // screen readers would say "off" for blocked and starting
            if (Build.VERSION.SDK_INT >= 30) stateDescription = f.subtitle
            updateTile()
        }
    }

    private companion object {
        const val REFRESH_MS = 2000L
    }
}

/** Settings tab: Android 13+ can put the tile into the quick settings itself (it asks the user). */
@RequiresApi(33)
@Composable
fun VpnTileSection() {
    val ctx = LocalContext.current
    var result by remember { mutableStateOf<String?>(null) }
    Section("Quick settings tile") {
        Hint("Switches the VPN on and off from the quick settings. Switching off on a locked phone asks to unlock it first.")
        ShuntButton("Add tile", {
            ctx.getSystemService(StatusBarManager::class.java).requestAddTileService(
                ComponentName(ctx, VpnTile::class.java), ctx.getString(R.string.vpn_tile),
                Icon.createWithResource(ctx, R.drawable.ic_notify), ctx.mainExecutor,
            ) { r ->
                result = when (r) {
                    StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED -> T("The tile was added.")
                    StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED -> T("The tile is already there.")
                    else -> T("The tile was not added. You can add it yourself: open the quick settings, tap the pencil and drag “Shunt VPN” up.")
                }
            }
        })
        result?.let { Hint(it) }
    }
}
