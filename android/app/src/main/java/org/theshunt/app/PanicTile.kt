package org.theshunt.app

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/** Quick settings tile: panic on, at once and also on a locked phone. While it is on, a tap opens the release (PIN). */
class PanicTile : TileService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var watch: Job? = null

    override fun onStartListening() {
        watch?.cancel()
        watch = scope.launch { Panic.state.collect { show(it) } }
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
        when (Panic.action()) {
            PanicLogic.Action.TURN_ON -> if (Panic.turnOn(this) == PanicLogic.State.NOT_BLOCKING) open(Intent(this, MainActivity::class.java))
            PanicLogic.Action.RELEASE -> open(Panic.release(this))
            PanicLogic.Action.OPEN_APP -> open(Intent(this, MainActivity::class.java))
        }
    }

    private fun show(s: PanicLogic.State) {
        qsTile?.apply {
            state = if (s == PanicLogic.State.ACTIVE) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
            subtitle = when (s) {
                PanicLogic.State.VPN_OFF -> T("VPN off")
                PanicLogic.State.READY -> T("off")
                PanicLogic.State.STARTING -> T("Starting…")
                PanicLogic.State.ACTIVE -> T("everything blocked")
                PanicLogic.State.NOT_BLOCKING -> T("NOT blocked")
            }
            if (Build.VERSION.SDK_INT >= 30) stateDescription = subtitle
            updateTile()
        }
    }

    /** Android asks to unlock a locked phone first. */
    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun open(i: Intent) {
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
        } else {
            @Suppress("DEPRECATION") startActivityAndCollapse(i)
        }
    }
}
