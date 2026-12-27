package org.theshunt.app

import android.app.Notification
import android.app.PendingIntent
import android.app.Service
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.ServiceInfo
import android.os.Binder
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Parcel
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.util.Log

/** When the VPN is started again after its process died; no Android in here, see GuardTest. */
object GuardLogic {
    /**
     * The guard's wait before it tries again, until the VPN is back. The first new try comes soon:
     * a start that Android gets before it has noticed the death is lost.
     */
    fun wait(tries: Int): Long = longArrayOf(300, 2_000, 5_000, 15_000).getOrElse(tries) { 60_000 }

    /** A process that died this soon after its start counts as a crash at the start. */
    const val QUICK_MS = 60_000L
    /** So many in a row, and the core is not started any more: everything stays blocked, with an error. */
    const val MAX_CRASHES = 4

    /** Crashes in a row now, with the one that made this start necessary; [since]: ms since the start before. */
    fun crashes(before: Int, since: Long): Int = if (since in 0 until QUICK_MS) before + 1 else 1

    fun giveUp(crashes: Int) = crashes >= MAX_CRASHES

    /** The interface behind a TUN's file descriptor, from its /proc/self/fdinfo; null: the kernel does not say. */
    fun tunName(fdinfo: String): String? = fdinfo.lineSequence().firstOrNull { it.startsWith("iff:") }?.substringAfter(':')?.trim()?.ifEmpty { null }
}

/** Counts the crashes in a row over the life of the process (main process only). */
object Crashes {
    private const val PREFS = "crashes"
    private const val KEY_COUNT = "count"
    private const val KEY_START = "start"

    /** First start in a new process, not asked for by the user: true = the core crashed too often, leave it. */
    fun tooMany(ctx: Context): Boolean {
        val now = SystemClock.elapsedRealtime()
        val p = prefs(ctx)
        val n = GuardLogic.crashes(p.getInt(KEY_COUNT, 0), now - p.getLong(KEY_START, Long.MAX_VALUE / 2))
        store(ctx, n, now)
        return GuardLogic.giveUp(n)
    }

    /** A start by the user, by Android after a reboot, or a restart: begin to count anew. */
    fun reset(ctx: Context) = store(ctx, 0, SystemClock.elapsedRealtime())

    // commit: it must be on disk before the core can crash
    private fun store(ctx: Context, n: Int, now: Long) {
        prefs(ctx).edit().putInt(KEY_COUNT, n).putLong(KEY_START, now).commit()
    }

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}

/**
 * The VPN's side of [GuardService]: gives it the TUN the VPN uses now. Without the guard (Android
 * refuses it, or it is just being restarted) the VPN runs as before, with [Watchdog] alone.
 */
object Guard {
    private const val TAG = "Shunt"
    private val lock = Any()
    private var tun: ParcelFileDescriptor? = null
    private var remote: IBinder? = null
    private var bound = false
    /** Dies with this process: that is how the guard learns of it. */
    private val life = Binder()

    private val conn = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, b: IBinder) = synchronized(lock) { if (bound) { remote = b; send() } }
        override fun onServiceDisconnected(name: ComponentName) = synchronized(lock) { remote = null } // Android starts it again
    }

    /** From now on [fd] survives this process. Replaces the one before, which may be closed after this. */
    fun hold(ctx: Context, fd: ParcelFileDescriptor) = synchronized(lock) {
        tun = fd
        if (remote != null) return@synchronized send()
        if (bound) return@synchronized // comes with onServiceConnected
        val app = ctx.applicationContext
        val i = Intent(app, GuardService::class.java)
        try {
            // started: it outlives this process. Bound: it is as important to Android as the VPN itself
            app.startService(i)
            bound = app.bindService(i, conn, Context.BIND_AUTO_CREATE)
        } catch (e: Exception) {
            Log.w(TAG, "guard: not started", e)
        }
    }

    /** The VPN ends on purpose: must run before the TUN is closed, else the guard would keep it up. */
    fun release(ctx: Context) = synchronized(lock) {
        val app = ctx.applicationContext
        tun = null
        remote?.let { r -> call(r, GuardService.RELEASE) {} }
        remote = null
        if (bound) runCatching { app.unbindService(conn) }
        bound = false
        // also when this process never held anything: the guard may still hold the TUN of the dead one
        runCatching { app.stopService(Intent(app, GuardService::class.java)) }
        Unit
    }

    private fun send() {
        val t = tun ?: return
        call(remote ?: return, GuardService.HOLD) {
            it.writeStrongBinder(life)
            it.writeFileDescriptor(t.fileDescriptor)
            // in the user's language now: loading the texts would take the small process some megabytes
            it.writeString(T("The VPN had stopped and is starting again. Until then everything is blocked."))
        }
    }

    /** For a process that starts after a crash: the TUN the guard kept up, null if it has none. */
    fun take(guard: IBinder): ParcelFileDescriptor? {
        var fd: ParcelFileDescriptor? = null
        call(guard, GuardService.TAKE, { fd = if (it.readInt() == 1) it.readFileDescriptor() else null }) {}
        return fd
    }

    /** Waits for the guard: when it returns, the guard has closed the TUN before. */
    private fun call(r: IBinder, code: Int, answer: (Parcel) -> Unit = {}, fill: (Parcel) -> Unit) {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        try {
            fill(data)
            if (r.transact(code, data, reply, 0)) answer(reply)
        } catch (e: Exception) { // it died: its copy of the TUN is closed with it
            Log.w(TAG, "guard: no answer", e)
        } finally {
            data.recycle()
            reply.recycle()
        }
    }
}

/**
 * A second, very small process (":guard", without the Go core) with a copy of the VPN's TUN.
 *
 * Why: when the VPN's process dies, its TUN closes, Android takes the VPN down and everything goes
 * out directly. START_STICKY does not help: Android's VPN code unbinds from the service as soon
 * as the TUN is gone, mostly before the ActivityManager has noticed the death. That unbind fails
 * (DeadObjectException), the service loses its process there, and the death that is then
 * noticed finds no service to restart.
 *
 * With the copy the TUN stays: nobody reads it, so everything is blocked instead of open. The
 * guard sees the death through a binder, starts the VPN again and holds the TUN until the new
 * process has taken it over. It does nothing while the VPN runs: no timer, no wakeup. If both
 * processes die, everything is open until Android restarts this one (sticky; the VPN code does
 * not bind it), see [processStarted]. [Watchdog]'s job stays the last resort.
 */
class GuardService : Service() {
    private val main = Handler(Looper.getMainLooper())
    /** The VPN's TUN; guarded by this. */
    private var tun: ParcelFileDescriptor? = null
    /** Alive as long as the VPN's process; guarded by this. */
    private var owner: IBinder? = null
    /** For the notification while the VPN's process is dead. */
    @Volatile private var text = ""
    private var tries = 0

    private val binder = object : Binder() {
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            if (getCallingUid() != Process.myUid()) return false
            when (code) {
                HOLD -> {
                    val life = data.readStrongBinder()
                    val fd = data.readFileDescriptor()
                    text = data.readString() ?: ""
                    hold(fd, life)
                }
                TAKE -> synchronized(this@GuardService) {
                    reply?.writeInt(if (tun != null) 1 else 0)
                    tun?.let { reply?.writeFileDescriptor(it.fileDescriptor) }
                }
                RELEASE -> release()
                else -> return super.onTransact(code, data, reply, flags)
            }
            return true
        }
    }

    override fun onBind(intent: Intent): IBinder = binder

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int) = START_STICKY

    @Synchronized
    private fun hold(fd: ParcelFileDescriptor, life: IBinder) {
        val old = tun
        tun = fd
        held = true
        old?.close()
        if (life != owner) {
            owner = life
            try {
                life.linkToDeath({ main.post { died(life) } }, 0)
            } catch (e: Exception) { // dead already
                main.post { died(life) }
            }
        }
        main.post { back() }
    }

    @Synchronized
    private fun release() {
        owner = null
        tun?.close()
        tun = null
    }

    @Synchronized private fun hasOwner() = owner != null
    /** We hold a TUN that Android has taken down. */
    @Synchronized private fun down() = tun?.let { ShuntVpnService.tunUp(it) } == false

    /** The process behind [life] is gone. An older one than the present, or one that released before: nothing to do. */
    private fun died(life: IBinder) {
        synchronized(this) {
            if (owner != life) return
            owner = null
        }
        lost()
    }

    private fun lost() {
        Log.w(TAG, "guard: the VPN's process died, starting it again")
        tries = 0
        main.removeCallbacks(again)
        again.run()
    }

    private val again: Runnable = object : Runnable {
        override fun run() {
            if (hasOwner()) return
            if (down()) return revoked()
            startVpn()
            foreground() // after the start, which is what matters; alone the guard would soon be stopped
            main.postDelayed(this, GuardLogic.wait(tries++))
        }
    }

    private fun startVpn() = try {
        ShuntVpnService.startAgain(this, binder)
    } catch (e: Exception) { // tried again
        Log.w(TAG, "guard: VPN start refused", e)
    }

    /** The new process has the TUN. */
    private fun back() {
        if (!hasOwner()) return
        main.removeCallbacks(again)
        stopForeground(STOP_FOREGROUND_DETACH) // the notification is the VPN's again (same id)
    }

    /**
     * While the VPN's process was dead, another VPN app took over or the user disconnected in
     * Android's dialog: Android has then taken our TUN down. Same as onRevoke in the VPN's process.
     */
    private fun revoked() {
        Log.w(TAG, "guard: Android took the VPN away meanwhile")
        release()
        if (!Panic.stored(this)) Watchdog.setWanted(this, false) // else its job takes the VPN back
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /** Under the VPN's notification id and in its channel: one notification, whoever of the two is there. */
    private fun foreground() {
        val n = Notification.Builder(this, ShuntVpnService.CHANNEL)
            .setSmallIcon(R.drawable.ic_notify)
            .setContentTitle("The Shunt")
            .setContentText(text)
            .setContentIntent(PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE))
            .setOngoing(true)
            .setShowWhen(false)
            .build()
        try {
            if (Build.VERSION.SDK_INT >= 34) startForeground(ShuntVpnService.NOTIFY_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
            else startForeground(ShuntVpnService.NOTIFY_ID, n)
        } catch (e: Exception) { // goes on in the background
            Log.w(TAG, "guard: not in the foreground", e)
        }
    }

    override fun onDestroy() {
        main.removeCallbacksAndMessages(null)
        release()
        super.onDestroy()
    }

    companion object {
        private const val TAG = "Shunt"
        /** This process had a TUN to hold: the VPN's process lives, or died only later. */
        @Volatile private var held = false

        /**
         * The guard's process starts: for the VPN's process, which then gives it the TUN at once,
         * or by Android after both died. Then the VPN is started again. Not in the service:
         * Android 11 starts the process for it but drops the service (the app counts as idle).
         */
        fun processStarted(ctx: Context) {
            Handler(Looper.getMainLooper()).postDelayed({
                if (held || !(Watchdog.wanted(ctx) || Panic.stored(ctx))) return@postDelayed
                Log.w(TAG, "guard: both processes had died, starting the VPN again")
                runCatching { ShuntVpnService.startAgain(ctx) }.onFailure { Log.w(TAG, "guard: VPN start refused", it) }
            }, 500)
        }

        const val HOLD = IBinder.FIRST_CALL_TRANSACTION
        const val RELEASE = IBinder.FIRST_CALL_TRANSACTION + 1
        const val TAKE = IBinder.FIRST_CALL_TRANSACTION + 2
    }
}
