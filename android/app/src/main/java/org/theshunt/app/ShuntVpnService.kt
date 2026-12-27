package org.theshunt.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.theshunt.mobile.Engine
import org.theshunt.mobile.Mobile
import org.theshunt.mobile.Platform
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/** What the UI shows: running or not, last error. */
object VpnState {
    val running = MutableStateFlow(false)
    val error = MutableStateFlow<String?>(null)
    /**
     * The start failed after the TUN was up: no engine reads it, so every app is offline
     * (fail closed) until a start works or the user switches the VPN off. [running] is false then.
     */
    val blocked = MutableStateFlow(false)
    @Volatile var engine: Engine? = null
    /** The kind of the real network now ("wifi", "mobile", "ethernet" or ""), for the defense's network class. */
    @Volatile var link = ""
    /** A start reached the service in this process (it may still be connecting). */
    val starting = MutableStateFlow(false)
    var startRequested by starting::value
    /** Android's own kill switch: always-on VPN with "block connections without VPN". */
    val alwaysOn = MutableStateFlow(false)
    val lockdown = MutableStateFlow(false)
    /** Android's "Private DNS" (DoT) is active: it bypasses the VPN's DNS. */
    val privateDns = MutableStateFlow(false)
    /**
     * The Private DNS setting itself: "off", "opportunistic" ("Automatic", Android's default) or "hostname" (a
     * provider); "" = not readable. Different from [privateDns]: with "Automatic" Android probes encrypted DNS
     * (port 853) on the real network when the VPN switches on or the network changes, even if the DNS server
     * knows no DoT and the setting is never "active" (lab AN08).
     */
    val privateDnsMode = MutableStateFlow("")

    fun refreshPrivateDnsMode(ctx: Context) {
        // unset = Android's default, which is "Automatic"
        privateDnsMode.value = try {
            android.provider.Settings.Global.getString(ctx.contentResolver, "private_dns_mode") ?: "opportunistic"
        } catch (e: Exception) { "" }
    }
    /** The running service, to ask it again: the user turns always-on on while it runs. */
    @Volatile var service: VpnService? = null

    /** Brings the status notification up to date (panic, pass, kill switch). */
    fun refreshNotification() {
        (service as? ShuntVpnService)?.notifyStatus()
    }

    /** Re-reads the kill switch (the UI calls this while it is visible). */
    fun refreshKillSwitch() {
        val s = service ?: return
        alwaysOn.value = s.isAlwaysOn
        lockdown.value = s.isLockdownEnabled
    }

    val isRunning: StateFlow<Boolean> get() = running
}

/**
 * One TUN for all apps; the Go core splits the traffic per app across the
 * tunnels (see mobile/mobile.go). The Shunt itself is excluded from its own
 * VPN, so the core's outgoing sockets (WireGuard, direct route) go out over
 * the real network without a loop.
 */
class ShuntVpnService : VpnService() {

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            // the one place every "off" goes through (switch, tiles, notification): not during
            // panic, that is lifted first (PIN, PanicReleaseActivity)
            if (Panic.on.value) {
                Log.i(TAG, "stop refused: panic is on")
                if (VpnState.engine == null && !VpnState.blocked.value && !VpnState.startRequested) stopSelf(startId) else notifyStatus()
                return START_STICKY
            }
            stopForGood()
            stopSelf(startId) // not if a newer start came in meanwhile
            return START_NOT_STICKY
        }
        // not the user but Android (null) or our guard brings the VPN back
        val again = intent == null || intent.action == ACTION_AGAIN
        // the guard asks until it has our TUN: a start that is at work already is enough
        if (intent?.action == ACTION_AGAIN && (VpnState.engine != null || VpnState.blocked.value || starts.get() > 0)) return START_STICKY
        // a foreground service with a status notification: Android does not
        // stop it to save memory, and the user sees that the VPN runs
        VpnState.startRequested = true
        goForeground(T("Starting…"))
        // null intent: restarted by the system or always-on VPN. On the
        // worker: endpoint lookups and list downloads take a moment, and
        // start/stop must not overlap.
        starts.incrementAndGet()
        val guard = intent?.extras?.getBinder(EXTRA_GUARD)
        worker.execute { try { startEngine(again, guard) } finally { starts.decrementAndGet() } }
        return START_STICKY
    }

    /**
     * Starts the VPN, or restarts it with the settings of now. A restart keeps the TUN (its own
     * settings never change), and so does a start after a crash, with the copy of the [guard]
     * (its binder). A new one established while the old one is up is nearly as good, but not
     * quite: Android takes the old one out of the network a few ms before it sets the routes of
     * the new one, and what an app sends in between goes out directly (Android 15: in 4 of 10 restarts).
     *
     * The old engine stops before the new one starts: two at once would share ports, sockets,
     * the openvpn/tor processes and the work folder. Until the new one reads the TUN, packets
     * wait there (or are dropped and sent again by the apps).
     *
     * [again]: the process died and the VPN comes back by itself. After several crashes in a row
     * the core stays off and the TUN blocks, until the user tries again.
     */
    private fun startEngine(again: Boolean, guard: IBinder?) {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val crashed = again && firstStart && Crashes.tooMany(this)
        if (!again || !firstStart) Crashes.reset(this)
        firstStart = false
        if (crashed) {
            runCatching { use(present(cm, guard) ?: establish(cm)) }
            return startFailed(IllegalStateException(T("The Shunt crashed several times in a row and is no longer started by itself.")))
        }
        val pfd: ParcelFileDescriptor
        val settings: Settings
        val conf: String
        try {
            settings = Store.load(this)
            // tunnels whose keys this phone cannot open (key store key gone): the core does
            // not get them and their apps block (Settings.withoutLocked), the VPN still comes up
            settings.tunnels.filter { it.locked }.takeIf { it.isNotEmpty() }?.let { l ->
                Log.w(TAG, "locked tunnels (keys not readable on this phone), their routes block: ${l.joinToString { it.name }}")
            }
            conf = settings.coreJson(this)
            pfd = present(cm, guard) ?: establish(cm)
        } catch (e: Exception) {
            // Android keeps the old TUN when establish() fails, and so do we. Without one (settings
            // not readable on the first start) try to get one, to block with it
            if (tun == null) runCatching { use(present(cm, guard) ?: establish(cm)) }
            return startFailed(e)
        }
        val old = tun
        if (pfd !== old) use(pfd)
        closeEngine()
        if (pfd !== old) runCatching { old?.close() }
        fresh = false
        try {
            runCatching { Mobile.setTimezone(java.util.TimeZone.getDefault().id) } // log times in local time
            // panic: the core blocks from its first packet on; until it runs, nobody reads the TUN
            VpnState.engine = Mobile.start(pfd.fd.toLong(), PanicLogic.coreConfig(conf, Panic.on.value), CorePlatform(cm, packageManager))
            Panic.sync() // switched on or lifted while the core started
            // every real network, not the default one: our own default network is this VPN,
            // so a default network callback never saw Wi-Fi <-> mobile data
            val real = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build()
            netCallback = NetWatch(cm).also { cm.registerNetworkCallback(real, it) }
            VpnState.error.value = null
            VpnState.running.value = true
            VpnState.blocked.value = false
            VpnState.service = this
            VpnState.refreshKillSwitch()
            Panic.refresh()
            notifyStatus()
            Watchdog.setWanted(this, true)
            watchdog.post(pushWatchdog)
            Defense.apply(this, VpnState.engine!!, settings)
            // changed while the old engine was still stopping: applyRules had no engine then
            Store.load(this).let { if (it != settings) applyRules(this, it) }
            // filter lists: start with what is on disk, then refresh (also
            // without network the VPN must come up at once)
            if (Blocklists.refresh(this, settings.allFilterLists())) applyRules(this, Store.load(this))
            Defense.refreshLists(this, VpnState.engine)
        } catch (e: Exception) {
            closeEngine()
            startFailed(e)
        }
    }

    /** The TUN that is up already, null if none is: this process' own, or after a crash the copy of the [guard]. */
    private fun present(cm: ConnectivityManager, guard: IBinder?): ParcelFileDescriptor? {
        // a failed engine may still read it
        if (tun != null && VpnState.engine == null && !fresh) return null
        val t = tun ?: guard?.let { Guard.take(it) } ?: return null
        if (tunUp(t) != true) {
            if (t !== tun) t.close()
            return null
        }
        cm.activeNetwork?.let { setUnderlyingNetworks(arrayOf(it)) }
        return t
    }

    /** The TUN from now on; the guard gets a copy, which keeps it up when this process dies. */
    private fun use(pfd: ParcelFileDescriptor) {
        tun = pfd
        fresh = true
        Guard.hold(this, pfd)
    }

    /** The TUN for all apps. Throws when Android gives none. */
    private fun establish(cm: ConnectivityManager): ParcelFileDescriptor {
        val b = Builder()
            .setSession("The Shunt")
            .setMtu(1280)
            .addAddress("10.111.0.2", 24)
            .addAddress("fd11:5ee:bad:c0de::2", 64)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .addDnsServer(Mobile.DNSAddr)
            .addDisallowedApplication(packageName)
        b.setBlocking(false)
        // tell Android which real network carries the VPN, so apps see
        // whether it is Wi-Fi or (metered) mobile data
        cm.activeNetwork?.let { b.setUnderlyingNetworks(arrayOf(it)) }
        b.setMetered(false) // follows the underlying network's meteredness
        return b.establish() ?: throw IllegalStateException("VPN permission missing")
    }

    /** After a failed start: what is up stays up, so that a failure never opens the way past the VPN. */
    private fun startFailed(e: Exception) {
        Log.e(TAG, "start failed", e)
        val why = e.message ?: e.toString()
        VpnState.startRequested = false
        if (VpnState.engine != null) { // a restart that did not get as far as the new TUN
            VpnState.error.value = T("The restart failed, the VPN keeps running with the old settings: {error}", "error" to why)
            notifyStatus()
            return
        }
        VpnState.error.value = why
        VpnState.running.value = false
        if (tun == null) { // there never was a TUN: nothing to hold the apps back with
            stopEngine()
            notifyStatus() // shows the error; the service may end now
            stopForeground(STOP_FOREGROUND_DETACH)
            return
        }
        // fail closed
        VpnState.blocked.value = true
        VpnState.service = this
        notifyStatus()
        Watchdog.setWanted(this, true) // if the process dies, the TUN goes with it
        watchdog.removeCallbacks(pushWatchdog) // still posted when a new try got no TUN
        watchdog.post(pushWatchdog)
    }

    /**
     * Follows the real default network (The Shunt is outside its own VPN,
     * so this is Wi-Fi or mobile data). Changes come in bursts – Wi-Fi up,
     * then validated, then addresses – so they are settled for a second
     * before WireGuard gets new sockets (Wi-Fi <-> mobile data).
     */
    private inner class NetWatch(private val cm: ConnectivityManager) : ConnectivityManager.NetworkCallback() {
        private val main = Handler(Looper.getMainLooper())
        private var applied: Network? = null
        private var appliedAddrs: Set<String> = emptySet()
        private var appliedLink: String? = null
        private var appliedWifiKey = ""
        /** What the core knows as the network now (its handle, its addresses); 0 = nothing yet. */
        @Volatile private var appliedId = 0L
        private var appliedNet = NetId()
        /** The core was told that the network is gone; the next [settle] says what comes now. */
        @Volatile private var left = false
        private val netLock = Any()
        /** The network the system uses now (we are not in our own VPN, so it is a real one). */
        private fun active(): Network? = cm.activeNetwork?.takeIf {
            cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true
        }
        private fun addrsOf(n: Network?): Set<String> =
            n?.let { cm.getLinkProperties(it) }?.linkAddresses?.map { it.address.hostAddress ?: "" }?.toSet() ?: emptySet()
        private val settle = Runnable {
            val n = active()
            val addrs = addrsOf(n)
            setUnderlyingNetworks(n?.let { arrayOf(it) })
            if (applied != null && n != null && (n != applied || (appliedAddrs.isNotEmpty() && addrs != appliedAddrs))) VpnState.engine?.networkChanged()
            if (n != null) { applied = n; appliedAddrs = addrs }
            VpnState.privateDns.value = n?.let { cm.getLinkProperties(it) }?.isPrivateDnsActive == true
            // the kind of network for link:wifi / link:mobile routes (and network profiles)
            val link = linkOf(n?.let { cm.getNetworkCapabilities(it) })
            // the Wi-Fi name only as a hash and only from Pro on (Defense.ssidFor): a change between two Wi-Fis re-rates too
            val st = if (link == "wifi" || link != appliedLink) Store.load(this@ShuntVpnService) else null
            val id = n?.networkHandle ?: 0L
            val net = NetId.of(n?.let { cm.getLinkProperties(it) })
            val wifiId = st?.let { Defense.ssidFor(this@ShuntVpnService, it, link) }?.takeIf { it.isNotEmpty() }?.let { Defense.wifiId(it) }.orEmpty()
            // under the lock: [leave] runs on another thread and has to name the network the core knows
            synchronized(netLock) { if (left || link != appliedLink || wifiId != appliedWifiKey || id != appliedId || net != appliedNet) {
                VpnState.engine?.let {
                    left = false
                    // the core gets the ids, never the name (Wi-Fi profiles hold ids)
                    it.setNetworkInfo(id, link, wifiId, net.routes, net.key)
                    appliedLink = link; appliedWifiKey = wifiId; appliedId = id; appliedNet = net; VpnState.link = link
                    Defense.network(this@ShuntVpnService, it, st ?: Store.load(this@ShuntVpnService), link)
                }
            } }
            notifyStatus()
        }

        /**
         * The network the core counts on is not the one in use any more: tell it at once, the rest
         * follows in a second. Tunnels that were paused there are in use again, and what may only
         * go over Wi-Fi (or mobile data) is blocked until then.
         */
        private fun leave() = synchronized(netLock) {
            if (appliedId != 0L && !left) {
                left = true
                VpnState.engine?.networkLost(appliedId)
            }
        }

        /**
         * The Wi-Fi in use got other addresses or another gateway: that can be another network. The core
         * hears it at once, so a tunnel that pauses here is in use again until its server has answered anew.
         */
        private fun readdressed(network: Network, lp: LinkProperties) = synchronized(netLock) {
            val net = NetId.of(lp)
            if (network.networkHandle == appliedId && appliedLink == "wifi" && !left && net != appliedNet) VpnState.engine?.let {
                it.setNetworkInfo(appliedId, "wifi", appliedWifiKey, net.routes, net.key)
                appliedNet = net
            }
        }

        private fun linkOf(caps: NetworkCapabilities?): String = when {
            caps == null -> ""
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "mobile"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            else -> ""
        }

        /** Any change of any real network: look again a moment later (changes come in bursts). */
        private fun later() {
            if (applied != null && active() != applied) leave()
            main.removeCallbacks(settle)
            main.postDelayed(settle, 1000)
        }

        override fun onAvailable(network: Network) {
            if (applied == null) applied = active() // the one the VPN started on
            later()
        }

        override fun onLost(network: Network) {
            if (network.networkHandle == appliedId) leave()
            later()
        }
        override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
            readdressed(network, lp)
            later()
        }
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = later() // e.g. metered

        fun stop() = main.removeCallbacks(settle)
    }

    private fun goForeground(text: String) {
        val n = notification(text)
        if (Build.VERSION.SDK_INT >= 34) startForeground(NOTIFY_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        else startForeground(NOTIFY_ID, n)
    }

    /** Updates the status notification: protected / panic / pass / blocked / off. */
    internal fun notifyStatus() {
        val e = VpnState.engine
        val ov = e?.status()?.let { org.json.JSONObject(it).optJSONObject("override") }
        val blocked = e == null && VpnState.blocked.value
        val text = when {
            blocked -> T("No internet: the VPN could not start, everything is blocked. Error: {error}", "error" to (VpnState.error.value ?: "?"))
            e == null && VpnState.startRequested -> T("Starting…") // a restart between the old and the new engine
            e == null && Panic.on.value -> T("PANIC is on, but NOTHING is blocked: the VPN does not run. Open the app.")
            e == null -> VpnState.error.value?.let { T("Error: {error}", "error" to it) } ?: T("Off")
            ov?.optBoolean("panic") == true -> T("PANIC – everything blocked")
            (ov?.optLong("pass_left") ?: 0) > 0 -> T("PASS – unprotected")
            !VpnState.lockdown.value -> T("On – no kill switch (Android VPN settings)")
            else -> T("Protected")
        }
        getSystemService(NotificationManager::class.java).notify(NOTIFY_ID, notification(text, if (e == null) 0 else activeTunnels(e), blocked))
    }

    private fun activeTunnels(e: Engine): Int =
        runCatching { VpnTileLogic.workingTunnels(org.json.JSONObject(e.status())) }.getOrDefault(0)

    private fun notification(text: String, active: Int = 0, blocked: Boolean = false): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        if (nm.getNotificationChannel(CHANNEL) == null) {
            nm.createNotificationChannel(NotificationChannel(CHANNEL, T("VPN status"), NotificationManager.IMPORTANCE_LOW))
        }
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), flags)
        val inPanic = Panic.on.value
        val action = { title: String, i: PendingIntent -> Notification.Action.Builder(null, title, i) }
        // on at once, also on the lock screen; it never switches off
        val panic = PendingIntent.getBroadcast(this, 1, Intent(this, PanicReceiver::class.java).setAction(PanicReceiver.ACTION_ON).addFlags(Intent.FLAG_RECEIVER_FOREGROUND), flags)
        val release = PendingIntent.getActivity(this, 4, Panic.release(this), flags)
        // off only on an unlocked phone
        val stop = if (Build.VERSION.SDK_INT >= 31) {
            action(T("Stop"), PendingIntent.getService(this, 2, Intent(this, ShuntVpnService::class.java).setAction(ACTION_STOP), flags)).setAuthenticationRequired(true)
        } else action(T("Stop"), PendingIntent.getActivity(this, 2, Intent(this, StopActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), flags))
        val retry = PendingIntent.getForegroundService(this, 3, Intent(this, ShuntVpnService::class.java), flags)
        return Notification.Builder(this, CHANNEL)
            .apply { if (active > 0) setSmallIcon(StatusIcon.create(active)) else setSmallIcon(R.drawable.ic_notify) }
            .setContentTitle("The Shunt")
            .setContentText(text)
            .apply { if (blocked) setStyle(Notification.BigTextStyle().bigText(text)) }
            .setContentIntent(open)
            .setOngoing(true)
            .setShowWhen(false)
            // everything is blocked already: offer a new start instead of panic
            .apply {
                if (blocked) addAction(action(T("Try again"), retry).build())
                else if (!inPanic) addAction(action(T("Panic"), panic).build())
                addAction(if (inPanic) action(T("Lift panic"), release).build() else stop.build())
            }
            .build()
    }

    /** Keeps the watchdog job in the future while the VPN runs. */
    private val watchdog = Handler(Looper.getMainLooper())
    private var pushes = 0L
    private val pushWatchdog = object : Runnable {
        override fun run() {
            Watchdog.push(this@ShuntVpnService)
            // the tunnel count in the status bar icon: tunnels come and go without an event of ours
            if (++pushes % (NOTIFY_REFRESH_MS / Watchdog.PUSH_MS) == 0L) notifyStatus()
            watchdog.postDelayed(this, Watchdog.PUSH_MS)
        }
    }

    /**
     * The user (or another VPN app) ends the VPN. A start that is still at work on the worker
     * may switch the watchdog on and post its notification after this: both are undone behind it.
     */
    private fun stopForGood() {
        Watchdog.setWanted(this, false)
        Guard.release(this) // now, not only behind a start at work: a crash from here on must not bring the VPN back
        VpnState.startRequested = false
        worker.execute {
            stopEngine()
            VpnState.error.value = null
            if (!VpnState.startRequested) { // no newer start waits
                Watchdog.setWanted(this, false)
                getSystemService(NotificationManager::class.java).cancel(NOTIFY_ID)
            }
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    /** Ends the engine and what belongs to it; the TUN stays up (and blocks while nothing reads it). */
    private fun closeEngine() {
        watchdog.removeCallbacks(pushWatchdog)
        (netCallback as? NetWatch)?.stop()
        netCallback?.let {
            runCatching { (getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager).unregisterNetworkCallback(it) }
        }
        netCallback = null
        val e = VpnState.engine
        VpnState.engine = null
        e?.stop()
        VpnState.link = ""
    }

    /** Ends everything, the TUN too: from here on apps go out without the VPN. */
    private fun stopEngine() {
        closeEngine()
        VpnState.service = null
        Guard.release(this) // first: its copy would keep the TUN up
        tun?.close()
        tun = null
        VpnState.running.value = false
        VpnState.blocked.value = false
    }

    override fun onRevoke() { // another VPN took over, or the user switched it off
        stopForGood()
        super.onRevoke()
        if (Panic.on.value) Panic.takeBack(applicationContext)
    }

    override fun onDestroy() {
        VpnState.startRequested = false // a newer start sets it again; left on, the watchdog and panic would wait for a start that never comes
        worker.execute { stopEngine() }
        super.onDestroy()
    }

    private class CorePlatform(private val cm: ConnectivityManager, private val pm: PackageManager) : Platform {
        /** Package name of a UID for the defense's events (worker thread of the core, not the packet path). */
        override fun appName(uid: Long): String = try {
            pm.getPackagesForUid(uid.toInt())?.firstOrNull() ?: ""
        } catch (e: Exception) {
            ""
        }

        /**
         * Owner of a connection: -1 unknown (INVALID_UID), -2 the lookup threw. The core asks
         * again after a miss and logs the misses as counts (mobile.go ownerLookup), so nothing
         * is logged here: no addresses or ports reach the log.
         */
        override fun ownerUid(proto: Long, srcIP: String, srcPort: Long, dstIP: String, dstPort: Long): Long = try {
            cm.getConnectionOwnerUid(
                proto.toInt(),
                InetSocketAddress(InetAddress.getByName(srcIP), srcPort.toInt()),
                InetSocketAddress(InetAddress.getByName(dstIP), dstPort.toInt()),
            ).toLong().coerceAtLeast(-1)
        } catch (e: Exception) {
            -2
        }

        /** Ties a socket of the core to one network; false when the phone has left it (then nothing is sent). */
        override fun bindSocket(network: Long, fd: Long): Boolean = try {
            ParcelFileDescriptor.fromFd(fd.toInt()).use { Network.fromNetworkHandle(network).bindSocket(it.fileDescriptor) } // a copy of the fd: the same socket
            true
        } catch (e: Exception) {
            false
        }

        override fun log(msg: String) {
            Log.i(TAG, msg)
        }
    }

    companion object {
        private const val TAG = "Shunt"

        /** Start and stop run one after the other, off the main thread. */
        private val worker = Executors.newSingleThreadExecutor()

        // One VPN per process, whichever service instance started it; only
        // touched on the worker.
        private var tun: ParcelFileDescriptor? = null
        /** No engine was started on [tun] yet. */
        private var fresh = false
        private var netCallback: ConnectivityManager.NetworkCallback? = null
        /** Starts that wait or are at work on the worker. */
        private val starts = AtomicInteger()
        /** No start in this process yet; only touched on the worker. */
        private var firstStart = true

        /**
         * Whether Android still has our [tun] up (null: unknown). It takes it down when another VPN
         * app takes over or the user disconnects in Android's dialog. Not looked up by its address:
         * The Shunt in the work profile has the same.
         */
        fun tunUp(tun: ParcelFileDescriptor): Boolean? = try {
            GuardLogic.tunName(File("/proc/self/fdinfo/${tun.fd}").readText())?.let { NetworkInterface.getByName(it)?.isUp == true }
        } catch (e: Exception) {
            Log.w(TAG, "TUN state unknown", e)
            null
        }

        const val ACTION_STOP = "org.theshunt.app.STOP"
        private const val ACTION_AGAIN = "org.theshunt.app.AGAIN"
        private const val EXTRA_GUARD = "guard"
        const val CHANNEL = "status"
        const val NOTIFY_ID = 1
        const val NOTIFY_REFRESH_MS = 10 * 60_000L

        /**
         * Always startForegroundService: a plain startService from the background (watchdog
         * job, process start after a crash) is refused ("app is in background",
         * BackgroundServiceStartNotAllowedException on Android 12/13). Starting a foreground
         * service from the background is allowed for an app the user granted the VPN
         * (ACTIVATE_VPN app op), also from Android 12 on; onStartCommand goes foreground at once.
         */
        fun start(ctx: Context) {
            ctx.startForegroundService(Intent(ctx, ShuntVpnService::class.java))
            VpnState.startRequested = true // already now: a second start meanwhile (panic, watchdog) is not needed
        }

        /**
         * After the process died: like [start], but it counts as a crash and does nothing when the
         * VPN is there already. The guard's process calls it with its [guard] binder, over which
         * the new process gets the TUN.
         */
        fun startAgain(ctx: Context, guard: IBinder? = null) {
            val i = Intent(ctx, ShuntVpnService::class.java).setAction(ACTION_AGAIN)
            if (guard != null) i.putExtras(Bundle().apply { putBinder(EXTRA_GUARD, guard) })
            ctx.startForegroundService(i)
        }
        fun stop(ctx: Context) = ctx.startService(Intent(ctx, ShuntVpnService::class.java).setAction(ACTION_STOP))

        /** Applies changed app rules to the running core without dropping the VPN. */
        fun applyRules(ctx: Context, s: Settings): String? {
            val e = VpnState.engine ?: return null
            return try {
                e.setRules(s.coreJson(ctx)); Defense.apply(ctx, e, s); null
            } catch (ex: Exception) {
                ex.message
            }
        }
    }
}
