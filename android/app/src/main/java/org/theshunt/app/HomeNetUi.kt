package org.theshunt.app

import android.Manifest
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import org.json.JSONObject
import org.theshunt.mobile.Mobile
import java.net.Inet4Address

/** One field of a tunnel's WireGuard file as a list ("allowed", "dns", "endpoints"); null = not a readable WireGuard file. */
private fun wgList(t: Tunnel?, key: String): List<String>? {
    if (t == null || t.isTor || t.isOpenVPN || t.locked) return null
    val a = runCatching { JSONObject(Mobile.checkWireGuard(t.conf)) }.getOrNull()?.optJSONArray(key) ?: return emptyList()
    return (0 until a.length()).map { a.getString(it) }
}

/** Ports tab: address ranges with a route of their own (HomeNet.kt). */
@Composable
fun DestRulesSection(settings: Settings, update: (Settings) -> Unit) {
    val c = LocalShunt.current
    val ctx = LocalContext.current
    // the index of the rule being edited, the size of the list = a new one
    var edit by remember { mutableStateOf<Int?>(null) }
    val allowed = remember(settings.tunnels) { settings.tunnels.associate { it.name to wgList(it, "allowed") } }
    val rules = settings.destRules
    Section("Devices at home through a tunnel") {
        Hint("For the printer, the NAS and other devices at home while you are on mobile data: their addresses always go through the tunnel you choose, whatever the app's own route. Blocked apps stay blocked.")
        if (settings.torAll && rules.isNotEmpty()) Hint("Everything goes through Tor right now: these rules rest.")
        for ((i, r) in rules.withIndex()) EdgeCard(if (r.route == "block") Tone.Bad else Tone.Ok) {
            HeadRow(
                start = { Text("${i + 1}. " + r.name.ifEmpty { r.ranges.first() }, fontWeight = FontWeight.Bold, color = c.text, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                end = {
                    Row(horizontalArrangement = Arrangement.spacedBy(Gap.sectionH)) {
                        if (i > 0) ShuntLink("Up", { update(settings.copy(destRules = rules.toMutableList().also { it.add(i - 1, it.removeAt(i)) })) })
                        ShuntLink("Change", { edit = i })
                        ShuntLink("Delete", { update(settings.copy(destRules = rules.filterIndexed { k, _ -> k != i })) }, color = c.bad)
                    }
                },
            )
            KV("to", r.ranges.joinToString(", "), mono = true)
            KV("ports", if (r.ports.isEmpty()) T("all") else r.ports.joinToString(", "), mono = r.ports.isNotEmpty())
            if (r.apps.isNotEmpty()) KV("apps", r.apps.joinToString(", ") { appLabel(ctx, it) })
            RouteTag(r.route)
            for ((text, args) in HomeNet.hints(rules, i, settings.defaultRoute) { allowed[it] }) Text(T(text, *args.toTypedArray()), color = c.warn, fontSize = 12.5.sp)
        }
        ShuntButton("Add addresses", { edit = rules.size }, enabled = settings.tunnels.isNotEmpty())
        if (settings.tunnels.isEmpty()) Hint("Import a tunnel first.")
    }
    edit?.let { i ->
        DestRuleDialog(rules.getOrNull(i), settings, onDone = { r ->
            edit = null
            if (r != null) update(settings.copy(destRules = if (i < rules.size) rules.toMutableList().also { it[i] = r } else rules + r))
        })
    }
}

private fun appLabel(ctx: Context, pkg: String): String =
    AppCache.apps?.find { it.pkg == pkg }?.label ?: runCatching { ctx.packageManager.let { it.getApplicationLabel(it.getApplicationInfo(pkg, 0)).toString() } }.getOrDefault(pkg)

@Composable
private fun DestRuleDialog(old: DestRule?, settings: Settings, onDone: (DestRule?) -> Unit) {
    val c = LocalShunt.current
    val ctx = LocalContext.current
    var name by remember { mutableStateOf(old?.name.orEmpty()) }
    var to by remember { mutableStateOf(old?.ranges?.joinToString(", ").orEmpty()) }
    var ports by remember { mutableStateOf(old?.ports?.joinToString(", ").orEmpty()) }
    var route by remember { mutableStateOf(old?.route ?: settings.tunnels.firstOrNull { !it.isTor }?.let { "tunnel:${it.name}" } ?: "direct") }
    var apps by remember { mutableStateOf(old?.apps ?: emptyList()) }
    var pick by remember { mutableStateOf(false) }
    val ranges = HomeNet.ranges(to)
    val portList = HomeNet.ports(ports)
    AlertDialog(
        onDismissRequest = { onDone(null) },
        title = { Text(if (old == null) T("Addresses through a tunnel") else T("Change the rule")) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(Gap.rows)) {
                OutlinedTextField(name, { name = it }, label = { Text(T("Name, e.g. printer (optional)")) }, singleLine = true)
                OutlinedTextField(to, { to = it }, label = { Text(T("Addresses, e.g. 192.168.178.0/24")) }, isError = to.isNotBlank() && ranges == null)
                if (to.isNotBlank() && ranges == null) Text(T("Use addresses like 192.168.178.20 or ranges like 192.168.178.0/24, separated by commas. Names do not work here."), color = c.bad, fontSize = 12.5.sp)
                OutlinedTextField(ports, { ports = it }, label = { Text(T("Ports, e.g. 9100, 80 (empty = all)")) }, isError = portList == null)
                if (portList == null) Text(T("Use 9100, tcp/9100, udp/161 or tcp/8000-8010, separated by commas."), color = c.bad, fontSize = 12.5.sp)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(T("Route"), Modifier.weight(1f), color = c.text)
                    RoutePicker(route, settings.routes()) { route = it }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(if (apps.isEmpty()) T("For all apps") else T("Only: {apps}", "apps" to apps.joinToString(", ") { appLabel(ctx, it) }), Modifier.weight(1f), color = c.text)
                    ShuntLink("Choose", { pick = true })
                }
            }
        },
        confirmButton = {
            TextButton({ onDone(DestRule(ranges!!, route, portList!!, apps, name.trim())) }, enabled = ranges != null && portList != null) { Text(T("Save")) }
        },
        dismissButton = { TextButton({ onDone(null) }) { Text(T("Cancel")) } },
    )
    if (pick) AppsDialog(apps) { apps = it; pick = false }
}

@Composable
private fun AppsDialog(chosen: List<String>, onDone: (List<String>) -> Unit) {
    val ctx = LocalContext.current
    var sel by remember { mutableStateOf(chosen) }
    var query by remember { mutableStateOf("") }
    var list by remember { mutableStateOf(AppCache.apps ?: emptyList()) }
    LaunchedEffect(Unit) { list = AppCache.load(ctx) }
    AlertDialog(
        onDismissRequest = { onDone(sel) },
        title = { Text(T("Only these apps")) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(Gap.rows)) {
                Hint("None chosen = all apps.")
                OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), placeholder = { Text(T("filter…")) }, singleLine = true)
                LazyColumn(Modifier.heightIn(max = 340.dp)) {
                    items(list.filter { it.pkg in sel || ((query.isNotBlank() || !it.system) && it.label.contains(query, true)) }, key = { it.pkg }) { a ->
                        CheckRow(a.pkg in sel, { on -> sel = if (on) sel + a.pkg else sel - a.pkg }) {
                            Text(a.label, Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis, color = LocalShunt.current.text)
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton({ onDone(sel) }) { Text(T("OK")) } },
    )
}

/** What the phone's Wi-Fi looks like right now, for the suggestions in the dialog. */
private class HereNet(ctx: Context) {
    private val cm = ctx.getSystemService(ConnectivityManager::class.java)
    private val props = cm.activeNetwork?.takeIf { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true }?.let { cm.getLinkProperties(it) }
    val router: String? = props?.routes?.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }?.gateway?.hostAddress

    /** Whether an address is in this Wi-Fi's own network (reachable without the tunnel). */
    fun near(a: String): Boolean {
        val r = HomeNet.range(a) ?: return false
        return props?.linkAddresses?.any { l -> HomeNet.range("${l.address.hostAddress?.substringBefore('%')}/${l.prefixLength}")?.contains(r) == true } == true
    }
}

/** Ports tab: tunnels that are not needed in some Wi-Fi networks (the tunnel into the home network, at home). */
@Composable
fun PauseSection(settings: Settings, update: (Settings) -> Unit, status: JSONObject?) {
    val c = LocalShunt.current
    val ctx = LocalContext.current
    val tunnels = settings.tunnels.filter { !it.isTor }
    if (tunnels.isEmpty()) return
    var granted by remember { mutableStateOf(Defense.canReadSsid(ctx)) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted = it }
    var tick by remember { mutableIntStateOf(0) }
    val started = rememberStarted()
    LaunchedEffect(started) { while (started) { delay(3000); tick++ } }
    val ssid = remember(granted, VpnState.link, tick) { if (granted) Defense.currentSsid(ctx) else "" }
    val ap = remember(granted, ssid, tick) { if (granted) Defense.currentAp(ctx) else "" }
    val here = if (ssid.isNotEmpty()) Defense.wifiId(ssid) else ""
    val locOn = remember(tick) { Defense.locationOn(ctx) }
    var edit by remember { mutableStateOf<Tunnel?>(null) }

    fun put(name: String, p: TunnelPause?) = update(settings.copy(pauses = settings.pauses.filter { it.tunnel != name } + listOfNotNull(p?.takeIf { it.wifis.isNotEmpty() })))

    Section("Not needed at home") {
        Hint("In your home Wi-Fi the tunnel into your home network is not needed. It pauses there: its traffic goes direct. As soon as you leave this Wi-Fi it is in use again. All other tunnels stay on.")
        if (!granted) {
            Hint("To tell Wi-Fi networks apart Android needs the location permission (only to read the Wi-Fi name; The Shunt uses no location).")
            ShuntButton("Allow reading the Wi-Fi name", { ask.launch(Manifest.permission.ACCESS_FINE_LOCATION) })
        } else if (here.isEmpty()) Hint(if (!locOn) "The phone's location is switched off: Android then hides the Wi-Fi name." else "Not on a Wi-Fi right now. Connect to your home Wi-Fi to set this up.")
        for (t in tunnels) {
            val p = settings.pauses.find { it.tunnel == t.name }
            if (p == null) {
                HeadRow(
                    start = { RouteTag("tunnel:${t.name}") },
                    end = { ShuntLink("Not needed in this Wi-Fi", { edit = t }, enabled = here.isNotEmpty()) },
                )
                continue
            }
            val st = status?.optJSONArray("tunnels")?.let { a -> (0 until a.length()).map { a.getJSONObject(it) }.find { it.optString("name") == t.name } }?.optJSONObject("pause")
            val state = st?.optString("state").orEmpty()
            EdgeCard(if (state == "paused") Tone.Ok else Tone.Neutral) {
                HeadRow(
                    start = { RouteTag("tunnel:${t.name}") },
                    end = {
                        Row(horizontalArrangement = Arrangement.spacedBy(Gap.sectionH)) {
                            ShuntLink("Change", { edit = t })
                            ShuntLink("Delete", { put(t.name, null) }, color = c.bad)
                        }
                    },
                )
                if (settings.torAll) Hint("Everything goes through Tor right now: nothing pauses.")
                else if (state.isNotEmpty()) Text(HomeNet.stateText(state, st?.optLong("ms") ?: 0, p.endpoint), color = if (state == "paused") c.ok else c.text, fontSize = 13.sp)
                if (p.check == TunnelPause.NAME) Text(T("Pauses by the name of the Wi-Fi alone. Anybody can give a Wi-Fi this name."), color = c.warn, fontSize = 12.5.sp)
                for (w in p.wifis) Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(T("Wi-Fi") + " " + w.id.take(4) + (if (w.id == here) " · " + T("this one") else "") + (if (w.aps.isEmpty()) "" else " · " + Tn(w.aps.size, "{n} access point", "{n} access points")), Modifier.weight(1f), color = c.text, fontSize = 13.sp)
                    if (p.wifis.size > 1) ShuntLink("Remove", { put(t.name, p.copy(wifis = p.wifis - w)) })
                }
                val known = p.wifis.find { it.id == here }
                if (here.isNotEmpty() && known == null) ShuntLink("Also in this Wi-Fi", { put(t.name, p.copy(wifis = p.wifis + PauseWifi(here, if (p.check == TunnelPause.NAME && p.wifis.any { it.aps.isNotEmpty() } && ap.isNotEmpty()) listOf(ap) else emptyList()))) })
                if (known != null && known.aps.isNotEmpty() && ap.isNotEmpty() && ap !in known.aps)
                    ShuntLink("Add this access point", { put(t.name, p.copy(wifis = p.wifis.map { if (it == known) it.copy(aps = it.aps + ap) else it })) })
            }
        }
    }
    edit?.let { t ->
        PauseDialog(t, settings.pauses.find { it.tunnel == t.name }, here, ap, onDone = { p -> edit = null; if (p != null) put(t.name, p) })
    }
}

@Composable
private fun PauseDialog(t: Tunnel, old: TunnelPause?, here: String, ap: String, onDone: (TunnelPause?) -> Unit) {
    val c = LocalShunt.current
    val ctx = LocalContext.current
    val net = remember { HereNet(ctx) }
    val port = remember(t.conf) { wgList(t, "endpoints")?.firstOrNull()?.substringAfterLast(':')?.toIntOrNull() ?: 51820 }
    var name by remember { mutableStateOf(old?.check == TunnelPause.NAME) }
    var address by remember { mutableStateOf(old?.endpoint?.ifEmpty { null } ?: net.router?.let { "$it:$port" }.orEmpty()) }
    // the DNS server of the tunnel's file, if this Wi-Fi reaches it without the tunnel (a Pi-hole at home)
    var dns by remember { mutableStateOf(old?.dns ?: wgList(t, "dns")?.firstOrNull { net.near(it) }.orEmpty()) }
    var onlyAp by remember { mutableStateOf(old?.wifis?.any { it.aps.isNotEmpty() } ?: true) }
    val ep = HomeNet.endpoint(address, port)
    val dnsOk = dns.isBlank() || HomeNet.address(dns.trim()) != null
    AlertDialog(
        onDismissRequest = { onDone(null) },
        title = { Text(T("{tunnel} at home", "tunnel" to "tunnel:${t.name}")) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(Gap.rows)) {
                Text(T("How does The Shunt know that this is your home?"), color = c.text, fontWeight = FontWeight.SemiBold)
                if (t.isOpenVPN) Hint("OpenVPN tunnels only have the check by name.")
                else Choice(T("The tunnel's server answers here (recommended)"), T("Besides the name, the tunnel's own server has to answer in this Wi-Fi. A copied Wi-Fi name is not enough for that."), !name) { name = false }
                Choice(T("The Wi-Fi name is enough (weak)"), T("Anybody can set up a Wi-Fi with this name. Your phone may join it by itself, and the traffic for this tunnel then goes out there without the tunnel."), name) { name = true }
                if (!name && !t.isOpenVPN) {
                    OutlinedTextField(address, { address = it }, label = { Text(T("Address of the server at home")) }, singleLine = true, isError = ep == null)
                    Hint("Its address in your home network, not the one inside the tunnel. Often it is the router.")
                    if (ep == null) Text(T("Use a home address like 192.168.178.1, with the port if it is not {port}.", "port" to port), color = c.bad, fontSize = 12.5.sp)
                }
                if (name && ap.isNotEmpty() && (old == null || old.wifis.any { it.id == here })) CheckRow(onlyAp, { onlyAp = it }) {
                    Column(Modifier.weight(1f)) {
                        Text(T("Only this access point"), color = c.text)
                        Hint("Makes a fake a little harder. With several access points (mesh, repeater) add each one later.")
                    }
                }
                OutlinedTextField(dns, { dns = it }, label = { Text(T("DNS server at home (optional)")) }, singleLine = true, isError = !dnsOk)
                Hint("Asked while the tunnel pauses, for example your Pi-hole. Empty: the DNS server of the direct route.")
            }
        },
        confirmButton = {
            TextButton({
                onDone(TunnelPause(t.name, HomeNet.wifisAfter(old?.wifis, here, if (onlyAp) ap else "", name), if (name) TunnelPause.NAME else TunnelPause.HANDSHAKE, if (name) "" else ep!!, dns.trim()))
            }, enabled = (old != null || here.isNotEmpty()) && dnsOk && (if (name) true else !t.isOpenVPN && ep != null)) { Text(T("Save")) }
        },
        dismissButton = { TextButton({ onDone(null) }) { Text(T("Cancel")) } },
    )
}

@Composable
private fun Choice(title: String, desc: String, selected: Boolean, onPick: () -> Unit) {
    val c = LocalShunt.current
    Row(
        Modifier.fillMaxWidth().selectable(selected, role = Role.RadioButton, onClick = onPick).padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Gap.beside),
    ) {
        RadioButton(selected, null)
        Column(Modifier.weight(1f)) {
            Text(title, color = c.text, fontWeight = FontWeight.SemiBold)
            Text(desc, color = c.muted, fontSize = 12.5.sp)
        }
    }
}
