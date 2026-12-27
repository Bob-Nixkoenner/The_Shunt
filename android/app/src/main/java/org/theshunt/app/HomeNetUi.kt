package org.theshunt.app

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.theshunt.mobile.Mobile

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

/** The addresses of the phone's Wi-Fi right now, for the DNS suggestion in the dialog. */
private class HereNet(ctx: Context) {
    private val cm = ctx.getSystemService(ConnectivityManager::class.java)
    private val props = cm.activeNetwork?.takeIf { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true }?.let { cm.getLinkProperties(it) }

    /** Whether an address is in this Wi-Fi's own network (reachable without the tunnel). */
    fun near(a: String): Boolean {
        val r = HomeNet.range(a) ?: return false
        return props?.linkAddresses?.any { l -> HomeNet.range("${l.address.hostAddress?.substringBefore('%')}/${l.prefixLength}")?.contains(r) == true } == true
    }
}

/** Ports tab: tunnels that are not needed at home (the tunnel into the home network). */
@Composable
fun PauseSection(settings: Settings, update: (Settings) -> Unit, status: JSONObject?) {
    val c = LocalShunt.current
    val tunnels = settings.tunnels.filter { !it.isTor && !it.isOpenVPN && !it.locked }
    val ovpn = settings.tunnels.filter { it.isOpenVPN }
    if (tunnels.isEmpty() && ovpn.isEmpty()) return
    var edit by remember { mutableStateOf<Tunnel?>(null) }

    fun put(name: String, p: TunnelPause?) = update(settings.copy(pauses = settings.pauses.filter { it.tunnel != name } + listOfNotNull(p)))

    Section("Not needed at home") {
        Hint("In your home Wi-Fi the tunnel into your home network is not needed. It pauses there: its traffic goes direct. As soon as you leave this Wi-Fi it is in use again. All other tunnels stay on.")
        for (t in tunnels) {
            val p = settings.pauses.find { it.tunnel == t.name }
            if (p == null) {
                HeadRow(start = { RouteTag("tunnel:${t.name}") }, end = { ShuntLink("Not needed at home", { edit = t }) })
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
                KV("at home", p.endpoint, mono = true)
                if (settings.torAll) Hint("Everything goes through Tor right now: nothing pauses.")
                else {
                    if (state.isNotEmpty()) Text(HomeNet.stateText(state, st?.optLong("ms") ?: 0, p.endpoint), color = if (state == "paused") c.ok else c.text, fontSize = 13.sp)
                    HomeTest(t, p.endpoint)
                }
            }
        }
        if (ovpn.isNotEmpty()) Hint(T("OpenVPN tunnels cannot pause ({tunnels}): only a WireGuard server can prove without a login that it is yours.", "tunnels" to ovpn.joinToString(", ") { it.name }))
    }
    edit?.let { t ->
        PauseDialog(t, settings.pauses.find { it.tunnel == t.name }, onDone = { p -> edit = null; if (p != null) put(t.name, p) })
    }
}

/** "Test now": asks the tunnel's server at [endpoint] over the Wi-Fi of now. */
@Composable
private fun HomeTest(t: Tunnel, endpoint: String?) {
    val c = LocalShunt.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var result by remember(endpoint) { mutableStateOf<Pair<String, Long>?>(null) } // another address: the old answer is void
    ShuntButton(if (busy) "Testing…" else "Test now", {
        busy = true
        scope.launch {
            val r = withContext(Dispatchers.IO) {
                runCatching { VpnState.engine?.checkHome(t.name, t.conf, endpoint.orEmpty())?.let { JSONObject(it) }?.let { it.optString("state") to it.optLong("ms") } ?: ("off" to 0L) }.getOrDefault("" to 0L)
            }
            busy = false
            result = r
        }
    }, enabled = !busy && endpoint != null)
    result?.let { (state, ms) -> Text(HomeNet.testText(state, ms, endpoint.orEmpty()), color = if (state == "paused") c.ok else c.text, fontSize = 13.sp) }
}

@Composable
private fun PauseDialog(t: Tunnel, old: TunnelPause?, onDone: (TunnelPause?) -> Unit) {
    val c = LocalShunt.current
    val ctx = LocalContext.current
    val net = remember { HereNet(ctx) }
    val endpoints = remember(t.conf) { wgList(t, "endpoints") }
    val port = endpoints?.firstOrNull()?.substringAfterLast(':')?.toIntOrNull() ?: 51820
    var address by remember { mutableStateOf(old?.endpoint ?: HomeNet.suggestion(endpoints)) }
    // the DNS server of the tunnel's file, if this Wi-Fi reaches it without the tunnel (a Pi-hole at home)
    var dns by remember { mutableStateOf(old?.dns ?: wgList(t, "dns")?.firstOrNull { net.near(it) }.orEmpty()) }
    val ep = HomeNet.endpoint(address, port)
    val dnsOk = dns.isBlank() || HomeNet.address(dns.trim()) != null
    AlertDialog(
        onDismissRequest = { onDone(null) },
        title = { Text(T("{tunnel} at home", "tunnel" to "tunnel:${t.name}")) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(Gap.rows)) {
                Hint("You are at home where this tunnel's own server answers over the Wi-Fi. The name of the Wi-Fi does not matter, and no location permission is needed.")
                OutlinedTextField(address, { address = it }, label = { Text(T("Address of the server at home")) }, modifier = Modifier.padding(top = 8.dp), singleLine = true, isError = address.isNotBlank() && ep == null)
                Hint(T("Its address in your home network, not the one inside the tunnel, for example 192.168.178.1. Often it is the router. Without a port: {port}.", "port" to port))
                if (address.isNotBlank() && ep == null) Text(T("Use a home address like 192.168.178.1, with the port if it is not {port}.", "port" to port), color = c.bad, fontSize = 12.5.sp)
                HomeTest(t, ep)
                OutlinedTextField(dns, { dns = it }, label = { Text(T("DNS server at home (optional)")) }, singleLine = true, isError = !dnsOk)
                Hint("Asked while the tunnel pauses, for example your Pi-hole. Empty: the DNS server of the direct route.")
                Hint(T("The Shunt briefly asks for the server in every Wi-Fi with a fitting address range. A hostile Wi-Fi that passes the question on to your real server within {limit} ms would be taken for your home; it does not need to know the name of your Wi-Fi for that.", "limit" to HomeNet.LIMIT_MS))
            }
        },
        confirmButton = { TextButton({ onDone(TunnelPause(t.name, ep!!, dns.trim())) }, enabled = dnsOk && ep != null) { Text(T("Save")) } },
        dismissButton = { TextButton({ onDone(null) }) { Text(T("Cancel")) } },
    )
}
