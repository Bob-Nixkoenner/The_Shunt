package org.theshunt.app

import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.net.InetAddress

/**
 * "These addresses through this tunnel": address ranges, optionally only some ports and only
 * some apps (package names). Before the app routes, but blocked apps stay blocked (the core's
 * keep_block). The first rule that fits wins.
 */
data class DestRule(
    val ranges: List<String>,
    val route: String,
    /** "tcp/9100", "udp/6881-6889"; empty = every port. */
    val ports: List<String> = emptyList(),
    /** Package names; empty = every app. */
    val apps: List<String> = emptyList(),
    val name: String = "",
) {
    fun toJson(): JSONObject = JSONObject().put("name", name).put("ranges", JSONArray(ranges)).put("ports", JSONArray(ports))
        .put("apps", JSONArray(apps)).put("route", route)

    val valid get() = ranges.isNotEmpty() && ranges.all { HomeNet.range(it) != null } && ports.all(HomeNet::validPort) && route.isNotEmpty() && apps.none { it.isEmpty() }

    companion object {
        fun fromJson(o: JSONObject) = DestRule(o.optJSONArray("ranges").strings(), o.optString("route"), o.optJSONArray("ports").strings(), o.optJSONArray("apps").strings(), o.optString("name"))
    }
}

/** A Wi-Fi by its id (Defense.wifiId) and, if not empty, only these access points of it (Defense.apId). */
data class PauseWifi(val id: String, val aps: List<String> = emptyList())

/**
 * [tunnel] is not needed in these Wi-Fi networks: there its traffic goes direct. [check]:
 * [HANDSHAKE] = the tunnel's own server has to answer at [endpoint] in this Wi-Fi, [NAME] = the
 * name alone. [dns]: the DNS server meanwhile, "" = the direct route's.
 */
data class TunnelPause(val tunnel: String, val wifis: List<PauseWifi>, val check: String = HANDSHAKE, val endpoint: String = "", val dns: String = "") {
    fun toJson(): JSONObject = JSONObject().put("tunnel", tunnel).put("check", check).put("endpoint", endpoint).put("dns", dns)
        .put("wifi", JSONArray(wifis.map { JSONObject().put("ssid", it.id).put("bssid", JSONArray(it.aps)) }))

    val valid get() = tunnel.isNotEmpty() && wifis.isNotEmpty() && wifis.all { w -> Defense.isWifiId(w.id) && w.aps.all { Defense.isWifiId(it) } } &&
        (dns.isEmpty() || HomeNet.address(dns) != null) && (check == NAME || (check == HANDSHAKE && HomeNet.endpoint(endpoint, 0) == endpoint))

    companion object {
        const val HANDSHAKE = "handshake"
        const val NAME = "name"

        fun fromJson(o: JSONObject) = TunnelPause(o.optString("tunnel"),
            o.optJSONArray("wifi")?.let { a -> (0 until a.length()).mapNotNull { a.optJSONObject(it) }.map { PauseWifi(it.optString("ssid"), it.optJSONArray("bssid").strings()) } } ?: emptyList(),
            o.optString("check"), o.optString("endpoint"), o.optString("dns"))
    }
}

private fun JSONArray?.strings(): List<String> = this?.let { a -> (0 until a.length()).map { a.optString(it) } } ?: emptyList()

/** The rules' checks and their form for the core; without Android classes, see HomeNetTest. */
object HomeNet {
    /** An address range; [bits] = prefix length. */
    class Range(val addr: ByteArray, val bits: Int) {
        private fun bit(i: Int) = (addr[i / 8].toInt() shr (7 - i % 8)) and 1

        fun contains(o: Range) = addr.size == o.addr.size && bits <= o.bits && (0 until bits).all { bit(it) == o.bit(it) }
        fun overlaps(o: Range) = contains(o) || o.contains(this)

        /** The two halves of the range. */
        fun halves(): List<Range> = listOf(Range(addr, bits + 1), Range(addr.clone().also { it[bits / 8] = (it[bits / 8].toInt() or (1 shl (7 - bits % 8))).toByte() }, bits + 1))

        override fun toString(): String = InetAddress.getByAddress(addr).hostAddress.orEmpty() + (if (bits == addr.size * 8) "" else "/$bits")
    }

    private val V4 = Regex("""\d{1,3}(\.\d{1,3}){3}""")
    private val V6 = Regex("""[0-9a-fA-F:.]*:[0-9a-fA-F:.]*""")

    /** An IP address, never a name (nothing is looked up); null = none. */
    fun address(s: String): InetAddress? = when {
        V4.matches(s) -> s.split('.').map { it.toInt() }.takeIf { p -> p.all { it <= 255 } }?.let { p -> InetAddress.getByAddress(ByteArray(4) { p[it].toByte() }) }
        V6.matches(s) -> runCatching { InetAddress.getByName(s) }.getOrNull()
        else -> null
    }

    /** "192.168.178.0/24" or a single address; bits behind the prefix are cleared. */
    fun range(s: String): Range? {
        val a = address(s.trim().substringBefore('/'))?.address ?: return null
        val bits = if ('/' in s) s.trim().substringAfter('/').takeIf { p -> p.isNotEmpty() && p.length <= 3 && p.all { it in '0'..'9' } }?.toInt() ?: return null else a.size * 8
        if (bits > a.size * 8) return null
        return Range(ByteArray(a.size) { i -> (a[i].toInt() and (0xff shl (8 - (bits - 8 * i).coerceIn(0, 8)))).toByte() }, bits)
    }

    /** The ranges of a text field, in one spelling; null = something is no address. */
    fun ranges(text: String): List<String>? = words(text).map { range(it)?.toString() ?: return null }.distinct().ifEmpty { null }

    fun validPort(s: String): Boolean {
        val m = Regex("""(tcp|udp)/(\d{1,5})(?:-(\d{1,5}))?""").matchEntire(s) ?: return false
        val a = m.groupValues[2].toInt()
        val b = m.groupValues[3].ifEmpty { m.groupValues[2] }.toInt()
        return a in 1..65535 && b in a..65535
    }

    /** The ports of a text field: "9100, udp/161, 8000-8010"; a plain number means TCP and UDP. null = not usable. */
    fun ports(text: String): List<String>? = words(text).flatMap { w ->
        val p = w.lowercase()
        (if ('/' in p) listOf(p) else listOf("tcp/$p", "udp/$p")).onEach { if (!validPort(it)) return null }
    }.distinct()

    private fun words(text: String) = text.split(',', ' ', '\n', ';').filter { it.isNotBlank() }

    /** Address and port of a server in the home network ("192.168.178.1", port [port] unless given); null = not usable. */
    fun endpoint(text: String, port: Int): String? {
        val s = text.trim()
        val v6 = Regex("""\[([^]]+)](?::(\d{1,5}))?""").matchEntire(s)
        val host: String
        val p: String
        if (v6 != null) { host = v6.groupValues[1]; p = v6.groupValues[2] }
        else if (s.count { it == ':' } > 1) { host = s; p = "" }
        else { host = s.substringBefore(':'); p = s.substringAfter(':', "") }
        val n = if (p.isEmpty()) (if (s.endsWith(":")) return null else port) else p.toIntOrNull() ?: return null
        val a = address(host) ?: return null
        if (n !in 1..65535 || HOME.none { it.contains(Range(a.address, a.address.size * 8)) }) return null
        return if (a is Inet4Address) "${a.hostAddress}:$n" else "[${a.hostAddress}]:$n"
    }

    /** Private addresses: a public one would answer from everywhere (the core refuses it too). */
    private val HOME = listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7").map { range(it)!! }

    /** Whether [r] is completely inside [by] (also in several parts, e.g. 0.0.0.0/1 and 128.0.0.0/1). */
    fun covered(r: Range, by: List<Range>): Boolean {
        if (by.any { it.contains(r) }) return true
        val inside = by.filter { r.contains(it) }
        return inside.isNotEmpty() && r.halves().all { covered(it, inside) }
    }

    private fun portsMeet(a: List<String>, b: List<String>): Boolean {
        if (a.isEmpty() || b.isEmpty()) return true
        fun parts(s: String) = s.substringAfter('/').split('-').map { it.toInt() }.let { it.first()..it.last() }
        return a.any { x -> b.any { y -> x.substringBefore('/') == y.substringBefore('/') && parts(x).first <= parts(y).last && parts(y).first <= parts(x).last } }
    }

    private fun meet(a: DestRule, b: DestRule) = portsMeet(a.ports, b.ports) && (a.apps.isEmpty() || b.apps.isEmpty() || a.apps.any { it in b.apps }) &&
        a.ranges.mapNotNull(::range).any { x -> b.ranges.mapNotNull(::range).any { it.overlaps(x) } }

    /** What the user should know about rule [i]: English text and its placeholders. [allowed]: a tunnel's AllowedIPs, null = unknown. */
    fun hints(rules: List<DestRule>, i: Int, defaultRoute: String, allowed: (String) -> List<String>?): List<Pair<String, List<Pair<String, String>>>> {
        val r = rules[i]
        val out = mutableListOf<Pair<String, List<Pair<String, String>>>>()
        if (r.route.startsWith("tunnel:")) allowed(r.route.removePrefix("tunnel:"))?.let { a ->
            val by = a.mapNotNull(::range)
            for (x in r.ranges) if (range(x)?.let { covered(it, by) } == false) out += NOT_COVERED to listOf("range" to x, "tunnel" to r.route)
        }
        for (k in 0 until i) if (rules[k].route != r.route && meet(rules[k], r)) out += OVERLAP to listOf("n" to (k + 1).toString())
        if (r.apps.isEmpty() && defaultRoute == "block") out += DEFAULT_BLOCK to emptyList()
        return out
    }

    const val NOT_COVERED = "{range} is not (completely) behind {tunnel}: its file does not list it under AllowedIPs. Connections there would find no way."
    const val OVERLAP = "Overlaps with rule {n}. The upper rule wins."
    const val DEFAULT_BLOCK = "\"All other apps\" is set to block: apps without a route of their own stay blocked, unless you pick them here."

    /**
     * The rules for the core, apps by UID ([uid] null = uninstalled). A rule for apps that are
     * all gone is left out: without apps it would count for every app. A tunnel that does not
     * exist blocks.
     */
    fun rulesJson(rules: List<DestRule>, tunnels: List<Tunnel>, uid: (String) -> Int?): JSONArray {
        val out = JSONArray()
        for (r in rules) {
            val ids = r.apps.mapNotNull { uid(it)?.toString() }.distinct()
            if (!r.valid || (r.apps.isNotEmpty() && ids.isEmpty())) continue
            val gone = r.route.startsWith("tunnel:") && tunnels.none { "tunnel:${it.name}" == r.route }
            out.put(JSONObject().put("name", r.name).put("cidr", JSONArray(r.ranges)).put("ports", JSONArray(r.ports)).put("apps", JSONArray(ids))
                .put("route", if (gone) "block" else r.route).put("keep_block", true))
        }
        return out
    }

    /** The pauses for the core; what it would refuse is left out (the tunnel then stays on). */
    fun pausesJson(pauses: List<TunnelPause>, tunnels: List<Tunnel>): JSONArray = JSONArray(pauses.distinctBy { it.tunnel }.filter { p ->
        val t = tunnels.find { it.name == p.tunnel }
        p.valid && t != null && !t.isTor && (p.check == TunnelPause.NAME || !t.isOpenVPN)
    }.map { it.toJson() })

    /**
     * The networks of a pause after its dialog. A new one gets the Wi-Fi of now ([here]); changing one
     * never adds a network (the phone may be in any Wi-Fi then). [ap]: the access point to insist on in
     * [here], "" = any; [byName] false = access points do not count.
     */
    fun wifisAfter(old: List<PauseWifi>?, here: String, ap: String, byName: Boolean): List<PauseWifi> = when {
        old == null -> listOf(PauseWifi(here, if (byName && ap.isNotEmpty()) listOf(ap) else emptyList()))
        !byName -> old.map { it.copy(aps = emptyList()) }
        else -> old.map { if (it.id != here) it else it.copy(aps = if (ap.isEmpty()) emptyList() else (it.aps + ap).distinct()) }
    }

    /** What the core says about a pause ("pause" in a tunnel's status): text and whether the tunnel is paused. */
    fun stateText(state: String, ms: Long, endpoint: String): String = when (state) {
        "paused" -> if (ms > 0) T("Paused: its server answered in this Wi-Fi ({ms} ms). Traffic for this tunnel goes direct here.", "ms" to ms) else T("Paused in this Wi-Fi. Traffic for this tunnel goes direct here.")
        "checking" -> T("In use. Checking this Wi-Fi…")
        "elsewhere" -> T("In use: this is none of its Wi-Fi networks.")
        "no_name" -> T("In use: Android does not say which Wi-Fi this is. In the background it never does: open The Shunt once while you are in this Wi-Fi. The location permission and the phone's location must be on.")
        "other_ap" -> T("In use: the name fits, but this access point is not on the list.")
        "no_answer" -> T("In use: its server does not answer at {address} in this Wi-Fi.", "address" to endpoint)
        "slow" -> T("In use: the server answered, but too slowly for a home network ({ms} ms). Someone could be passing the packets on.", "ms" to ms)
        else -> T("In use: this network cannot be checked.")
    }
}
