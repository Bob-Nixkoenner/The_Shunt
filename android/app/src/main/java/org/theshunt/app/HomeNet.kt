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

/**
 * [tunnel] is not needed at home: where its own WireGuard server answers at [endpoint] over the
 * Wi-Fi, its traffic goes direct. [dns]: the DNS server meanwhile, "" = the direct route's.
 */
data class TunnelPause(val tunnel: String, val endpoint: String, val dns: String = "") {
    fun toJson(): JSONObject = JSONObject().put("tunnel", tunnel).put("endpoint", endpoint).put("dns", dns)

    val valid get() = tunnel.isNotEmpty() && (dns.isEmpty() || HomeNet.address(dns) != null) && HomeNet.endpoint(endpoint, 0) == endpoint

    companion object {
        /** Other fields (the Wi-Fi names of the first versions) are ignored; without an endpoint it is not [valid]. */
        fun fromJson(o: JSONObject) = TunnelPause(o.optString("tunnel"), o.optString("endpoint"), o.optString("dns"))
    }
}

/**
 * A network by its addresses, for the core (setNetworkInfo): [routes] = the networks reached without
 * the default route, [key] = gateways and IPv4 addresses. Not the IPv6 addresses: Android changes
 * those by itself every day; their networks are in [routes].
 */
data class NetId(val routes: String = "", val key: String = "") {
    companion object {
        fun of(lp: android.net.LinkProperties?): NetId = if (lp == null) NetId() else NetId(
            lp.routes.filter { !it.isDefaultRoute }.map { it.destination.toString() }.distinct().sorted().joinToString(" "),
            (lp.routes.filter { it.isDefaultRoute }.mapNotNull { it.gateway?.hostAddress } + lp.linkAddresses.map { it.address }.filterIsInstance<Inet4Address>().mapNotNull { it.hostAddress })
                .distinct().sorted().joinToString(" "),
        )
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
        p.valid && t != null && !t.isTor && !t.isOpenVPN
    }.map { it.toJson() })

    /** The server's home address if the tunnel's file has it (an endpoint in a private range), else "". */
    fun suggestion(endpoints: List<String>?): String = endpoints?.firstNotNullOfOrNull { endpoint(it, 0) }.orEmpty()

    /** The time limit of the core (proofMaxRTT), for the texts. */
    const val LIMIT_MS = 30

    /** What the core says about a pause ("pause" in a tunnel's status). */
    fun stateText(state: String, ms: Long, endpoint: String): String = when (state) {
        "paused" -> T("Paused: its server answered in this Wi-Fi ({ms} ms). Traffic for this tunnel goes direct here.", "ms" to ms)
        "checking" -> T("In use. Checking this Wi-Fi…")
        "elsewhere" -> T("In use: you are not on a Wi-Fi.")
        "other_net" -> T("In use: this is another Wi-Fi, {address} is not in its address range.", "address" to endpoint)
        "no_answer" -> T("In use: its server does not answer at {address} in this Wi-Fi.", "address" to endpoint)
        "slow" -> T("In use: the server answered, but too slowly for a home network ({ms} ms). Someone could be passing the packets on.", "ms" to ms)
        "panic" -> T("Panic: everything is blocked, nothing is checked.")
        else -> T("In use: this network cannot be checked.")
    }

    /** The answer to "Test now". */
    fun testText(state: String, ms: Long, endpoint: String): String = when (state) {
        "paused" -> T("The server answers here, in {ms} ms. In this Wi-Fi the tunnel pauses.", "ms" to ms)
        "slow" -> T("The server answers, but only after {ms} ms (at most {limit} ms count as home). The tunnel simply stays on.", "ms" to ms, "limit" to LIMIT_MS)
        "no_answer" -> T("The server does not answer at {address}. The tunnel simply stays on here. At home: check the address and the port, and that the server also takes WireGuard from inside your home network.", "address" to endpoint)
        "elsewhere" -> T("You are not on a Wi-Fi. The tunnel stays on. Test again at home.")
        "other_net" -> T("{address} is not in the address range of this Wi-Fi, so nobody was asked. The tunnel simply stays on here.", "address" to endpoint)
        "panic" -> T("Panic is on: nothing is checked.")
        "off" -> T("Switch the VPN on first, the test runs in it.")
        "checking" -> T("The network changed during the test. Try again.")
        else -> T("This network cannot be checked. The tunnel stays on.")
    }
}
