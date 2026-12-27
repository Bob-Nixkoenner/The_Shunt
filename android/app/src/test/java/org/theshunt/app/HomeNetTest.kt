package org.theshunt.app

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HomeNetTest {
    private val home = Tunnel("home", "x")
    private val tor = Tunnel("tor", "x", Tunnel.TOR)
    private val ovpn = Tunnel("ov", "x", Tunnel.OPENVPN)
    private val id = "0123456789ab"
    private val rule = DestRule(listOf("192.168.178.0/24"), "tunnel:home", listOf("tcp/9100"), listOf("com.example.print"), "printer")
    private val pause = TunnelPause("home", listOf(PauseWifi(id)), endpoint = "192.168.178.1:51820", dns = "192.168.178.3")

    @Test fun ranges() {
        assertEquals(listOf("192.168.178.0/24", "10.0.0.7"), HomeNet.ranges("192.168.178.20/24, 10.0.0.7 10.0.0.7/32"))
        assertEquals("fd00:0:0:0:0:0:0:0/8", HomeNet.range("fd12::1/8").toString())
        assertEquals("0.0.0.0/0", HomeNet.range("1.2.3.4/0").toString())
        for (bad in listOf("", "printer.fritz.box", "192.168.178", "192.168.178.256", "192.168.178.0/33", "192.168.178.0/", "192.168.178.0/x", "10.0.0.1, x", ":::")) assertNull(bad, HomeNet.ranges(bad))
    }

    @Test fun ports() {
        assertEquals(listOf("tcp/9100", "udp/9100", "udp/161", "tcp/8000-8010"), HomeNet.ports("9100, UDP/161 tcp/8000-8010"))
        assertEquals(emptyList<String>(), HomeNet.ports(" "))
        for (bad in listOf("0", "65536", "http", "tcp/", "9-3", "sctp/5")) assertNull(bad, HomeNet.ports(bad))
    }

    @Test fun endpoints() {
        assertEquals("192.168.178.1:51820", HomeNet.endpoint(" 192.168.178.1 ", 51820))
        assertEquals("10.0.0.1:5000", HomeNet.endpoint("10.0.0.1:5000", 51820))
        assertEquals("[fd00:0:0:0:0:0:0:1]:51820", HomeNet.endpoint("fd00::1", 51820))
        assertEquals("[fd00:0:0:0:0:0:0:1]:5", HomeNet.endpoint("[fd00::1]:5", 51820))
        // stored endpoints come back unchanged
        for (e in listOf("192.168.178.1:51820", "[fd00:0:0:0:0:0:0:1]:5")) assertEquals(e, HomeNet.endpoint(e, 0))
        // public, tunnel-only (CGNAT) and loopback addresses, names, bad ports
        for (bad in listOf("", "203.0.113.5", "100.64.0.1", "127.0.0.1", "home.example:51820", "192.168.1.1:0", "192.168.1.1:", "192.168.1.1:x", "192.168.1.1:70000", "2001:db8::1")) assertNull(bad, HomeNet.endpoint(bad, 51820))
    }

    @Test fun covered() {
        fun c(r: String, vararg by: String) = HomeNet.covered(HomeNet.range(r)!!, by.map { HomeNet.range(it)!! })
        assertTrue(c("192.168.178.0/24", "0.0.0.0/0"))
        assertTrue(c("192.168.178.0/24", "192.168.0.0/16", "10.0.0.0/8"))
        assertTrue(c("0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1"))
        assertFalse(c("192.168.178.0/24", "192.168.178.0/25"))
        assertFalse(c("192.168.178.0/24", "10.8.0.0/24", "::/0"))
        assertFalse(c("192.168.178.0/24"))
    }

    @Test fun hints() {
        val rules = listOf(
            DestRule(listOf("192.168.178.20"), "tunnel:home", listOf("tcp/9100")),
            DestRule(listOf("192.168.178.0/24"), "direct"), // overlaps with 1
            DestRule(listOf("192.168.178.20"), "direct", listOf("udp/9100")), // another port than 1, the same route as 2
            DestRule(listOf("10.0.0.0/8"), "tunnel:home", apps = listOf("a")),
        )
        fun texts(i: Int, def: String = "direct") = HomeNet.hints(rules, i, def) { listOf("192.168.178.0/24") }.map { it.first }
        assertEquals(emptyList<String>(), texts(0))
        assertEquals(listOf(HomeNet.OVERLAP), texts(1))
        assertEquals(emptyList<String>(), texts(2))
        assertEquals(listOf(HomeNet.NOT_COVERED), texts(3))
        assertEquals(listOf(HomeNet.DEFAULT_BLOCK), texts(0, "block"))
        assertEquals(listOf(HomeNet.NOT_COVERED), texts(3, "block")) // names its app
    }

    @Test fun rulesForTheCore() {
        val uids = mapOf("com.example.print" to 10001, "com.example.scan" to 10001)
        val a = HomeNet.rulesJson(listOf(rule, rule.copy(apps = listOf("com.example.print", "com.example.scan", "gone")), rule.copy(apps = listOf("gone")), rule.copy(route = "tunnel:old", apps = emptyList())), listOf(home)) { uids[it] }
        // a rule whose apps are all uninstalled must not become one for every app
        assertEquals(3, a.length())
        val o = a.getJSONObject(0)
        assertEquals("""["192.168.178.0/24"]""", o.getJSONArray("cidr").toString())
        assertEquals("""["10001"]""", o.getJSONArray("apps").toString())
        assertEquals("tunnel:home", o.getString("route"))
        assertTrue(o.getBoolean("keep_block"))
        assertEquals("""["10001"]""", a.getJSONObject(1).getJSONArray("apps").toString())
        assertEquals("block", a.getJSONObject(2).getString("route")) // a tunnel that is gone
    }

    @Test fun pausesForTheCore() {
        val name = TunnelPause("ov", listOf(PauseWifi(id, listOf(id))), TunnelPause.NAME)
        val a = HomeNet.pausesJson(listOf(pause, name, pause.copy(tunnel = "tor"), pause.copy(tunnel = "gone"), pause.copy(dns = "")), listOf(home, tor, ovpn))
        assertEquals(listOf("home", "ov"), (0 until a.length()).map { a.getJSONObject(it).getString("tunnel") }) // no Tor, none twice
        assertEquals("192.168.178.1:51820", a.getJSONObject(0).getString("endpoint"))
        assertEquals(id, a.getJSONObject(0).getJSONArray("wifi").getJSONObject(0).getString("ssid"))
        assertEquals(0, HomeNet.pausesJson(listOf(pause.copy(tunnel = "ov")), listOf(ovpn)).length()) // OpenVPN has no handshake check
    }

    @Test fun storedAndReadBack() {
        val s = Settings(destRules = listOf(rule), pauses = listOf(pause, TunnelPause("ov", listOf(PauseWifi(id, listOf(id))), TunnelPause.NAME)))
        // without dns_servers: checking those needs Android itself
        fun read(o: JSONObject) = Settings.fromJson(JSONObject(o.toString()).apply { remove("dns_servers") })
        val r = read(s.toJson())
        assertEquals(s.destRules, r.destRules)
        assertEquals(s.pauses, r.pauses)
        // the core reads "rules" and "pause": they must not come from the file's form (package names)
        assertFalse(s.toJson().has("rules") || s.toJson().has("pause"))
        val old = read(JSONObject("{}"))
        assertTrue(old.destRules.isEmpty() && old.pauses.isEmpty())
    }

    @Test fun unusableEntriesAreDropped() {
        val s = Settings.fromJson(JSONObject("""{"dest_rules":[{"ranges":["x"],"route":"direct"},{"ranges":[],"route":"direct"},{"ranges":["10.0.0.0/8"],"route":""},{"ranges":["10.0.0.0/8"],"ports":["80"],"route":"direct"},{"ranges":["10.0.0.0/8"],"route":"direct"}],
            "tunnel_pauses":[{"tunnel":"home","check":"router","wifi":[{"ssid":"$id"}]},{"tunnel":"home","check":"handshake","endpoint":"203.0.113.5:51820","wifi":[{"ssid":"$id"}]},{"tunnel":"home","check":"name","wifi":[]},{"tunnel":"home","check":"name","wifi":[{"ssid":"Home WiFi"}]},{"tunnel":"home","check":"name","wifi":[{"ssid":"$id"}]}]}"""))
        assertEquals(listOf(DestRule(listOf("10.0.0.0/8"), "direct")), s.destRules)
        assertEquals(listOf(TunnelPause("home", listOf(PauseWifi(id)), TunnelPause.NAME)), s.pauses)
    }

    @Test fun renamedAndLocked() {
        val s = Settings(tunnels = listOf(home, ovpn), destRules = listOf(rule), pauses = listOf(pause))
        val r = Store.rename(s, "home", "haus")
        assertEquals("tunnel:haus", r.destRules.single().route)
        assertEquals("haus", r.pauses.single().tunnel)
        val l = s.copy(tunnels = listOf(home.copy(sealed = "s"), ovpn)).withoutLocked()
        assertEquals("block", l.destRules.single().route)
        assertTrue(l.pauses.isEmpty())
    }

    @Test fun strictCheckNamesTheWeakOne() {
        val weak = pause.copy(check = TunnelPause.NAME, endpoint = "")
        fun ids(p: TunnelPause) = StrictCheck.findings(Settings(tunnels = listOf(home), pauses = listOf(p)), emptyList()).map { it.id }
        assertEquals(listOf("pause.name"), ids(weak))
        assertEquals(emptyList<String>(), ids(pause))
    }

    @Test fun changingAPauseTrustsNoOtherWifi() {
        val cafe = "ba9876543210"
        val ap = "aaaaaaaaaaaa"
        val old = listOf(PauseWifi(id, listOf(ap)))
        assertEquals(old, HomeNet.wifisAfter(old, cafe, "bbbbbbbbbbbb", true))
        assertEquals(old, HomeNet.wifisAfter(old, "", "", true)) // not on a Wi-Fi
        assertEquals(listOf(PauseWifi(id)), HomeNet.wifisAfter(old, cafe, "", false))
        assertEquals(listOf(PauseWifi(id, listOf(ap, "bbbbbbbbbbbb"))), HomeNet.wifisAfter(old, id, "bbbbbbbbbbbb", true))
        assertEquals(listOf(PauseWifi(id)), HomeNet.wifisAfter(old, id, "", true))
        assertEquals(listOf(PauseWifi(cafe, listOf(ap))), HomeNet.wifisAfter(null, cafe, ap, true))
        assertEquals(listOf(PauseWifi(cafe)), HomeNet.wifisAfter(null, cafe, ap, false))
    }

    @Test fun apIds() {
        assertEquals(Defense.apId("AA:BB:CC:00:11:22"), Defense.apId("aa:bb:cc:00:11:22"))
        assertTrue(Defense.isWifiId(Defense.apId("aa:bb:cc:00:11:22")))
    }
}
