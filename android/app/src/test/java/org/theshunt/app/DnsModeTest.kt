package org.theshunt.app

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsModeTest {
    @Test fun byUidSharedAndMissing() {
        val uids = mapOf("a" to 10001, "b" to 10002, "b.plugin" to 10002, "work" to 1010001)
        val choices = mapOf("b" to "redirect", "b.plugin" to "allow", "a" to "block", "work" to "allow", "gone" to "block")
        // shared UID: the strictest; work profile: a UID of its own; uninstalled: left out
        val want = mapOf("10001" to "block", "10002" to "redirect", "1010001" to "allow")
        assertEquals(want, DnsMode.byUid(choices) { uids[it] })
        assertEquals(want, DnsMode.byUid(choices.entries.reversed().associate { it.key to it.value }) { uids[it] })
    }

    @Test fun storedAndReadBack() {
        val s = Settings(dnsMode = "redirect", appDns = mapOf("com.example.work" to "allow", "com.example.game" to "block"))
        // without dns_servers: checking those needs Android itself
        val r = Settings.fromJson(JSONObject(s.toJson().toString()).apply { remove("dns_servers") })
        assertEquals("redirect", r.dnsMode)
        assertEquals(s.appDns, r.appDns)
    }

    @Test fun oldFileAndUnknownValues() {
        val old = Settings.fromJson(JSONObject("{}"))
        assertEquals("allow", old.dnsMode)
        assertTrue(old.appDns.isEmpty())
        // the core refuses values it does not know, and the VPN would not start
        val r = Settings.fromJson(JSONObject("""{"dns_mode":"block","app_dns":{"a":"redirect","b":"sinkhole"}}"""))
        assertEquals("allow", r.dnsMode)
        assertEquals(mapOf("a" to "redirect"), r.appDns)
    }

    @Test fun simpleHidesIt() {
        assertFalse(Levels.shows("apps.dns", Level.Simple))
        assertTrue(Levels.shows("apps.dns", Level.Pro))
    }
}
