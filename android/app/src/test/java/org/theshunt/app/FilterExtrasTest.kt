package org.theshunt.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class FilterExtrasTest {
    @Test fun siteNames() {
        assertEquals("example.com", allowName("https://www.Example.com/path?x=1"))
        assertEquals("a.example.com", allowName("||a.example.com^"))
        assertEquals("example.com", allowName(" example.com. "))
        assertNull(allowName("localhost"))
        assertNull(allowName("not a name"))
        assertNull(allowName(""))
    }

    @Test fun allowTextGrowsOnce() {
        val a = withAllowed("", "example.com")
        assertEquals("||example.com^\n", a)
        assertEquals(a, withAllowed(a, "example.com")) // already in: unchanged
        assertEquals("@@||example.com^\n", withAllowed("@@||example.com^\n", "example.com"))
        assertEquals("# mine\n||a.test^\n", withAllowed("# mine", "a.test"))
    }

    @Test fun badDownloadKeepsTheOldList() {
        val dir = java.nio.file.Files.createTempDirectory("lists").toFile()
        val f = java.io.File(dir, "malware").apply { writeText("old.test\n") }
        val tmp = java.io.File(dir, "malware.part").apply { writeText("<html>404</html>\n") }
        val r = runCatching { Blocklists.install(tmp, f) { throw IllegalArgumentException("no usable entries") } }
        assert(r.isFailure && !tmp.exists())
        assertEquals("old.test\n", f.readText())
        tmp.writeText("new.test\n")
        assert(Blocklists.install(tmp, f) {} && !tmp.exists())
        assertEquals("new.test\n", f.readText())
        dir.deleteRecursively()
    }

    @Test fun brokenListsFromStatus() {
        val st = org.json.JSONObject("""{"filter_errors":[{"name":"malware","error":"no usable entries","old":true},{"name":"my-ads","error":"open: no such file"}]}""")
        assertEquals(listOf(FilterError("malware", true), FilterError("my-ads", false)), filterErrors(st))
        assertEquals(emptyList<FilterError>(), filterErrors(org.json.JSONObject("{}")))
        assertEquals(emptyList<FilterError>(), filterErrors(null))
    }

    @Test fun customListNames() {
        assertEquals("my-ads", Blocklists.customName("Ads", emptyList()))
        assertEquals("my-ads2", Blocklists.customName("ads", listOf("my-ads")))
        assertEquals("my-list", Blocklists.customName("###", emptyList()))
        assert(Blocklists.known("my-x") && Blocklists.known("hagezi-pro") && !Blocklists.known("evil"))
    }
}
