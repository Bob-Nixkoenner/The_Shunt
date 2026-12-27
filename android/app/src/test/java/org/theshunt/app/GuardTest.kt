package org.theshunt.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class GuardTest {
    /** The count after processes that each lived for [lives] ms, from a start by the user on. */
    private fun after(vararg lives: Long) = lives.fold(0) { n, ms -> GuardLogic.crashes(n, ms) }

    @Test
    fun aCoreThatCrashesAtTheStartIsLeftAfterFour() {
        assertFalse(GuardLogic.giveUp(after(800, 900, 700)))
        assertTrue(GuardLogic.giveUp(after(800, 900, 700, 800)))
    }

    @Test
    fun aProcessThatLivedAWhileStartsTheCountAnew() {
        assertEquals(1, after(GuardLogic.QUICK_MS))
        assertEquals(1, after(800, 800, 800, 3_600_000))
        assertFalse(GuardLogic.giveUp(after(3_600_000, 3_600_000, 3_600_000, 3_600_000, 3_600_000)))
        // the crash after a long run, then three at the start
        assertTrue(GuardLogic.giveUp(after(3_600_000, 800, 800, 800)))
    }

    @Test
    fun aStartOfUnknownTimeIsNoQuickCrash() {
        assertEquals(1, GuardLogic.crashes(3, -5)) // the clock began anew: a reboot in between
        assertEquals(1, GuardLogic.crashes(0, Long.MAX_VALUE / 2)) // nothing stored
    }

    @Test
    fun theInterfaceNameComesFromTheFdinfo() {
        assertEquals("tun1", GuardLogic.tunName("pos:\t0\nflags:\t0104002\nmnt_id:\t26\nino:\t150\niff:\ttun1\n"))
        assertNull(GuardLogic.tunName("pos:\t0\nflags:\t0104002\n"))
    }

    @Test
    fun theGuardWaitsLongerEachTimeButNeverStops() {
        val w = (0..20).map { GuardLogic.wait(it) }
        assertEquals(w.sorted(), w)
        assertTrue(w.first() < 1000)
        assertEquals(60_000L, w.last())
    }
}
