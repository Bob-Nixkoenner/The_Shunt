package org.theshunt.app

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.theshunt.app.PanicLogic.Action
import org.theshunt.app.PanicLogic.State

class PanicTest {
    private fun state(stored: Boolean, engine: Boolean = false, enginePanic: Boolean = false, running: Boolean = false, blocked: Boolean = false, starting: Boolean = false) =
        PanicLogic.state(stored, engine, enginePanic, running, blocked, starting)

    @Test
    fun off() {
        assertEquals(State.VPN_OFF, state(false))
        assertEquals(State.VPN_OFF, state(false, starting = true))
        assertEquals(State.READY, state(false, engine = true, running = true, starting = true))
        assertEquals(State.READY, state(false, blocked = true))
    }

    @Test
    fun on() {
        assertEquals(State.ACTIVE, state(true, engine = true, enginePanic = true, running = true, starting = true))
        assertEquals(State.ACTIVE, state(true, blocked = true)) // failed start: the TUN is up, nobody reads it
        assertEquals(State.ACTIVE, state(true, running = true, starting = true)) // restart, between two engines
        assertEquals(State.STARTING, state(true, starting = true))
    }

    /** Whatever the combination: "active" needs something that blocks. */
    @Test
    fun neverActiveWithoutABlock() {
        assertEquals(State.NOT_BLOCKING, state(true)) // VPN not allowed, revoked, process just started
        assertEquals(State.NOT_BLOCKING, state(true, engine = true, enginePanic = false, running = true))
        val b = listOf(false, true)
        for (stored in b) for (engine in b) for (ep in b) for (running in b) for (blocked in b) for (starting in b) {
            if (state(stored, engine, ep, running, blocked, starting) != State.ACTIVE) continue
            assertTrue(stored && (blocked || (engine && ep) || (!engine && running)))
        }
    }

    /** With panic on no tap switches anything off or on again: it leads to the PIN or into the app. */
    @Test
    fun taps() {
        assertEquals(Action.TURN_ON, PanicLogic.action(State.READY))
        assertEquals(Action.TURN_ON, PanicLogic.action(State.VPN_OFF))
        assertEquals(Action.RELEASE, PanicLogic.action(State.ACTIVE))
        assertEquals(Action.RELEASE, PanicLogic.action(State.STARTING))
        assertEquals(Action.OPEN_APP, PanicLogic.action(State.NOT_BLOCKING))
    }

    @Test
    fun tapTwice() {
        assertTrue(PanicLogic.fires(twice = false, armedAt = null, now = 5))
        assertFalse(PanicLogic.fires(twice = true, armedAt = null, now = 5))
        assertTrue(PanicLogic.fires(twice = true, armedAt = 1000, now = 1200))
        assertTrue(PanicLogic.fires(twice = true, armedAt = 1000, now = 1000 + PanicLogic.ARM_MS))
        assertFalse(PanicLogic.fires(twice = true, armedAt = 1000, now = 1001 + PanicLogic.ARM_MS))
        assertFalse(PanicLogic.fires(twice = true, armedAt = 1000, now = 10)) // clock from before a reboot
    }

    @Test
    fun coreConfig() {
        val conf = """{"default":"direct","apps":{"10123":"block"}}"""
        assertEquals(conf, PanicLogic.coreConfig(conf, false))
        val o = JSONObject(PanicLogic.coreConfig(conf, true))
        assertTrue(o.getBoolean("panic"))
        assertEquals("direct", o.getString("default"))
        assertEquals("block", o.getJSONObject("apps").getString("10123"))
    }

    /** The release switches a VPN off again only when panic itself had started it. */
    @Test
    fun startedVpn() {
        assertTrue(PanicLogic.startedVpn(engine = false, blocked = false, starting = false, wanted = false))
        assertFalse(PanicLogic.startedVpn(engine = true, blocked = false, starting = false, wanted = true))
        assertFalse(PanicLogic.startedVpn(engine = false, blocked = true, starting = false, wanted = true))
        assertFalse(PanicLogic.startedVpn(engine = false, blocked = false, starting = true, wanted = false))
        assertFalse(PanicLogic.startedVpn(engine = false, blocked = false, starting = false, wanted = true)) // crashed, the watchdog is on its way
    }

    @Test
    fun vpnTileCannotStopDuringPanic() {
        assertEquals(VpnTileLogic.Action.RELEASE, VpnTileLogic.inPanic(VpnTileLogic.Action.STOP))
        for (a in VpnTileLogic.Action.entries - VpnTileLogic.Action.STOP) assertEquals(a, VpnTileLogic.inPanic(a))
    }
}
