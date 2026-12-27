package org.theshunt.app

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.theshunt.app.VpnTileLogic.Action
import org.theshunt.app.VpnTileLogic.State

class VpnTileTest {
    private fun state(running: Boolean = false, blocked: Boolean = false, starting: Boolean = false, consent: Boolean = true, hasTunnel: Boolean = true) =
        VpnTileLogic.state(running, blocked, starting, consent, hasTunnel)

    @Test
    fun states() {
        assertEquals(State.OFF, state())
        assertEquals(State.STARTING, state(starting = true))
        assertEquals(State.ON, state(running = true))
        // startRequested stays set after a start that worked
        assertEquals(State.ON, state(running = true, starting = true))
        assertEquals(State.BLOCKED, state(blocked = true))
        assertEquals(State.BLOCKED, state(blocked = true, starting = true)) // "Try again" is at work
        assertEquals(State.UNAVAILABLE, state(consent = false))
        assertEquals(State.UNAVAILABLE, state(hasTunnel = false))
    }

    /** Always-on starts the VPN without asking the app: what is up shows, also with nothing set up. */
    @Test
    fun whatIsUpWins() {
        assertEquals(State.ON, state(running = true, consent = false, hasTunnel = false))
        assertEquals(State.BLOCKED, state(blocked = true, consent = false, hasTunnel = false))
        assertEquals(State.STARTING, state(starting = true, hasTunnel = false))
    }

    @Test
    fun taps() {
        assertEquals(Action.START, VpnTileLogic.tap(State.OFF) { true })
        assertEquals(Action.OPEN_APP, VpnTileLogic.tap(State.OFF) { false })
        // asking for the permission can end another app's VPN: only when the tap starts ours
        val never = { fail("prepare asked"); true }
        assertEquals(Action.STOP, VpnTileLogic.tap(State.ON, never))
        assertEquals(Action.NONE, VpnTileLogic.tap(State.STARTING, never))
        assertEquals(Action.OPEN_APP, VpnTileLogic.tap(State.BLOCKED, never))
        assertEquals(Action.OPEN_APP, VpnTileLogic.tap(State.UNAVAILABLE, never))
    }

    @Test
    fun onlyStopNeedsUnlock() {
        assertTrue(VpnTileLogic.needsUnlock(Action.STOP, locked = true, secure = true))
        assertTrue(VpnTileLogic.needsUnlock(Action.STOP, locked = true, secure = false))
        assertTrue(VpnTileLogic.needsUnlock(Action.STOP, locked = false, secure = true))
        assertFalse(VpnTileLogic.needsUnlock(Action.STOP, locked = false, secure = false))
        for (a in Action.entries - Action.STOP) assertFalse(VpnTileLogic.needsUnlock(a, locked = true, secure = true))
    }

    @Test
    fun coreStatus() {
        val on = VpnTileLogic.on(JSONObject("""{"tunnels":[
            {"up":true,"health":{"state":"ok"}}, {"up":true,"health":{"state":"idle"}}, {"idle":true},
            {"up":true,"health":{"state":"down"}}, {"up":false,"health":{"state":"ok"}}, {"up":true}]}"""))
        assertEquals(3, on.tunnels)
        assertFalse(on.special)
        assertEquals(0, VpnTileLogic.on(JSONObject("{}")).tunnels)
        assertTrue(VpnTileLogic.on(JSONObject("""{"override":{"panic":true}}""")).panic)
        val pass = VpnTileLogic.on(JSONObject("""{"override":{"panic":false,"pass_left":12}}"""))
        assertTrue(pass.pass && pass.special && !pass.panic)
        assertFalse(VpnTileLogic.on(JSONObject("""{"override":{"panic":false,"pass_left":0}}""")).special)
    }
}
