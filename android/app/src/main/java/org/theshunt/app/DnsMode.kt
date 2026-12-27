package org.theshunt.app

import android.os.Build
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle

/**
 * What happens to apps that ask a DNS server of their own (a built-in 8.8.8.8, a Pi-hole in
 * the LAN) instead of the VPN's: the core's dns_mode (all apps) and app_dns (one app).
 */
object DnsMode {
    const val ALLOW = "allow"
    const val REDIRECT = "redirect"
    const val BLOCK = "block"

    /** From harmless to strict. */
    val APP = listOf(ALLOW, REDIRECT, BLOCK)

    /** For all apps: no "block", that would be a phone without names. */
    val GLOBAL = listOf(ALLOW, REDIRECT)

    /**
     * The choices by UID for the core. Apps that share a UID look the same to it: the
     * strictest choice among them wins. Uninstalled apps ([uid] null) are left out.
     */
    fun byUid(apps: Map<String, String>, uid: (String) -> Int?): Map<String, String> {
        val out = mutableMapOf<String, String>()
        for ((pkg, mode) in apps) {
            val id = uid(pkg)?.toString() ?: continue
            if (APP.indexOf(mode) > APP.indexOf(out[id])) out[id] = mode
        }
        return out
    }
}

/** "DNS: …" below an app's name; opens the choice for this app. */
@Composable
fun AppDnsChoice(label: String, pkg: String, settings: Settings, update: (Settings) -> Unit) {
    val c = LocalShunt.current
    val own = settings.appDns[pkg]
    // Simple hides it, but shows a choice that is set
    if (own == null && !settings.shows("apps.dns")) return
    var open by remember { mutableStateOf(false) }
    val text = when (own) {
        DnsMode.ALLOW -> T("Own DNS: allowed")
        DnsMode.REDIRECT -> T("Own DNS: redirected")
        DnsMode.BLOCK -> T("DNS: blocked")
        else -> T("Own DNS: as for all apps")
    }
    Text(
        "$text ▾", Modifier.clickable { open = true }.padding(vertical = 4.dp), fontSize = 11.5.sp, maxLines = 1,
        color = when (own) { DnsMode.BLOCK -> c.bad; DnsMode.REDIRECT -> c.ok; DnsMode.ALLOW -> c.warn; else -> c.muted },
    )
    if (!open) return
    fun pick(mode: String?) {
        open = false
        update(settings.copy(appDns = if (mode == null) settings.appDns - pkg else settings.appDns + (pkg to mode)))
    }
    AlertDialog(
        onDismissRequest = { open = false },
        title = { Text(T("DNS of {app}", "app" to label)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(Gap.rows)) {
                Hint("Some apps ask a DNS server of their own (for example 8.8.8.8) and so get past the DNS filter.")
                Option(T("As for all apps"), if (settings.dnsMode == DnsMode.REDIRECT) T("Now: redirect.") else T("Now: allow."), own == null) { pick(null) }
                Option(T("Allow"), T("The app may ask its own DNS server; the DNS filter does not see those names."), own == DnsMode.ALLOW) { pick(DnsMode.ALLOW) }
                Option(T("Redirect"), T("Whatever DNS server the app asks, The Shunt answers, with the app's route and the DNS filter."), own == DnsMode.REDIRECT) { pick(DnsMode.REDIRECT) }
                Option(T("Block"), T("The app's own DNS queries are refused. Names another app has just looked up can still reach it from Android's memory. Its route stays."), own == DnsMode.BLOCK) { pick(DnsMode.BLOCK) }
                DnsLimits()
            }
        },
        confirmButton = { TextButton({ open = false }) { Text(T("Close")) } },
    )
}

@Composable
private fun Option(title: String, desc: String, selected: Boolean, onPick: () -> Unit) {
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

/** What redirect and block cannot do. */
@Composable
private fun DnsLimits() {
    Hint("Redirect and Block also refuse encrypted DNS (port 853 and known DNS servers). Apps that hide DNS in ordinary HTTPS are caught only for known providers.")
    if (Build.VERSION.SDK_INT < 30) Hint("On Android 10 the system asks for the apps: a choice per app then only counts for apps that ask a DNS server themselves.")
}

/** The default for all apps, in the DNS part of the Tunnels tab. */
@Composable
fun ForeignDnsSection(settings: Settings, update: (Settings) -> Unit) {
    // Simple hides it, but never while it is on
    if (!settings.shows("dns.servers") && settings.dnsMode == DnsMode.ALLOW) return
    val privateDns by VpnState.privateDnsMode.collectAsStateWithLifecycle()
    val ctx = LocalContext.current
    LaunchedEffect(Unit) { VpnState.refreshPrivateDnsMode(ctx) }
    val on = settings.dnsMode == DnsMode.REDIRECT
    Section("Apps with their own DNS server") {
        SwitchRow(
            "Redirect them to The Shunt's DNS", on, { update(settings.copy(dnsMode = if (it) DnsMode.REDIRECT else DnsMode.ALLOW)) },
            desc = "Some apps ask a DNS server of their own (for example 8.8.8.8) and so get past the DNS filter. Redirected, they get the answer of their route's DNS, filtered. This also catches a DNS server in your own network that an app asks directly.",
        )
        Hint("Single apps may stop working, for example company apps. Give those \"Allow\" on the Apps tab, below the app's name.")
        DnsLimits()
        if (on && privateDns == "hostname") {
            Text(T("Android's Private DNS is set to a provider. Redirect refuses that connection, so no app finds a server any more: set Private DNS to \"Off\"."), color = LocalShunt.current.bad, fontSize = 12.5.sp)
        }
    }
}
