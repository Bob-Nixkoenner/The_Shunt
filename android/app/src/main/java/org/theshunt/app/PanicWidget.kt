package org.theshunt.app

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.widget.RemoteViews

/**
 * Home screen button "PANIC". A tap blocks everything (without asking, it never toggles); while
 * panic is on it opens the release instead, which asks for the PIN. Redrawn by [Panic.watch] on
 * every change, and by Android after a reboot; the taps are PendingIntents, so they work with
 * the app's process gone too.
 */
class PanicWidget : AppWidgetProvider() {
    override fun onUpdate(ctx: Context, mgr: AppWidgetManager, ids: IntArray) = update(ctx)

    companion object {
        /** The first of two taps ("tap twice"), elapsedRealtime; null = none. Main thread only. */
        var armedAt: Long? = null

        fun update(ctx: Context) {
            val mgr = AppWidgetManager.getInstance(ctx) ?: return // a device without widgets
            val ids = mgr.getAppWidgetIds(ComponentName(ctx, PanicWidget::class.java))
            if (ids.isNotEmpty()) mgr.updateAppWidget(ids, views(ctx))
        }

        private fun views(ctx: Context): RemoteViews {
            val s = Panic.state.value
            val armed = armedAt != null && PanicLogic.action(s) == PanicLogic.Action.TURN_ON
            val (title, sub, back) = when {
                armed -> Triple(T("PANIC"), T("Tap again"), R.drawable.widget_panic_warn)
                s == PanicLogic.State.VPN_OFF -> Triple(T("PANIC"), T("VPN off"), R.drawable.widget_panic_off)
                s == PanicLogic.State.READY -> Triple(T("PANIC"), T("Block everything"), R.drawable.widget_panic_ready)
                s == PanicLogic.State.STARTING -> Triple(T("PANIC"), T("Starting…"), R.drawable.widget_panic_active)
                s == PanicLogic.State.ACTIVE -> Triple(T("Blocked"), T("PANIC is on"), R.drawable.widget_panic_active)
                else -> Triple(T("NOT blocked"), T("Open the app"), R.drawable.widget_panic_warn)
            }
            return RemoteViews(ctx.packageName, R.layout.panic_widget).apply {
                setTextViewText(R.id.panic_title, title)
                setTextViewText(R.id.panic_sub, sub)
                setInt(R.id.panic_root, "setBackgroundResource", back)
                setContentDescription(R.id.panic_root, "$title. $sub")
                setOnClickPendingIntent(R.id.panic_root, tap(ctx, PanicLogic.action(s)))
            }
        }

        private fun tap(ctx: Context, a: PanicLogic.Action): PendingIntent {
            val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            return when (a) {
                PanicLogic.Action.TURN_ON -> PendingIntent.getBroadcast(
                    ctx, 0, Intent(ctx, PanicReceiver::class.java).setAction(PanicReceiver.ACTION_TAP).addFlags(Intent.FLAG_RECEIVER_FOREGROUND), flags,
                )
                PanicLogic.Action.RELEASE -> PendingIntent.getActivity(ctx, 4, Panic.release(ctx), flags)
                PanicLogic.Action.OPEN_APP -> PendingIntent.getActivity(ctx, 0, Intent(ctx, MainActivity::class.java), flags)
            }
        }
    }
}
