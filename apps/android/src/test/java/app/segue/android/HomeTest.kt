package app.segue.android

import android.content.Intent
import android.graphics.Bitmap
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.core.view.drawToBitmap
import java.io.File
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "zh-rCN-w390dp-h844dp-xhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class HomeTest {
    @get:Rule val ui = createAndroidComposeRule<MainActivity>()
    private val app
        get() = ui.activity.application as Segue

    private val ready = Screen(signedIn = true, nodes = listOf("lab-west", "lab-east"))

    private fun capture(name: String) {
        ui.waitForIdle()
        val out = File("build/screens/$name.png")
        out.parentFile!!.mkdirs()
        val bitmap = ui.runOnIdle { ui.activity.window.decorView.drawToBitmap() }
        out.outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    @Test
    fun nodesAndWaterCannotDisconnect() {
        ui.waitUntil { !app.state.value.busy }
        capture("login")
        ui.onNodeWithText("Lab · 接入").performClick()
        ui.onNodeWithText("adb reverse tcp:18764 tcp:18764", substring = true).assertExists()
        ui.onNodeWithText("知道了").performClick()
        app.state.value = Screen(sentTo = "android@segue.example")
        ui.onNodeWithText("验证登录").assertIsNotEnabled()
        capture("code")
        app.state.value = ready
        capture("off")
        ui.onNodeWithText("自动选择").performClick()
        ui.onNodeWithText("lab-east").performClick()
        assertEquals("lab-east", app.state.value.selected)
        app.state.value = app.state.value.copy(phase = Phase.Starting)
        ui.onNodeWithText("取消连接").assertIsDisplayed()
        capture("starting")
        app.state.value = ready.copy(phase = Phase.Up)
        ui.onNodeWithText("隧道已连接").assertIsDisplayed()
        capture("connected-preview")
        ui.onRoot().performTouchInput { click(Offset(width * .35f, height * .25f)) }
        ui.waitForIdle()
        assertEquals(Phase.Up, app.state.value.phase)
        assertNull(shadowOf(app).nextStartedService)
        app.state.value = ready.copy(phase = Phase.Recovering)
        ui.onNodeWithText("隧道已连接").assertDoesNotExist()
        capture("recovering")
        app.state.value = ready.copy(phase = Phase.Held)
        capture("held")
        app.state.value = ready.copy(phase = Phase.Failed, message = "测试节点没有真实中继，已关闭 VPN。")
        ui.onNodeWithText("连接失败").assertIsDisplayed()
        ui.onNodeWithText("重新连接").assertIsEnabled()
        capture("failed")
    }

    @Test
    fun busyDoesNotLookConnectedAndLogoutRequiresConsent() {
        ui.waitUntil { !app.state.value.busy }
        app.state.value = ready.copy(busy = true, nodes = emptyList())
        ui.onNodeWithText("连接").assertIsNotEnabled()
        ui.onNodeWithText("断开连接").assertDoesNotExist()
        ui.onNodeWithText("未连接")
            .assert(
                SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite)
            )
        capture("sync")
        app.state.value = ready
        ui.onNodeWithContentDescription("更多操作").performClick()
        ui.onNodeWithText("退出登录").performClick()
        ui.onNodeWithText("退出登录？").assertIsDisplayed()
        ui.onNodeWithText("取消").performClick()
        assertTrue(app.state.value.signedIn)
    }

    @Test
    @Config(qualifiers = "zh-rCN-w360dp-h640dp-xhdpi")
    fun primaryActionFitsSmallScreenAtLargeType() {
        ui.waitUntil { !app.state.value.busy }
        app.state.value = ready
        for (scale in listOf(1.3f, 2f)) {
            ui.runOnIdle { org.robolectric.RuntimeEnvironment.setFontScale(scale) }
            ui.activityRule.scenario.recreate()
            ui.onNodeWithText("连接").assertIsDisplayed().assertIsEnabled()
            val bounds = ui.onNodeWithText("连接").fetchSemanticsNode().boundsInRoot
            assertTrue(bounds.bottom <= ui.onRoot().fetchSemanticsNode().boundsInRoot.bottom)
            capture("compact-$scale")
        }
    }

    @Test
    @Config(qualifiers = "zh-rCN-w390dp-h844dp-night-xhdpi")
    fun darkPreview() {
        ui.waitUntil { !app.state.value.busy }
        app.state.value = ready
        capture("dark-off")
        app.state.value = ready.copy(phase = Phase.Up)
        capture("dark-preview")
    }

    @Test
    @Config(sdk = [29, 35])
    fun foregroundDenialReportsFailureWithoutStartingAnEngine() {
        ui.waitUntil { !app.state.value.busy }
        val controller = Robolectric.buildService(TunnelService::class.java).create()
        val service = controller.get()
        app.state.value = ready.copy(phase = Phase.Starting, runId = 1)
        shadowOf(service).setThrowInStartForeground(SecurityException("denied"))
        service.onStartCommand(Intent().putExtra(TunnelService.RUN, 1), 0, 1)
        assertEquals(Phase.Failed, app.state.value.phase)
        assertTrue(app.state.value.message.orEmpty().contains("前台服务"))
        assertEquals(0, service.checkTunnel(true))
        controller.destroy()
    }

    @Test
    fun startupStopAndRevokeNeverPublishConnected() {
        ui.waitUntil { !app.state.value.busy }
        val controller = Robolectric.buildService(TunnelService::class.java).create()
        val service = controller.get()
        for (id in 1..3) {
            app.state.value = ready.copy(phase = Phase.Starting, runId = id)
            service.onStartCommand(Intent().putExtra(TunnelService.RUN, id), 0, id)
            assertTrue(shadowOf(service).isLastForegroundNotificationAttached)
            assertEquals(1, shadowOf(service).lastForegroundNotification.actions.size)
            service.onStartCommand(
                Intent(TunnelService.STOP).putExtra(TunnelService.RUN, id - 1),
                0,
                id,
            )
            assertEquals(Phase.Starting, app.state.value.phase)
            assertEquals(1, service.checkTunnel(true))
            if (id == 2) service.onRevoke()
            else
                service.onStartCommand(
                    Intent(TunnelService.STOP).putExtra(TunnelService.RUN, id),
                    0,
                    id,
                )
            assertEquals(0, service.checkTunnel(true))
            ui.waitUntil(3000) { app.state.value.phase == Phase.Off }
            assertTrue(shadowOf(service).isForegroundStopped)
            if (id == 2) assertTrue(app.state.value.message.orEmpty().contains("撤销"))
            else assertNull(app.state.value.message)
        }
        controller.destroy()
    }

    @Test
    fun staleNetworkAndConnectionReceiptsCannotRestoreUp() {
        val first = TunnelRun(1, false, 100)
        val old = first.networkGeneration
        assertEquals(Phase.Up, first.phase(true, 200))
        first.invalidate()
        first.engineGeneration = first.networkGeneration
        assertFalse(first.accepts(ready.copy(runId = 1, phase = Phase.Recovering), old))
        assertFalse(
            first.accepts(ready.copy(runId = 2, phase = Phase.Starting), first.networkGeneration)
        )
        first.stop(revoke = true)
        assertNull(first.phase(true, 300))
        val second = TunnelRun(2, true, 400)
        assertEquals(Phase.Starting, second.phase(true, 30_399))
        assertNull(second.phase(true, 30_400))
        assertTrue(second.failure.orEmpty().contains("中继"))
    }
}
