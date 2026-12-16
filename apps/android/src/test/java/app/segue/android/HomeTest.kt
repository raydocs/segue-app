package app.segue.android

import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.NetworkCapabilities
import android.os.SystemClock
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.unit.dp
import androidx.core.view.drawToBitmap
import androidx.lifecycle.Lifecycle
import java.io.File
import java.net.InetAddress
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadows.ShadowNetwork
import org.robolectric.shadows.ShadowNetworkCapabilities
import org.robolectric.shadows.ShadowVpnService
import org.robolectric.util.ReflectionHelpers

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "zh-rCN-w390dp-h844dp-xhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class HomeTest {
    @get:Rule val ui = createAndroidComposeRule<MainActivity>()
    private val app
        get() = ui.activity.application as Segue

    private val ready =
        Screen(signedIn = true, nodes = listOf("lab-west", "lab-east"), validUntil = Long.MAX_VALUE)

    // The off-thread watercolour pass is independent of the Compose test clock.
    private fun awaitWater() {
        val view = ui.activity.window.decorView
        ui.waitUntil(5000) {
            val image = ui.runOnIdle { view.drawToBitmap() }
            val painted = image.getPixel(image.width / 4, image.height / 3) != image.getPixel(1, 1)
            image.recycle()
            painted
        }
    }

    private fun capture(name: String) {
        ui.waitForIdle()
        awaitWater()
        val out = File("build/screens/$name.png")
        out.parentFile!!.mkdirs()
        val bitmap =
            ui.runOnIdle {
                val page = ui.activity.window.decorView.drawToBitmap()
                val dialog = org.robolectric.shadows.ShadowDialog.getLatestDialog()
                if (dialog?.isShowing == true) {
                    dialog.window!!.decorView.draw(android.graphics.Canvas(page))
                }
                page
            }
        out.outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    private fun stopRetry() {
        ui.onNodeWithText("断开连接").assertDoesNotExist()
        ui.onNodeWithText("停止重连将关闭 VPN", substring = true).assertIsDisplayed()
        ui.onNodeWithText("停止重连").assertIsEnabled().performClick()
        val stop = shadowOf(app).nextStartedService
        assertEquals(TunnelService.STOP, stop.action)
        assertEquals(app.state.value.runId, stop.getIntExtra(TunnelService.RUN, -1))
        assertEquals(Phase.Stopping, app.state.value.phase)
        assertNull(shadowOf(app).nextStartedService)
    }

    @Test
    fun nodesAndWaterCannotDisconnect() {
        ui.waitUntil { !app.state.value.busy }
        capture("login")
        ui.onNodeWithText("Lab · 接入").performClick()
        ui.onNodeWithText("接入测试服务").performClick()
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
        ui.onNodeWithText("lab-east").performClick()
        ui.onNode(hasText("lab-east") and isSelected()).assertIsDisplayed()
        ui.onNodeWithText("lab-west").assertIsNotSelected()
        capture("node-sheet")
        ui.onNodeWithText("取消").performClick()
        assertEquals("lab-east", app.state.value.selected)
        ui.onNodeWithText("连接").assertIsEnabled()
        app.state.value = app.state.value.copy(phase = Phase.Starting)
        ui.onNodeWithText("取消连接").assertIsDisplayed()
        capture("starting")
        app.state.value = ready.copy(phase = Phase.Up)
        ui.onNodeWithText("双鱼预览").assertIsDisplayed()
        ui.onAllNodesWithText("VPN 未连接", substring = true).assertCountEquals(1)
        ui.onNodeWithText("仅模拟 · VPN 未连接").assertIsDisplayed()
        ui.onNodeWithText("无真实中继 · 无 AI 保护").assertIsDisplayed()
        ui.onNodeWithText("中继已确认", substring = true).assertDoesNotExist()
        ui.onNodeWithText("隧道已连接").assertDoesNotExist()
        capture("connected-preview")
        ui.onRoot().performTouchInput { click(Offset(width * .35f, height * .25f)) }
        ui.waitForIdle()
        assertEquals(Phase.Up, app.state.value.phase)
        assertNull(shadowOf(app).nextStartedService)
        app.state.value = ready.copy(phase = Phase.Recovering, runId = 7)
        ui.onNodeWithText("双鱼预览").assertDoesNotExist()
        capture("recovering")
        stopRetry()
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
    @Config(qualifiers = "zh-rCN-w320dp-h568dp-xhdpi")
    fun offlineRetryAndDisconnectFitNarrowScreen() {
        ui.waitUntil { !app.state.value.busy }
        ui.runOnIdle { org.robolectric.RuntimeEnvironment.setFontScale(2f) }
        ui.activityRule.scenario.recreate()
        app.state.value = Screen(signedIn = true, message = "测试服务未连接\n检查服务和 USB 转发")
        capture("offline")
        ui.onNodeWithText("同步配置").assertIsDisplayed().assertIsEnabled()
        ui.onNodeWithText("连接").assertDoesNotExist()
        val longName = "east-" + "long-region-".repeat(6)
        val last = longName + "west"
        val choices =
            listOf(longName) + (1..9).map { "lab-north-$it" } + listOf(longName + "east", last)
        app.state.value = ready.copy(nodes = choices, selected = longName)
        ui.onNodeWithText(longName).performClick()
        ui.onNode(hasText(longName) and isSelected()).performScrollTo().assertIsDisplayed()
        capture("narrow-sheet")
        ui.onNodeWithText(last).assertIsNotDisplayed()
        ui.onNodeWithText(last).performScrollTo().assertIsDisplayed()
        capture("narrow-last")
        ui.onAllNodesWithText("查看全名").onLast().performClick()
        val detail = ui.onNodeWithText(last).assertIsDisplayed().getUnclippedBoundsInRoot()
        val header = ui.onNodeWithText("节点全名").getUnclippedBoundsInRoot()
        val select = ui.onNodeWithText("选择此节点").assertIsDisplayed().getUnclippedBoundsInRoot()
        assertTrue(detail.top > header.bottom && detail.bottom < select.top)
        ui.onNodeWithText("查看全名").assertDoesNotExist()
        capture("narrow-full")
        assertEquals(longName, app.state.value.selected)
        ui.onNodeWithText("返回").performClick()
        ui.onNodeWithText(last).assertIsDisplayed()
        ui.onAllNodesWithText("查看全名").onLast().performClick()
        ui.onNodeWithText("选择此节点").performClick()
        assertEquals(last, app.state.value.selected)
        ui.onNodeWithText(last).performClick()
        ui.onNode(hasText(last) and isSelected()).performScrollTo().assertIsDisplayed()
        capture("narrow-selected")
        ui.onNodeWithText("取消").performClick()
        assertEquals(last, app.state.value.selected)
        capture("narrow-cancelled")
        val similar = listOf("pacific-long-north-region-01", "pacific-long-south-region-01")
        app.state.value = ready.copy(nodes = similar, selected = similar.first())
        ui.onNodeWithText(similar.first()).performClick()
        ui.onNodeWithText("查看全名").assertDoesNotExist()
        ui.onNodeWithText(similar.last()).performScrollTo().assertIsDisplayed()
        capture("narrow-similar")
        ui.onNodeWithText("取消").performClick()
        app.state.value =
            ready.copy(nodes = listOf(longName), selected = longName, phase = Phase.Recovering)
        capture("narrow-recovery")
        ui.onNodeWithText("停止重连").assertIsDisplayed().assertIsEnabled()
        ui.onNodeWithContentDescription("更多操作").assertWidthIsAtLeast(48.dp)
        val footer = ui.onNodeWithText("无真实中继", substring = true).getUnclippedBoundsInRoot()
        assertTrue(footer.bottom <= ui.onRoot().getUnclippedBoundsInRoot().bottom)
        ui.onNodeWithText(longName).assertHeightIsAtLeast(48.dp).performClick()
        ui.onNode(hasText(longName) and hasAnyAncestor(isDialog())).assertIsDisplayed()
        capture("narrow-current")
        ui.onNodeWithText("知道了").performClick()
        assertEquals(longName, app.state.value.selected)
        ui.onRoot().performTouchInput { swipeUp() }
        ui.waitForIdle()
        assertNull(shadowOf(app).nextStartedService)
    }

    @Test
    fun labPreviewIsLocalAndCanEndBeforeOrAfterSimulatedHandoff() {
        ui.waitUntil { !app.state.value.busy }
        val original = app.state.value
        fun start() {
            ui.onNodeWithText("Lab · 接入").performClick()
            ui.waitForIdle()
            ui.mainClock.autoAdvance = false
            ui.onNodeWithText("双鱼模拟预览").performClick()
            ui.mainClock.advanceTimeByFrame()
            ui.waitForIdle()
        }
        start()
        ui.mainClock.advanceTimeBy(320)
        ui.onNodeWithText("模拟连接中").assertIsDisplayed()
        ui.onNodeWithText("结束预览").performClick()
        ui.mainClock.advanceTimeBy(3000)
        ui.onNodeWithText("登录 Segue").assertIsDisplayed()
        ui.mainClock.autoAdvance = true
        start()
        ui.mainClock.advanceTimeBy(4300)
        ui.onNodeWithText("双鱼预览").assertIsDisplayed()
        ui.mainClock.autoAdvance = true
        ui.onNodeWithText("Lab · 模拟").performClick()
        ui.waitForIdle()
        ui.mainClock.autoAdvance = false
        ui.onNodeWithText("模拟切网").performClick()
        ui.mainClock.advanceTimeByFrame()
        ui.waitForIdle()
        ui.mainClock.advanceTimeBy(256)
        ui.onNodeWithText("等待网络").assertIsDisplayed()
        ui.onNodeWithText("结束预览").assertIsDisplayed()
        ui.mainClock.advanceTimeBy(1800)
        ui.onNodeWithText("正在重连").assertIsDisplayed()
        ui.onNodeWithText("结束预览").assertIsDisplayed()
        ui.mainClock.advanceTimeBy(2000)
        ui.onNodeWithText("双鱼预览").assertIsDisplayed()
        ui.onNodeWithText("结束预览").performClick()
        ui.mainClock.autoAdvance = true
        ui.onNodeWithText("登录 Segue").assertIsDisplayed()
        assertEquals(original, app.state.value)
        assertNull(shadowOf(ui.activity).lastRequestedPermission)
        assertNull(shadowOf(app).nextStartedService)
    }

    @Test
    fun bubblesLeaveNoTraceWhenIdle() {
        ui.waitUntil { !app.state.value.busy }
        app.state.value = ready.copy(phase = Phase.Failed)
        ui.onNodeWithText("连接失败").assertIsDisplayed()
        awaitWater()
        ui.mainClock.autoAdvance = false
        app.state.value = ready
        fun frameAfter(ms: Long): Bitmap {
            ui.mainClock.advanceTimeBy(ms)
            return ui.runOnIdle { ui.activity.window.decorView.drawToBitmap() }
        }
        val still = frameAfter(96)
        assertFalse(still.sameAs(frameAfter(784)))
        assertTrue(still.sameAs(frameAfter(1184)))
        assertFalse(still.sameAs(frameAfter(768)))
        assertTrue(still.sameAs(frameAfter(1600)))
        assertTrue(still.sameAs(frameAfter(3200)))
    }

    @Test
    fun onlyConfirmationRevealsTheRedCoatAndSecondFish() {
        ui.waitUntil { !app.state.value.busy }
        app.state.value = ready.copy(phase = Phase.Held)
        awaitWater()
        val decor = ui.activity.window.decorView
        fun frame() = ui.runOnIdle { decor.drawToBitmap() }
        fun Bitmap.leftBank() =
            Bitmap.createBitmap(this, width / 6, height * 2 / 5, width / 5, height / 9)
        fun Bitmap.hasRedCoat(): Boolean {
            for (y in height / 5..height / 2 step 6) for (x in width / 2..width * 9 / 10 step 6) {
                val c = getPixel(x, y)
                if (Color.red(c) - Color.green(c) > 70) return true
            }
            return false
        }
        val empty = frame().leftBank()
        app.state.value = ready.copy(phase = Phase.Starting)
        ui.onNodeWithText("取消连接").assertIsDisplayed()
        assertFalse(frame().hasRedCoat())
        app.state.value = ready.copy(phase = Phase.Up)
        ui.onNodeWithText("双鱼预览").assertIsDisplayed()
        val pair = frame()
        assertTrue(pair.hasRedCoat())
        assertFalse(empty.sameAs(pair.leftBank()))
        ui.mainClock.autoAdvance = false
        app.state.value = ready.copy(phase = Phase.Recovering)
        ui.mainClock.advanceTimeBy(64)
        ui.onNodeWithText("双鱼预览").assertDoesNotExist()
        val shadow = frame()
        assertFalse(shadow.hasRedCoat())
        assertTrue(empty.sameAs(shadow.leftBank()))
    }

    @Test
    fun onlyTouchingTheKoiMovesItAndItReturnsToRest() {
        ui.waitUntil { !app.state.value.busy }
        ui.onNodeWithText("Lab · 接入").performClick()
        ui.onNodeWithText("双鱼模拟预览").performClick()
        ui.onNodeWithText("双鱼预览").assertIsDisplayed()
        awaitWater()
        ui.mainClock.autoAdvance = false
        fun frame() = ui.runOnIdle { ui.activity.window.decorView.drawToBitmap() }
        fun tap(x: Float) {
            ui.onRoot().performTouchInput { click(Offset(width * x, height * .285f)) }
            ui.mainClock.advanceTimeByFrame()
            ui.waitForIdle()
            ui.mainClock.advanceTimeBy(784)
        }
        // The red head is on the right, beyond the reach of a ripple from the left bank.
        fun head(image: Bitmap) =
            Bitmap.createBitmap(
                image,
                image.width * 2 / 3,
                image.height / 5,
                image.width / 6,
                image.height / 8,
            )
        val still = frame()
        tap(.18f)
        val water = frame()
        assertFalse(still.sameAs(water))
        assertTrue(head(still).sameAs(head(water)))
        ui.mainClock.advanceTimeBy(1800)
        ui.waitForIdle()
        tap(.67f)
        assertFalse(head(still).sameAs(head(frame())))
        ui.mainClock.advanceTimeBy(1800)
        assertFalse(still.sameAs(frame()))
        ui.mainClock.advanceTimeBy(800)
        assertTrue(still.sameAs(frame()))
        assertNull(shadowOf(app).nextStartedService)
    }

    @Test
    fun reducedMotionKeepsThePondStillDuringTouch() {
        ui.waitUntil { !app.state.value.busy }
        fun durationScale(scale: Float) =
            ReflectionHelpers.callStaticMethod<Unit>(
                android.animation.ValueAnimator::class.java,
                "setDurationScale",
                ReflectionHelpers.ClassParameter.from(Float::class.javaPrimitiveType, scale),
            )
        durationScale(0f)
        try {
            ui.activityRule.scenario.recreate()
            app.state.value = ready.copy(phase = Phase.Starting)
            ui.onNodeWithText("取消连接").assertIsEnabled()
            awaitWater()
            ui.mainClock.autoAdvance = false
            val before = ui.runOnIdle { ui.activity.window.decorView.drawToBitmap() }
            ui.onRoot().performTouchInput { click(Offset(width * .63f, height * .3f)) }
            ui.mainClock.advanceTimeBy(640)
            val after = ui.runOnIdle { ui.activity.window.decorView.drawToBitmap() }
            assertTrue(before.sameAs(after))
            assertNull(shadowOf(app).nextStartedService)
            ui.mainClock.autoAdvance = true
            ui.onNodeWithText("Lab · 选项").performClick()
            ui.onNodeWithText("减少动态效果 · 系统已开启").assertIsNotEnabled()
            capture("reduced")
        } finally {
            durationScale(1f)
        }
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
    fun resumeChecksTicketAndResendDeadlinesWithoutRestartingVpn() {
        ui.waitUntil { !app.state.value.busy }
        val scenario = ui.activityRule.scenario
        app.state.value =
            Screen(
                sentTo = "android@segue.example",
                resendAt = SystemClock.elapsedRealtime() + 10_000,
            )
        ui.onNodeWithText("重新发送", substring = true).assertIsNotEnabled()
        scenario.moveToState(Lifecycle.State.CREATED)
        org.robolectric.shadows.ShadowSystemClock.advanceBy(java.time.Duration.ofSeconds(11))
        scenario.moveToState(Lifecycle.State.RESUMED)
        ui.onNodeWithText("重新发送").assertIsEnabled()
        app.state.value = ready
        scenario.moveToState(Lifecycle.State.CREATED)
        app.state.value = ready.copy(validUntil = System.currentTimeMillis() / 1000)
        scenario.moveToState(Lifecycle.State.RESUMED)
        ui.onNodeWithText("配置已过期，请重新同步。").assertIsDisplayed()
        ui.onNodeWithText("同步配置").assertIsEnabled()
        capture("expired")
        assertNull(shadowOf(app).nextStartedService)
    }

    @Test
    @Config(sdk = [29, 35])
    fun handoffWaitsForCurrentDnsAndIgnoresLateCallbacks() {
        val wifi = ShadowNetwork.newInstance(1)
        val cell = ShadowNetwork.newInstance(2)
        fun dns(ip: String) =
            LinkProperties().apply { setDnsServers(listOf(InetAddress.getByName(ip))) }
        val first = dns("192.0.2.1")
        val second = dns("2001:db8::2")
        val run = TunnelRun(1, false, 0)
        val path = DefaultPath { run.invalidate(it) }
        path.onAvailable(wifi)
        assertEquals(Phase.Waiting, run.pathPhase())
        path.onLinkPropertiesChanged(wifi, first)
        assertEquals(Phase.Starting, run.pathPhase())
        assertEquals(first.dnsServers, run.networkGeneration.servers)
        run.engineGeneration = run.networkGeneration
        assertEquals(Phase.Up, run.phase(true, 100))
        path.onAvailable(cell)
        assertTrue(run.networkGeneration.servers.isEmpty())
        assertNull(run.phase(true, 200))
        path.onLinkPropertiesChanged(cell, second)
        assertEquals(Phase.Recovering, run.pathPhase())
        val current = run.networkGeneration
        path.onLost(wifi)
        path.onLinkPropertiesChanged(wifi, first)
        path.onLinkPropertiesChanged(cell, second)
        assertSame(current, run.networkGeneration)
        assertEquals(second.dnsServers, current.servers)
        path.onBlockedStatusChanged(cell, true)
        path.onLinkPropertiesChanged(cell, first)
        assertTrue(run.networkGeneration.servers.isEmpty())
        path.onBlockedStatusChanged(cell, false)
        assertEquals(first.dnsServers, run.networkGeneration.servers)
        run.engineGeneration = run.networkGeneration
        assertEquals(Phase.Recovering, run.phase(false, 300))
        assertEquals(Phase.Up, run.phase(true, 400))
        assertNull(run.phase(true, 60_400))
        assertNotSame(run.engineGeneration, run.networkGeneration)
        path.onLost(cell)
        assertTrue(run.networkGeneration.servers.isEmpty())
        run.wake.drainPermits()
        run.stop(revoke = true)
        assertTrue(run.wake.tryAcquire())
        assertTrue(run.revoked)
    }

    @Test
    @Config(qualifiers = "zh-rCN-w390dp-h844dp-night-xhdpi")
    fun darkPreview() {
        ui.waitUntil { !app.state.value.busy }
        app.state.value = ready
        capture("dark-off")
        ui.onNodeWithText("Lab · 选项").performClick()
        capture("dark-options")
        ui.onNodeWithText("接入测试服务").performClick()
        ui.onNodeWithText("接入测试服务").assertIsDisplayed()
        capture("dark-instructions")
        ui.onNodeWithText("知道了").performClick()
        ui.onNodeWithText("自动选择").performClick()
        capture("dark-sheet")
        ui.onNodeWithText("取消").performClick()
        app.state.value = ready.copy(phase = Phase.Up)
        capture("dark-preview")
        app.state.value = ready.copy(phase = Phase.Waiting, runId = 9)
        ui.onNodeWithText("等待网络").assertIsDisplayed()
        capture("waiting")
        stopRetry()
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
    fun labWithoutResolversStopsForegroundAndOffersRetry() {
        ui.waitUntil { !app.state.value.busy }
        val controller = Robolectric.buildService(TunnelService::class.java).create()
        val service = controller.get()
        app.state.value = ready.copy(phase = Phase.Starting, runId = 1)
        service.onStartCommand(Intent().putExtra(TunnelService.RUN, 1), 0, 1)
        ui.waitUntil(3000) { app.state.value.phase == Phase.Failed }
        assertTrue(shadowOf(service).isForegroundStopped)
        ui.onNodeWithText("没有可用的网络或 DNS", substring = true).assertIsDisplayed()
        ui.onNodeWithText("重新连接").assertIsEnabled()
        capture("no-dns")
        controller.destroy()
    }

    @Test
    fun startupStopAndRevokeNeverPublishConnected() {
        ui.waitUntil { !app.state.value.busy }
        val controller = Robolectric.buildService(TunnelService::class.java).create()
        val service = controller.get()
        // Looking up the Activity through the rule drains queued main-thread callbacks,
        // including the offline worker's finish. Dispatch the start/stop burst first.
        val state = app.state
        var stale = Intent(TunnelService.STOP).putExtra(TunnelService.RUN, 0)
        for (id in 1..3) {
            state.value = ready.copy(phase = Phase.Starting, runId = id)
            service.onStartCommand(Intent().putExtra(TunnelService.RUN, id), 0, id)
            assertTrue(shadowOf(service).isLastForegroundNotificationAttached)
            val action = shadowOf(service).lastForegroundNotification.actions.single()
            val stop = shadowOf(action.actionIntent).savedIntent
            assertEquals(TunnelService.STOP, stop.action)
            assertEquals(id, stop.getIntExtra(TunnelService.RUN, -1))
            service.onStartCommand(stale, 0, id)
            assertEquals(Phase.Starting, state.value.phase)
            assertEquals(1, service.checkTunnel(true))
            if (id == 2) kotlin.concurrent.thread { service.onRevoke() }.join()
            else service.onStartCommand(stop, 0, id)
            stale = stop
            assertEquals(0, service.checkTunnel(true))
            ui.waitUntil(3000) {
                shadowOf(android.os.Looper.getMainLooper()).idle()
                state.value.phase == if (id == 2) Phase.Denied else Phase.Off
            }
            assertTrue(shadowOf(service).isForegroundStopped)
            if (id == 2) {
                assertTrue(state.value.message.orEmpty().contains("撤销"))
                capture("revoked")
            } else assertNull(state.value.message)
        }
        controller.destroy()
    }

    @Test
    @Config(qualifiers = "zh-rCN-w320dp-h568dp-xhdpi")
    fun cancelLabWarningBeforeSystemPromptsKeepsThePondIdle() {
        ui.waitUntil { !app.state.value.busy }
        ui.runOnIdle { org.robolectric.RuntimeEnvironment.setFontScale(2f) }
        ui.activityRule.scenario.recreate()
        shadowOf(app).denyPermissions(android.Manifest.permission.POST_NOTIFICATIONS)
        app.state.value = ready
        ui.onNodeWithText("连接").performClick()
        ui.onNodeWithText("授权可能替换其他 VPN", substring = true).assertIsDisplayed()
        val warning = ui.onNodeWithText("不提供 AI 保护", substring = true).assertIsDisplayed()
        val proceed = ui.onNodeWithText("继续授权").assertIsEnabled().assertIsDisplayed()
        assertTrue(
            warning.getUnclippedBoundsInRoot().bottom < proceed.getUnclippedBoundsInRoot().top
        )
        capture("narrow-warning")
        ui.onNodeWithText("取消").assertIsDisplayed().performClick()
        ui.onNodeWithText("连接").assertIsEnabled()
        assertEquals(ready, app.state.value)
        assertNull(shadowOf(ui.activity).lastRequestedPermission)
        assertNull(shadowOf(ui.activity).nextStartedActivityForResult)
        assertNull(shadowOf(app).nextStartedService)
        ui.onNodeWithText("连接").performClick()
        ui.onNodeWithText("继续授权").performClick()
        assertTrue(
            shadowOf(ui.activity)
                .lastRequestedPermission
                .requestedPermissions
                .contains(android.Manifest.permission.POST_NOTIFICATIONS)
        )
    }

    @Test
    @Config(qualifiers = "zh-rCN-w800dp-h1024dp-night-xhdpi")
    fun tabletRecreationDropsStaleConsentAndNodeSelection() {
        ui.waitUntil { !app.state.value.busy }
        app.state.value = ready
        ui.onNodeWithText("自动选择").performClick()
        val staleSelect =
            ui.onNodeWithText("lab-east")
                .fetchSemanticsNode()
                .config[androidx.compose.ui.semantics.SemanticsActions.OnClick]
                .action!!
        ui.onNodeWithText("lab-west").performClick()
        ui.onNodeWithText("连接").performClick()
        capture("tablet-warning")
        ui.activityRule.scenario.recreate()
        ui.onNodeWithText("继续授权").assertDoesNotExist()
        ui.onNodeWithText("lab-west").assertIsDisplayed()
        shadowOf(app).grantPermissions(android.Manifest.permission.POST_NOTIFICATIONS)
        val request = Intent("app.segue.android.TEST_VPN_CONSENT")
        ShadowVpnService.setPrepareResult(request)
        ui.onNodeWithText("连接").performClick()
        ui.onNodeWithText("继续授权").performClick()
        val requestCode = shadowOf(ui.activity).nextStartedActivityForResult.requestCode
        ui.runOnIdle { staleSelect() }
        assertEquals("lab-west", app.state.value.selected)
        // Simulate losing in-memory state while the system dialog owns the screen.
        app.state.value = Screen()
        ui.activityRule.scenario.recreate()
        ShadowVpnService.setPrepareResult(null)
        assertTrue(
            ui.activity.activityResultRegistry.dispatchResult(
                requestCode,
                android.app.Activity.RESULT_OK,
                null,
            )
        )
        ui.onNodeWithText("登录 Segue").assertIsDisplayed()
        assertNull(shadowOf(app).nextStartedService)
        assertEquals(Screen(), app.state.value)
        capture("tablet-cold")
    }

    @Implements(android.net.VpnService::class)
    class ManagedVpn : ShadowVpnService() {
        var alwaysOn = false
        var lockdown = false

        @Implementation fun isAlwaysOn() = alwaysOn

        @Implementation fun isLockdownEnabled() = lockdown
    }

    @Test
    @Config(shadows = [ManagedVpn::class])
    fun managedModesAndLateConflictsStopBeforeEstablish() {
        ui.waitUntil { !app.state.value.busy }
        val cm = app.getSystemService(ConnectivityManager::class.java)
        shadowOf(cm)
            .setLinkProperties(
                cm.activeNetwork,
                LinkProperties().apply {
                    setDnsServers(listOf(InetAddress.getByName("192.0.2.53")))
                },
            )
        for (id in 1..3) {
            val controller = Robolectric.buildService(TunnelService::class.java).create()
            val service = controller.get()
            val vpn = org.robolectric.shadow.api.Shadow.extract<ManagedVpn>(service)
            vpn.alwaysOn = id == 1
            vpn.lockdown = id == 2
            if (id == 3) {
                val caps = ShadowNetworkCapabilities.newInstance()
                shadowOf(caps).addTransportType(NetworkCapabilities.TRANSPORT_VPN)
                shadowOf(cm).setNetworkCapabilities(cm.activeNetwork, caps)
            }
            app.state.value = ready.copy(phase = Phase.Starting, runId = id)
            service.onStartCommand(Intent().putExtra(TunnelService.RUN, id), 0, id)
            ui.waitUntil(3000) { app.state.value.phase == Phase.Failed }
            val reason = app.state.value.message.orEmpty()
            assertTrue(reason, reason.contains(if (id == 3) "工作资料" else "锁定模式"))
            assertTrue(shadowOf(service).isForegroundStopped)
            assertEquals(0, service.checkTunnel(true))
            if (id == 2) capture("managed")
            controller.destroy()
        }
    }

    @Test
    @Config(sdk = [29, 35])
    @Suppress("DEPRECATION")
    fun visibleVpnBlocksBeforePermissionsAndDuringConsent() {
        ui.waitUntil { !app.state.value.busy }
        val cm = app.getSystemService(ConnectivityManager::class.java)
        val network = ShadowNetwork.newInstance(77)
        val caps = ShadowNetworkCapabilities.newInstance()
        shadowOf(caps).addTransportType(NetworkCapabilities.TRANSPORT_VPN)
        fun connectOther() {
            shadowOf(cm).addNetwork(network, cm.activeNetworkInfo)
            shadowOf(cm).setNetworkCapabilities(network, caps)
            assertNotEquals(network, cm.activeNetwork)
        }
        app.state.value = ready
        val activity = shadowOf(ui.activity)
        shadowOf(cm).addNetwork(network, cm.activeNetworkInfo)
        ui.onNodeWithText("连接").performClick()
        ui.onNodeWithText("无法检查 VPN").assertIsDisplayed()
        ui.onNodeWithText("继续授权").assertDoesNotExist()
        capture("unknown-vpn")
        ui.onNodeWithText("知道了").performClick()
        connectOther()
        ui.onNodeWithText("连接").performClick()
        ui.onNodeWithText("检测到 VPN").assertIsDisplayed()
        ui.onNodeWithText("工作资料或私密空间", substring = true).assertIsDisplayed()
        ui.onNodeWithText("继续授权").assertDoesNotExist()
        capture("other-vpn-${android.os.Build.VERSION.SDK_INT}")
        ui.onNodeWithText("知道了").performClick()
        assertNull(activity.lastRequestedPermission)
        assertNull(activity.nextStartedActivityForResult)
        assertEquals(ready, app.state.value)
        fun retryWhileBlocked() {
            assertEquals(Phase.Failed, app.state.value.phase)
            ui.onNodeWithText("连接失败").assertIsDisplayed()
            ui.onNodeWithText("检测到 VPN（也可能来自工作资料或私密空间）").assertIsDisplayed()
            ui.onNodeWithText("重新授权").assertDoesNotExist()
            ui.onNodeWithText("重新连接").performClick()
            ui.onNodeWithText("检测到 VPN").assertIsDisplayed()
            ui.onNodeWithText("继续授权").assertDoesNotExist()
            ui.onNodeWithText("知道了").performClick()
            ui.onNodeWithText("重新连接").assertIsEnabled()
            assertNull(activity.lastRequestedPermission)
            assertNull(activity.nextStartedActivityForResult)
            assertNull(shadowOf(app).nextStartedService)
        }
        shadowOf(cm).removeNetwork(network)
        ui.onNodeWithText("连接").performClick()
        connectOther()
        ui.onNodeWithText("继续授权").performClick()
        retryWhileBlocked()
        shadowOf(cm).removeNetwork(network)
        shadowOf(app).grantPermissions(android.Manifest.permission.POST_NOTIFICATIONS)
        val request = Intent("app.segue.android.TEST_VPN_CONSENT")
        ShadowVpnService.setPrepareResult(request)
        ui.onNodeWithText("重新连接").performClick()
        ui.onNodeWithText("继续授权").performClick()
        assertEquals(request.action, activity.nextStartedActivityForResult.intent.action)
        connectOther()
        ShadowVpnService.setPrepareResult(null)
        activity.receiveResult(request, android.app.Activity.RESULT_OK, null)
        retryWhileBlocked()
        capture("late-vpn")
        shadowOf(cm).removeNetwork(network)
        ui.onNodeWithText("重新连接").performClick()
        assertNull(shadowOf(app).nextStartedService)
        ui.onNodeWithText("继续授权").performClick()
        assertEquals(Phase.Starting, app.state.value.phase)
        assertEquals(
            TunnelService::class.java.name,
            shadowOf(app).nextStartedService.component!!.className,
        )
        assertNull(activity.nextStartedActivityForResult)
        assertNull(shadowOf(app).nextStartedService)
    }

    @Test
    @Config(sdk = [30, 35])
    @Suppress("DEPRECATION")
    fun ownerUidChangesOnlyTheExplanationUntilVpnDisappears() {
        ui.waitUntil { !app.state.value.busy }
        app.state.value = ready.copy(runId = 1)
        val cm = app.getSystemService(ConnectivityManager::class.java)
        val vpn = ShadowNetwork.newInstance(78)
        shadowOf(cm).addNetwork(vpn, cm.activeNetworkInfo)
        val caps = ShadowNetworkCapabilities.newInstance()
        shadowOf(caps).addTransportType(NetworkCapabilities.TRANSPORT_VPN)
        // Only the OS sets this field. A matching UID is not a teardown signal.
        val uid = android.os.Process.myUid()
        ReflectionHelpers.callInstanceMethod<NetworkCapabilities>(
            caps,
            "setOwnerUid",
            ReflectionHelpers.ClassParameter.from(Int::class.javaPrimitiveType, uid),
        )
        assertEquals(uid, caps.ownerUid)
        shadowOf(cm).setNetworkCapabilities(vpn, caps)
        ui.onNodeWithText("连接").performClick()
        ui.onNodeWithText("仍检测到 Segue VPN").assertIsDisplayed()
        ui.onNodeWithText("继续授权").assertDoesNotExist()
        capture("own-vpn-${android.os.Build.VERSION.SDK_INT}")
        ui.onNodeWithText("知道了").performClick()
        val other = ShadowNetwork.newInstance(79)
        val redacted = ShadowNetworkCapabilities.newInstance()
        shadowOf(redacted).addTransportType(NetworkCapabilities.TRANSPORT_VPN)
        shadowOf(cm).addNetwork(other, cm.activeNetworkInfo)
        shadowOf(cm).setNetworkCapabilities(other, redacted)
        assertEquals(VpnCheck.Active, app.checkVpn())
        shadowOf(cm).setNetworkCapabilities(vpn, redacted)
        shadowOf(cm).setNetworkCapabilities(other, caps)
        assertEquals(VpnCheck.Active, app.checkVpn())
        ui.onNodeWithText("连接").performClick()
        ui.onNodeWithText("工作资料或私密空间", substring = true).assertIsDisplayed()
        ui.onNodeWithText("继续授权").assertDoesNotExist()
        ui.onNodeWithText("知道了").performClick()
        assertNull(shadowOf(ui.activity).lastRequestedPermission)
        assertNull(shadowOf(ui.activity).nextStartedActivityForResult)
        assertNull(shadowOf(app).nextStartedService)
        shadowOf(cm).removeNetwork(other)
        shadowOf(cm).removeNetwork(vpn)
        ui.onNodeWithText("继续授权").assertDoesNotExist()
        ui.onNodeWithText("连接").performClick()
        shadowOf(cm).addNetwork(vpn, cm.activeNetworkInfo)
        shadowOf(cm).setNetworkCapabilities(vpn, caps)
        ui.onNodeWithText("继续授权").performClick()
        ui.onNodeWithText("连接失败").assertIsDisplayed()
        ui.onNodeWithText("仍检测到 Segue VPN", substring = true).assertIsDisplayed()
        capture("late-own")
        shadowOf(cm).removeNetwork(vpn)
        ui.onNodeWithText("重新连接").performClick()
        val unreadable = ShadowNetwork.newInstance(80)
        shadowOf(cm).addNetwork(unreadable, cm.activeNetworkInfo)
        ui.onNodeWithText("继续授权").performClick()
        ui.onNodeWithText("连接失败").assertIsDisplayed()
        ui.onNodeWithText("无法检查 VPN 状态", substring = true).assertIsDisplayed()
        ui.onNodeWithText("重新连接").assertIsEnabled()
        capture("late-unknown")
        assertNull(shadowOf(ui.activity).lastRequestedPermission)
        assertNull(shadowOf(ui.activity).nextStartedActivityForResult)
        assertNull(shadowOf(app).nextStartedService)
    }

    @Test
    fun retryPressCannotStopTheNextSession() {
        ui.waitUntil { !app.state.value.busy }
        val state = app.state
        state.value = ready.copy(phase = Phase.Recovering, runId = 7)
        ui.onNodeWithText("停止重连").performTouchInput { down(center) }
        val next = ready.copy(phase = Phase.Starting, runId = 8)
        state.value = next
        ui.onNodeWithText("取消连接").assertIsDisplayed().performTouchInput { up() }
        ui.waitForIdle()
        assertEquals(next, state.value)
        assertNull(shadowOf(app).nextStartedService)
        ui.onNodeWithText("取消连接").performTouchInput { click() }
        val stop = shadowOf(app).nextStartedService
        assertEquals(TunnelService.STOP, stop.action)
        assertEquals(next.runId, stop.getIntExtra(TunnelService.RUN, -1))
    }

    @Test
    fun repeatedConfirmationAndCancelEachSendOneCommand() {
        ui.waitUntil { !app.state.value.busy }
        app.state.value = ready
        shadowOf(app).grantPermissions(android.Manifest.permission.POST_NOTIFICATIONS)
        ShadowVpnService.setPrepareResult(null)
        fun repeatClick(text: String) {
            val click =
                ui.onNodeWithText(text)
                    .fetchSemanticsNode()
                    .config[androidx.compose.ui.semantics.SemanticsActions.OnClick]
                    .action!!
            ui.runOnIdle {
                click()
                click()
            }
        }
        ui.onNodeWithText("连接").performClick()
        repeatClick("继续授权")
        val start = shadowOf(app).nextStartedService
        assertNull(start.action)
        assertNull(shadowOf(app).nextStartedService)
        repeatClick("取消连接")
        val stop = shadowOf(app).nextStartedService
        assertEquals(TunnelService.STOP, stop.action)
        assertNull(shadowOf(app).nextStartedService)
        ui.onNode(hasText("正在断开") and hasClickAction()).assertIsNotEnabled()
        val controller = Robolectric.buildService(TunnelService::class.java).create()
        val service = controller.get()
        service.onStartCommand(start, 0, 1)
        service.onStartCommand(stop, 0, 2)
        assertEquals(Phase.Off, app.state.value.phase)
        assertFalse(shadowOf(service).isLastForegroundNotificationAttached)
        controller.destroy()
    }

    @Test
    fun refusalAndLostConsentAllowRetryButCannotStartTheService() {
        ui.waitUntil { !app.state.value.busy }
        app.state.value = ready
        shadowOf(app).grantPermissions(android.Manifest.permission.POST_NOTIFICATIONS)
        val request = Intent("app.segue.android.TEST_VPN_CONSENT")
        ShadowVpnService.setPrepareResult(request)
        val activity = shadowOf(ui.activity)
        ui.onNodeWithText("连接").performClick()
        capture("warning")
        assertNull(activity.nextStartedActivityForResult)
        ui.onNodeWithText("继续授权").performClick()
        assertEquals(request.action, activity.nextStartedActivityForResult.intent.action)
        ui.onNodeWithText("等待确认").assertIsNotEnabled()
        ui.onNodeWithText("取消连接").assertDoesNotExist()
        capture("authorizing")
        activity.receiveResult(request, android.app.Activity.RESULT_CANCELED, null)
        ui.onNodeWithText("未获 VPN 授权，连接未启动。").assertIsDisplayed()
        assertNull(shadowOf(app).nextStartedService)
        capture("denied")
        ui.onNodeWithText("重新授权").assertIsEnabled().performClick()
        ui.onNodeWithText("继续授权").performClick()
        assertEquals(request.action, activity.nextStartedActivityForResult.intent.action)
        activity.receiveResult(request, android.app.Activity.RESULT_OK, null)
        ui.onNodeWithText("授权已失效", substring = true).assertIsDisplayed()
        assertNull(shadowOf(app).nextStartedService)
        capture("consent-lost")
        ui.onNodeWithText("重新授权").performClick()
        ui.onNodeWithText("继续授权").performClick()
        ShadowVpnService.setPrepareResult(null)
        activity.receiveResult(request, android.app.Activity.RESULT_OK, null)
        ui.onNodeWithText("取消连接").assertIsDisplayed()
        assertEquals(
            TunnelService::class.java.name,
            shadowOf(app).nextStartedService.component!!.className,
        )
        assertNull(shadowOf(app).nextStartedService)
    }

    @Test
    fun expiredConfigurationWhileAwaitingConsentRequiresSync() {
        ui.waitUntil { !app.state.value.busy }
        app.state.value = ready
        shadowOf(app).grantPermissions(android.Manifest.permission.POST_NOTIFICATIONS)
        val request = Intent("app.segue.android.TEST_VPN_CONSENT")
        ShadowVpnService.setPrepareResult(request)
        ui.onNodeWithText("连接").performClick()
        ui.onNodeWithText("继续授权").performClick()
        ui.onNodeWithText("等待确认").assertIsNotEnabled()
        app.state.value = app.state.value.copy(validUntil = System.currentTimeMillis() / 1000)
        ShadowVpnService.setPrepareResult(null)
        shadowOf(ui.activity).receiveResult(request, android.app.Activity.RESULT_OK, null)
        ui.onNodeWithText("配置已过期，请重新同步。").assertIsDisplayed()
        ui.onNodeWithText("同步配置").assertIsEnabled()
        assertNull(shadowOf(app).nextStartedService)
    }

    @Test
    fun lossOfConfirmationBeforeMainThreadDrainsCannotLeaveTwoFish() {
        ui.waitUntil { !app.state.value.busy }
        val controller = Robolectric.buildService(TunnelService::class.java).create()
        val service = controller.get()
        val run = TunnelRun(7, false, SystemClock.elapsedRealtime())
        ReflectionHelpers.setField(service, "current", run)
        val state = app.state
        state.value = ready.copy(runId = 7, phase = Phase.Recovering)
        kotlin.concurrent
            .thread {
                service.checkTunnel(true)
                service.checkTunnel(false)
            }
            .join()
        shadowOf(android.os.Looper.getMainLooper()).idle()
        assertEquals(Phase.Recovering, state.value.phase)
        service.checkTunnel(true)
        shadowOf(android.os.Looper.getMainLooper()).idle()
        assertEquals(Phase.Up, state.value.phase)
        run.invalidate()
        assertEquals(0, service.checkTunnel(true))
        shadowOf(android.os.Looper.getMainLooper()).idle()
        assertEquals(Phase.Waiting, state.value.phase)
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
