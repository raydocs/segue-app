package app.segue.android

import android.app.*
import android.content.Intent
import android.net.*
import android.os.SystemClock
import kotlinx.coroutines.flow.update
import org.xrayrust.mobile.applyXrayTunInterface
import java.util.concurrent.Semaphore
import kotlin.concurrent.thread

class TunnelService : VpnService() {
    private val app get() = application as Segue
    private val notifications by lazy { getSystemService(NotificationManager::class.java) }
    private val wake = Semaphore(0)
    @Volatile private var changed = false
    private val networks = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = invalidate()
        override fun onLost(network: Network) = invalidate()
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) = invalidate()
        private fun invalidate() {
            changed = true
            publish(Phase.Recovering)
            wake.release()
        }
    }
    private var running = false
    private var wasUp = false
    private var started = 0L
    @Volatile private var stopped = false
    @Volatile private var failure: String? = null

    private fun notification(phase: Phase): Notification {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 1, Intent(this, TunnelService::class.java).setAction(STOP), PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.waves).setContentIntent(open)
            .setOngoing(true).setOnlyAlertOnce(true).setContentTitle("Segue · ${phase.title}")
            .setContentText(if (lab) "隔离测试，仅限本应用" else "仅在系统 VPN 有效时按规则分流")
            .addAction(Notification.Action.Builder(null, "断开", stop).build()).build()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP) {
            stopTunnel()
        } else if (!running && app.state.value.phase == Phase.Starting) {
            try {
                notifications.createNotificationChannel(NotificationChannel(CHANNEL, "VPN 连接", NotificationManager.IMPORTANCE_LOW))
                startForeground(1, notification(Phase.Starting))
                running = true
                started = SystemClock.elapsedRealtime()
                thread(name = "Segue tunnel") { drive() }
            } catch (_: RuntimeException) {
                failure = "无法启动前台服务，请检查 VPN 权限。"
                finish()
            }
        } else if (!running) stopSelf()
        return START_NOT_STICKY
    }

    private fun drive() {
        val cm = getSystemService(ConnectivityManager::class.java)
        try {
            val input = app.tunnelInput()
            if (stopped) return
            val builder = Builder().setSession(if (lab) "Segue 测试" else "Segue")
                .applyXrayTunInterface(dnsAnchor = true).addRoute("0.0.0.0", 0).addRoute("::", 0)
                .setBlocking(false).setMetered(false)
            // Public fixture keys must never take over another app's traffic.
            if (lab) builder.addAllowedApplication(packageName) else builder.addDisallowedApplication(packageName)
            checkNotNull(builder.establish()).use { tun ->
                if (lab) {
                    if (!stopped) check(Native.runTunnel(this, tun.fd, input) == 0)
                } else {
                    // The excluded owner sees the physical default. Keep Android's VPN and
                    // its routes while rebuilding the engine, even on a rejected policy.
                    try {
                        cm.registerDefaultNetworkCallback(networks)
                        while (!stopped) {
                            wake.drainPermits()
                            changed = false
                            if (cm.activeNetwork == null) {
                                publish(Phase.Recovering)
                                wake.acquire()
                                continue
                            }
                            val data = app.tunnelInput()
                            if (!stopped && !changed) check(Native.runTunnel(this, tun.fd, data) == 0)
                        }
                    } catch (_: Exception) {
                        hold()
                    } catch (_: LinkageError) {
                        hold()
                    } finally { runCatching { cm.unregisterNetworkCallback(networks) } }
                }
            }
        } catch (_: Exception) {
            if (!stopped) failure = "隧道已停止，请检查网络和授权，再同步配置。"
        } catch (_: LinkageError) {
            failure = "内核不可用，请重新安装。"
        } finally { mainExecutor.execute { finish() } }
    }

    private fun hold() {
        publish(Phase.Held)
        while (!stopped) wake.acquire()
    }

    // Called by the fd owner. A network change invalidates even a successful old probe.
    fun checkTunnel(confirmed: Boolean): Int {
        if (stopped || changed) return 0
        val up = confirmed && !lab
        if (up) wasUp = true
        if (lab && SystemClock.elapsedRealtime() - started > 30_000) {
            failure = "测试节点没有真实中继，已关闭 VPN。"
            return 0
        }
        val phase = when {
            up -> Phase.Up
            wasUp || SystemClock.elapsedRealtime() - started > 30_000 -> Phase.Recovering
            else -> Phase.Starting
        }
        publish(phase)
        return 1
    }

    private fun publish(phase: Phase) {
        if (app.state.value.phase != phase) mainExecutor.execute {
            if (!stopped && running && app.state.value.phase != Phase.Held && !(phase == Phase.Up && changed)) {
                app.state.update { it.copy(phase = phase) }
                notifications.notify(1, notification(phase))
            }
        }
    }

    private fun stopTunnel() {
        stopped = true
        wake.release()
        if (!running) finish() else app.state.update { it.copy(phase = Phase.Stopping) }
    }

    private fun finish() {
        running = false
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        app.state.update { it.copy(phase = Phase.Off, message = failure) }
    }

    override fun onRevoke() {
        failure = "系统已撤销 VPN 授权，连接已关闭。"
        mainExecutor.execute { stopTunnel() }
    }

    override fun onDestroy() {
        stopped = true
        wake.release()
        super.onDestroy()
    }

    companion object {
        const val STOP = "app.segue.android.STOP"
        private const val CHANNEL = "tunnel"
    }
}
