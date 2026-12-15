package app.segue.android

import android.app.*
import android.content.Intent
import android.net.*
import android.os.SystemClock
import java.util.concurrent.Semaphore
import kotlin.concurrent.thread
import kotlinx.coroutines.flow.update
import org.xrayrust.mobile.applyXrayTunInterface

// Android may reuse the service. Never reuse a stop signal, probe or failure reason.
internal class TunnelRun(val id: Int, private val isolated: Boolean, private val started: Long) {
    val wake = Semaphore(0)
    @Volatile
    var networkGeneration = 0L
        private set

    var engineGeneration = 0L
    @Volatile
    var stopped = false
        private set

    @Volatile
    var revoked = false
        private set

    var failure: String? = null
    private var wasUp = false

    fun stop(revoke: Boolean = false) {
        if (revoke) revoked = true
        stopped = true
        wake.release()
    }

    fun invalidate() {
        networkGeneration++
        wake.release()
    }

    fun accepts(screen: Screen, generation: Long) =
        !stopped &&
            screen.runId == id &&
            generation == networkGeneration &&
            screen.phase != Phase.Held &&
            screen.phase != Phase.Stopping

    fun phase(confirmed: Boolean, now: Long): Phase? {
        if (stopped || engineGeneration != networkGeneration) return null
        val overdue = now - started >= 30_000
        if (isolated && overdue) {
            failure = "测试节点没有真实中继，已关闭 VPN。"
            return null
        }
        if (confirmed && !isolated) {
            wasUp = true
            return Phase.Up
        }
        return if (wasUp || overdue) Phase.Recovering else Phase.Starting
    }
}

class TunnelService : VpnService() {
    private val app
        get() = application as Segue

    private val notifications by lazy { getSystemService(NotificationManager::class.java) }
    @Volatile private var current: TunnelRun? = null

    private fun notification(id: Int, phase: Phase): Notification {
        val open =
            PendingIntent.getActivity(
                this,
                0,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE,
            )
        val intent = Intent(this, TunnelService::class.java).setAction(STOP).putExtra(RUN, id)
        val stop = PendingIntent.getService(this, id, intent, PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.waves)
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentTitle("Segue · ${phase.title}")
            .setContentText(if (lab) "仅接管 Segue，无真实中继，约 30 秒后关闭" else "仅在系统 VPN 有效时按规则分流")
            .addAction(Notification.Action.Builder(null, "断开", stop).build())
            .build()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val id = intent?.getIntExtra(RUN, -1) ?: -1
        val active = current
        val screen = app.state.value
        if (active != null) {
            if (intent?.action == STOP && active.id == id) stop(active)
        } else if (id != screen.runId || screen.phase != Phase.Starting || intent?.action == STOP) {
            stopSelf(startId)
        } else {
            val run = TunnelRun(id, lab, SystemClock.elapsedRealtime())
            current = run
            try {
                notifications.createNotificationChannel(
                    NotificationChannel(CHANNEL, "VPN 连接", NotificationManager.IMPORTANCE_LOW)
                )
                startForeground(1, notification(id, Phase.Starting))
                thread(name = "Segue tunnel") { drive(run) }
            } catch (_: RuntimeException) {
                run.failure = "无法启动前台服务，请检查 VPN 权限。"
                finish(run)
            }
        }
        return START_NOT_STICKY
    }

    private fun drive(run: TunnelRun) {
        try {
            val cm = getSystemService(ConnectivityManager::class.java)
            val servers = cm.getLinkProperties(cm.activeNetwork)?.dnsServers.orEmpty()
            val builder =
                Builder()
                    .setSession(if (lab) "Segue 测试" else "Segue")
                    .applyXrayTunInterface(dnsAnchor = true)
                    .addRoute("0.0.0.0", 0)
                    .addRoute("::", 0)
                    .setBlocking(false)
                    .setMetered(false)
            if (lab) builder.addAllowedApplication(packageName)
            else builder.addDisallowedApplication(packageName)
            if (run.stopped) return
            checkNotNull(builder.establish()).use { tun ->
                if (lab) {
                    if (!run.stopped)
                        check(Native.runTunnel(this, tun.fd, app.tunnelInput(servers)) == 0)
                } else {
                    // Keep the VPN routes even if the engine or credentials fail.
                    try {
                        forward(run, tun.fd)
                    } catch (_: Exception) {
                        hold(run)
                    } catch (_: LinkageError) {
                        hold(run)
                    }
                }
            }
        } catch (_: Exception) {
            run.failure = "隧道已停止，请检查网络和授权，再同步配置。"
        } catch (_: LinkageError) {
            run.failure = "内核不可用，请重新安装。"
        } finally {
            mainExecutor.execute { finish(run) }
        }
    }

    private fun forward(run: TunnelRun, fd: Int) {
        val cm = getSystemService(ConnectivityManager::class.java)
        val networks =
            object : ConnectivityManager.NetworkCallback() {
                var active = cm.activeNetwork
                var links = cm.getLinkProperties(active)

                override fun onLost(network: Network) {
                    if (network == active) change(null, null)
                }

                override fun onAvailable(network: Network) {
                    if (network != active) change(network, null)
                }

                override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
                    if (
                        network == active &&
                            (links?.dnsServers != properties.dnsServers ||
                                links?.linkAddresses != properties.linkAddresses ||
                                links?.routes != properties.routes)
                    ) {
                        change(network, properties)
                    }
                }

                fun change(network: Network?, properties: LinkProperties?) {
                    active = network
                    links = properties
                    run.invalidate()
                    publish(run, Phase.Recovering, run.networkGeneration)
                }
            }
        cm.registerDefaultNetworkCallback(networks)
        try {
            while (!run.stopped) {
                run.wake.drainPermits()
                if (run.stopped) break
                run.engineGeneration = run.networkGeneration
                val servers = cm.getLinkProperties(cm.activeNetwork)?.dnsServers
                if (servers.isNullOrEmpty()) {
                    publish(run, Phase.Recovering, run.engineGeneration)
                    run.wake.acquire()
                    continue
                }
                val data = app.tunnelInput(servers)
                if (!run.stopped && run.engineGeneration == run.networkGeneration) {
                    check(Native.runTunnel(this, fd, data) == 0)
                }
            }
        } finally {
            cm.unregisterNetworkCallback(networks)
        }
    }

    private fun hold(run: TunnelRun) {
        publish(run, Phase.Held, run.networkGeneration)
        while (!run.stopped) run.wake.acquire()
    }

    // Synchronous JNI callback. The fd owner must return before a new run starts.
    fun checkTunnel(confirmed: Boolean): Int {
        val run = current ?: return 0
        val phase = run.phase(confirmed, SystemClock.elapsedRealtime()) ?: return 0
        publish(run, phase, run.engineGeneration)
        return 1
    }

    private fun publish(run: TunnelRun, phase: Phase, generation: Long) {
        if (app.state.value.phase != phase)
            mainExecutor.execute {
                if (
                    current === run &&
                        run.accepts(
                            app.state.value,
                            if (phase == Phase.Held) run.networkGeneration else generation,
                        )
                ) {
                    app.state.update { it.copy(phase = phase) }
                    if (notifications.areNotificationsEnabled())
                        notifications.notify(1, notification(run.id, phase))
                }
            }
    }

    private fun stop(run: TunnelRun, revoke: Boolean = false) {
        run.stop(revoke)
        mainExecutor.execute {
            if (current === run) app.state.update { it.copy(phase = Phase.Stopping) }
        }
    }

    private fun finish(run: TunnelRun) {
        if (current !== run) return
        current = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        val reason =
            when {
                run.revoked -> "系统已撤销 VPN 授权，连接已关闭。"
                run.stopped -> null
                else -> run.failure
            }
        val phase = if (!run.stopped && reason != null) Phase.Failed else Phase.Off
        app.state.update {
            if (it.runId == run.id) it.copy(phase = phase, message = reason) else it
        }
    }

    override fun onRevoke() {
        current?.let { stop(it, revoke = true) }
    }

    override fun onDestroy() {
        current?.let { stop(it) }
        super.onDestroy()
    }

    companion object {
        const val RUN = "app.segue.android.RUN"
        const val STOP = "app.segue.android.STOP"
        private const val CHANNEL = "tunnel"
    }
}
