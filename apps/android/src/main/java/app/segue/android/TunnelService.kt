package app.segue.android

import android.app.*
import android.content.Context
import android.content.Intent
import android.net.*
import android.os.Build
import android.os.Process
import android.os.SystemClock
import java.net.InetAddress
import java.util.concurrent.Semaphore
import kotlin.concurrent.thread
import kotlinx.coroutines.flow.update
import org.xrayrust.mobile.applyXrayTunInterface

internal enum class VpnCheck(val problem: String?) {
    Clear(null),
    Active("检测到 VPN（也可能来自工作资料或私密空间）"),
    Own("仍检测到 Segue VPN。若刚断开，请稍后重试。"),
    Unknown("无法检查 VPN 状态，请稍后重试。"),
}

// Android can expose non-default VPNs, including those in other profiles. Ownership
// changes the explanation only: even our own UID cannot prove teardown has finished.
@Suppress("DEPRECATION")
internal fun Context.checkVpn(): VpnCheck {
    return try {
        val cm = getSystemService(ConnectivityManager::class.java)
        var result = VpnCheck.Clear
        for (network in cm.allNetworks) {
            val caps = cm.getNetworkCapabilities(network) ?: return VpnCheck.Unknown
            if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (Build.VERSION.SDK_INT < 30 || caps.ownerUid != Process.myUid())
                return VpnCheck.Active
            result = VpnCheck.Own
        }
        result
    } catch (_: RuntimeException) {
        VpnCheck.Unknown
    }
}

// Android may reuse the service. Never reuse a stop signal, probe or failure reason.
internal class TunnelRun(val id: Int, private val isolated: Boolean, private val started: Long) {
    val wake = Semaphore(0)

    class Path(val servers: List<InetAddress>)

    @Volatile
    var networkGeneration = Path(emptyList())
        private set

    var engineGeneration = networkGeneration
    @Volatile
    var stopped = false
        private set

    @Volatile
    var revoked = false
        private set

    var failure: String? = null
    private var wasUp = false
    private var lastTick = started

    @Synchronized
    fun stop(revoke: Boolean = false) {
        if (revoke) revoked = true
        stopped = true
        wake.release()
    }

    @Synchronized
    fun invalidate(servers: List<InetAddress> = networkGeneration.servers) {
        networkGeneration = Path(servers)
        wake.release()
    }

    fun accepts(screen: Screen, generation: Path) =
        !stopped &&
            screen.runId == id &&
            generation == networkGeneration &&
            !screen.phase.idle &&
            screen.phase != Phase.Authorizing &&
            screen.phase != Phase.Held &&
            screen.phase != Phase.Stopping

    fun pathPhase() =
        when {
            networkGeneration.servers.isEmpty() -> Phase.Waiting
            wasUp -> Phase.Recovering
            else -> Phase.Starting
        }

    @Synchronized
    fun phase(confirmed: Boolean, now: Long): Phase? {
        if (stopped || engineGeneration != networkGeneration) return null
        // The engine's monotonic clock can pause in deep sleep. Do not reuse
        // a relay receipt after missing a full 60-second probe interval.
        val stale = confirmed && !isolated && now - lastTick >= 60_000
        lastTick = now
        if (stale) {
            invalidate()
            return null
        }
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

// Default-network callbacks are ordered. A separate activeNetwork lookup can see
// a different network (or no DNS) and miss the last wakeup during a handoff.
internal class DefaultPath(private val changed: (List<InetAddress>) -> Unit) :
    ConnectivityManager.NetworkCallback() {
    private var active: Network? = null
    private var links: LinkProperties? = null
    private var blocked = false

    override fun onAvailable(network: Network) {
        if (network == active) return
        active = network
        blocked = false
        links = null
        changed(emptyList())
    }

    override fun onLost(network: Network) {
        if (network != active) return
        active = null
        links = null
        changed(emptyList())
    }

    override fun onBlockedStatusChanged(network: Network, blocked: Boolean) {
        if (network != active || blocked == this.blocked) return
        this.blocked = blocked
        changed(if (blocked) emptyList() else links?.dnsServers.orEmpty())
    }

    override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
        if (network != active) return
        val old = links
        links = properties
        if (
            !blocked &&
                (old?.dnsServers != properties.dnsServers ||
                    old.linkAddresses != properties.linkAddresses ||
                    old.routes != properties.routes)
        ) {
            changed(properties.dnsServers)
        }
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
            .setContentText(
                when {
                    lab -> "仅接管 Segue，无真实中继，约 30 秒后关闭"
                    phase == Phase.Waiting -> "网络恢复后自动重连"
                    phase == Phase.Recovering -> "正在验证节点，尚未恢复连接"
                    phase == Phase.Held -> "验证失败，请断开后同步配置"
                    phase == Phase.Up -> "中继已确认，仅在 VPN 运行时按规则分流"
                    else -> "正在验证节点连通性"
                }
            )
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
            // Cancel can arrive in the UI before Android delivers the queued start.
            if (id == screen.runId && screen.phase == Phase.Stopping)
                app.state.compareAndSet(screen, screen.copy(phase = Phase.Off))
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
            val servers =
                if (lab) {
                    val cm = getSystemService(ConnectivityManager::class.java)
                    cm.getLinkProperties(cm.activeNetwork)?.dnsServers.orEmpty().also {
                        if (it.isEmpty()) {
                            run.failure = "没有可用的网络或 DNS，恢复网络后请重试。"
                            return
                        }
                    }
                } else emptyList()
            // These flags describe this service only, never another VPN provider.
            if (isAlwaysOn || isLockdownEnabled) {
                run.failure = "Segue 不支持始终开启或锁定模式，请检查系统 VPN 设置。"
                return
            }
            checkVpn().problem?.let {
                run.failure = it
                return
            }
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
            val vpn = builder.establish()
            if (vpn == null) {
                run.stop(revoke = true)
                return
            }
            vpn.use { tun ->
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
        val networks = DefaultPath { servers ->
            synchronized(run) {
                run.invalidate(servers)
                publish(run, run.pathPhase(), run.networkGeneration)
            }
        }
        cm.registerDefaultNetworkCallback(networks)
        try {
            while (!run.stopped) {
                run.wake.drainPermits()
                if (run.stopped) break
                run.engineGeneration = run.networkGeneration
                val servers = run.engineGeneration.servers
                if (servers.isEmpty()) {
                    publish(run, Phase.Waiting, run.engineGeneration)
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
        synchronized(run) {
            val phase = run.phase(confirmed, SystemClock.elapsedRealtime())
            if (phase == null) {
                if (run.engineGeneration != run.networkGeneration)
                    publish(run, run.pathPhase(), run.networkGeneration)
                return 0
            }
            publish(run, phase, run.engineGeneration)
            return 1
        }
    }

    private fun publish(run: TunnelRun, phase: Phase, generation: TunnelRun.Path) {
        // Commit the verdict before the next JNI tick. Comparing against the UI before
        // queuing an update could discard a newer loss of confirmation behind a pending Up.
        synchronized(run) {
            val old = app.state.value
            val path = if (phase == Phase.Held) run.networkGeneration else generation
            if (current !== run || old.phase == phase || !run.accepts(old, path)) return
            if (!app.state.compareAndSet(old, old.copy(phase = phase))) return
        }
        mainExecutor.execute {
            if (
                current === run &&
                    !run.stopped &&
                    app.state.value.phase == phase &&
                    notifications.areNotificationsEnabled()
            ) {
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
        val phase =
            when {
                run.revoked -> Phase.Denied
                reason != null -> Phase.Failed
                else -> Phase.Off
            }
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
