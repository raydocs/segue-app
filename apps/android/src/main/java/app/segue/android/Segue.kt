package app.segue.android

import android.app.Application
import android.content.Intent
import android.os.Build
import android.os.SystemClock
import android.system.Os
import java.io.File
import java.io.IOException
import java.net.Inet4Address
import java.net.InetAddress
import java.util.UUID
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import org.json.JSONArray
import org.json.JSONObject
import org.xrayrust.mobile.XrayTunInterface

internal object Native {
    init {
        System.loadLibrary("segue_android")
    }

    external fun admit(data: ByteArray): String?

    external fun runTunnel(service: TunnelService, fd: Int, data: ByteArray): Int
}

internal enum class Phase(val title: String) {
    Off("未连接"),
    Authorizing("等待授权"),
    Denied("需要授权"),
    Failed("连接失败"),
    Starting("正在连接"),
    Up("隧道已连接"),
    Waiting("等待网络"),
    Recovering("正在重连"),
    Held("流量已暂停"),
    Stopping("正在断开");

    val idle
        get() = this == Off || this == Failed || this == Denied
}

internal data class Screen(
    val signedIn: Boolean = false,
    val sentTo: String? = null,
    val resendAt: Long = 0,
    val nodes: List<String> = emptyList(),
    val validUntil: Long = 0,
    val selected: String = "auto",
    val phase: Phase = Phase.Off,
    val runId: Int = 0,
    val busy: Boolean = false,
    val message: String? = null,
)

class Segue : Application() {
    internal val state = MutableStateFlow(Screen())
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val prefs by lazy { getSharedPreferences("device", MODE_PRIVATE) }
    private val installation by lazy {
        prefs.getString("installation", null)
            ?: UUID.randomUUID().toString().also {
                check(prefs.edit().putString("installation", it).commit())
            }
    }
    private val cloud by lazy {
        Cloud(JSONObject(assets.open("cloud.json").bufferedReader().use { it.readText() }))
    }
    private val vault by lazy { Vault(this) }
    private var session: JSONObject? = null
    private var challenge = ""
    private var admitted: JSONObject? = null
    // Do not reuse the first notification's stop action after process death.
    private var nextRun = kotlin.random.Random.nextInt(Int.MAX_VALUE / 2)

    override fun onCreate() {
        super.onCreate()
        work {
            session =
                try {
                    vault.read()
                } catch (_: Exception) {
                    vault.clear()
                    message("无法恢复登录，请重新验证邮箱。")
                    null
                }
            if (session != null) synchronize()
        }
    }

    internal fun message(text: String?) = state.update { it.copy(message = text) }

    // One account operation at a time, even across activity recreation and refresh rotation.
    private fun work(block: () -> Unit) {
        val old = state.value
        if (
            old.busy ||
                !old.phase.idle ||
                !state.compareAndSet(old, old.copy(phase = Phase.Off, busy = true, message = null))
        )
            return
        scope.launch {
            try {
                block()
            } catch (e: Rejected) {
                when {
                    e.status == 429 -> message("操作太频繁，请稍后再试。")
                    e.status in listOf(401, 403) && session != null -> {
                        clearSession()
                        message("登录已失效，请重新验证邮箱。")
                    }
                    e.status == 401 -> message("验证码有误或已过期，请重新输入。")
                    else -> message("请求未完成，请稍后重试。")
                }
            } catch (_: IOException) {
                message(if (lab) "测试服务未连接\n检查服务和 USB 转发" else "网络不可用，请检查后重试。")
            } catch (_: Exception) {
                message("无法验证配置或保存登录，请重试。")
            } catch (_: LinkageError) {
                message("此设备无法加载内核。")
            } finally {
                state.update { it.copy(busy = false, signedIn = session != null) }
            }
        }
    }

    private fun device() =
        JSONObject()
            .put("installationId", installation)
            .put("deviceName", "Android ${Build.MODEL}".take(60))

    internal fun send(email: String) = work {
        if (lab && email != "android@segue.example")
            return@work message("测试版只接受 android@segue.example。")
        challenge =
            cloud
                .request(
                    "auth/email/start",
                    device().put("email", email).put("client_platform", "android"),
                )
                .getString("challengeId")
        state.update { it.copy(sentTo = email, resendAt = SystemClock.elapsedRealtime() + 60_000) }
    }

    internal fun changeEmail() = state.update { it.copy(sentTo = null, message = null) }

    internal fun verify(code: String) = work {
        val result =
            cloud.request(
                "auth/email/verify",
                device()
                    .put("challengeId", challenge)
                    .put("code", code)
                    .put("clientVersion", BuildConfig.VERSION_NAME),
            )
        val device = result.getJSONObject("device")
        check(
            device.getString("install_id") == installation &&
                device.getString("platform") == "android"
        )
        vault.save(result)
        session = result
        state.update { it.copy(sentTo = null, signedIn = true) }
        synchronize()
    }

    internal fun sync() = work { synchronize() }

    private fun synchronize() {
        admitted = null
        state.update { it.copy(nodes = emptyList()) }
        val login = checkNotNull(session)
        if (login.getLong("expiresAt") <= System.currentTimeMillis() / 1000 + 30) {
            val rotated = cloud.request("auth/refresh", refreshBody(login))
            for (field in listOf("accessToken", "refreshToken", "expiresAt")) login.put(
                field,
                rotated.get(field),
            )
            vault.save(login)
        }
        val bundle = cloud.request("bootstrap", access = login.getString("accessToken"))
        val deviceId = login.getJSONObject("device").getLong("device_id")
        val floorKey = "floors.$deviceId"
        val directory =
            File(noBackupFilesDir, "kernel/$deviceId").apply {
                mkdirs()
                Os.chmod(path, 448)
            }
        val request =
            JSONObject()
                .put("trust", cloud.trust)
                .put("bootstrap", bundle)
                .put("installation", installation)
                .put("device", deviceId)
                .put("account", login.getJSONObject("user").getLong("id"))
                .put("floors", prefs.getString(floorKey, null)?.let { JSONArray(it) })
                .put("directory", directory.absolutePath)
                .put("exit", "auto")
                .put("resolvers", JSONArray())
                .put("v4", XrayTunInterface.IPV4_ADDRESS)
                .put("v6", XrayTunInterface.IPV6_ADDRESS)
                .put("mtu", XrayTunInterface.MTU)
        val view = JSONObject(checkNotNull(Native.admit(request.toString().toByteArray())))
        val floors = view.getJSONArray("floors")
        check(prefs.edit().putString(floorKey, floors.toString()).commit())
        admitted = request.put("floors", floors)
        val nodes =
            view.getJSONArray("nodes").let { a ->
                List(a.length()) { a.getJSONObject(it).getString("name") }
            }
        state.update {
            it.copy(
                nodes = nodes,
                validUntil = view.getLong("until"),
                selected = it.selected.takeIf(nodes::contains) ?: "auto",
            )
        }
    }

    private fun refreshBody(login: JSONObject) =
        JSONObject()
            .put("installationId", installation)
            .put("refreshToken", login.getString("refreshToken"))

    internal fun logout() = work {
        val body = refreshBody(checkNotNull(session))
        clearSession()
        try {
            cloud.request("auth/logout", body)
        } catch (_: Exception) {
            message("已退出本机，未能确认云端注销。")
        }
    }

    private fun clearSession() {
        vault.clear()
        session = null
        admitted = null
        state.value = Screen(busy = true)
        // Drop DNS bindings and the installed policy, but retain anti-rollback floors.
        File(noBackupFilesDir, "kernel").deleteRecursively()
    }

    internal fun expireIfNeeded() {
        val old = state.value
        if (
            old.busy ||
                (!old.phase.idle && old.phase != Phase.Authorizing) ||
                old.nodes.isEmpty() ||
                old.validUntil > System.currentTimeMillis() / 1000
        )
            return
        state.compareAndSet(
            old,
            old.copy(nodes = emptyList(), phase = Phase.Off, message = "配置已过期，请重新同步。"),
        )
    }

    internal fun start() {
        expireIfNeeded()
        val old = state.value
        if (old.phase != Phase.Authorizing) return
        val id = ++nextRun
        state.value = old.copy(phase = Phase.Starting, runId = id, message = null)
        // Only launched from a visible activity after consent. A regular start lets us
        // report a failed foreground promotion without a pending system FGS deadline.
        try {
            checkNotNull(
                startService(
                    Intent(this, TunnelService::class.java).putExtra(TunnelService.RUN, id)
                )
            )
        } catch (_: RuntimeException) {
            state.value = old.copy(phase = Phase.Failed, message = "无法启动 VPN，请检查系统权限。")
        }
    }

    internal fun tunnelInput(servers: List<InetAddress>): ByteArray {
        val dns =
            servers.map {
                if (it is Inet4Address) "${it.hostAddress}:53"
                else "[${it.hostAddress?.substringBefore('%')}]:53"
            }
        check(dns.isNotEmpty())
        return checkNotNull(admitted)
            .put("exit", state.value.selected)
            .put("resolvers", JSONArray(dns))
            .toString()
            .toByteArray()
    }
}
