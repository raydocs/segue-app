package app.segue.android

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.update

class MainActivity : ComponentActivity() {
    private val app
        get() = application as Segue

    private val consent =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            if (it.resultCode == RESULT_OK) prepare(authorized = true)
            else app.message("未授予 VPN 权限，连接已取消。")
        }
    private val notifications =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { prepare() }

    private fun prepare(authorized: Boolean = false) {
        if (!lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) return
        app.expireIfNeeded()
        if (app.state.value.nodes.isEmpty()) return
        try {
            val request = VpnService.prepare(this)
            if (request == null) app.start()
            else if (!authorized) consent.launch(request) else app.message("VPN 权限已失效，请重新连接。")
        } catch (_: RuntimeException) {
            app.message("系统无法授权 VPN，请检查设备设置。")
        }
    }

    private fun toggle() {
        app.expireIfNeeded()
        val screen = app.state.value
        if (screen.phase.idle && screen.nodes.isEmpty()) return
        if (!screen.phase.idle) {
            startService(
                Intent(this, TunnelService::class.java)
                    .setAction(TunnelService.STOP)
                    .putExtra(TunnelService.RUN, screen.runId)
            )
        } else if (
            Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) !=
                    PackageManager.PERMISSION_GRANTED
        ) {
            notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else prepare()
    }

    override fun onResume() {
        super.onResume()
        app.expireIfNeeded()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val state by app.state.collectAsStateWithLifecycle()
            Home(state, app, ::toggle)
        }
    }
}

private val full = Modifier.fillMaxWidth()
private val announce = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
private val action = Modifier.widthIn(max = 244.dp).fillMaxWidth().heightIn(min = 56.dp)

@Composable
internal fun Home(
    state: Screen,
    app: Segue,
    toggle: () -> Unit,
    night: Boolean = isSystemInDarkTheme(),
) {
    val colors =
        if (night)
            darkColorScheme(
                primary = Color(0xffa6d9ce),
                onPrimary = Color(0xff133936),
                surface = Color(0xff10242a),
                onSurface = Color(0xfff1f2e9),
                onSurfaceVariant = Color(0xffabc3c3),
            )
        else
            lightColorScheme(
                primary = Color(0xff165959),
                onPrimary = Color.White,
                surface = Color(0xfffffdf7),
                onSurface = Color(0xff172e35),
                onSurfaceVariant = Color(0xff586e70),
            )
    MaterialTheme(colorScheme = colors) {
        Surface(Modifier.fillMaxSize()) {
            BoxWithConstraints(
                Modifier.safeDrawingPadding().imePadding(),
                contentAlignment = Alignment.TopCenter,
            ) {
                val compact = maxHeight < 650.dp || LocalDensity.current.fontScale > 1.25f
                val water = (maxHeight * (if (compact) .18f else .34f)).coerceIn(52.dp, 300.dp)
                Column(
                    Modifier.widthIn(max = 540.dp)
                        .verticalScroll(rememberScrollState())
                        .heightIn(min = maxHeight),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Header(state, app)
                    Spacer(
                        Modifier.height(
                            if (compact) 0.dp else this@BoxWithConstraints.maxHeight * .035f
                        )
                    )
                    Pond(state.phase, night, Modifier.height(water))
                    val title =
                        when {
                            state.signedIn -> state.phase.title
                            state.sentTo != null -> "输入验证码"
                            else -> "登录 Segue"
                        }
                    Text(
                        title,
                        announce.semantics { heading() },
                        fontSize = if (compact) 24.sp else 30.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = if (state.phase == Phase.Failed) colors.error else colors.onSurface,
                    )
                    Spacer(Modifier.height(8.dp))
                    val hint =
                        when {
                            state.message != null -> state.message
                            !state.signedIn && state.sentTo == null ->
                                if (lab) "连接电脑后，用测试邮箱获取验证码" else "使用受邀邮箱获取验证码"
                            !state.signedIn ->
                                if (lab) "在电脑测试服务中查看 6 位验证码" else "验证码已发送至 ${state.sentTo}"
                            state.busy -> "正在同步配置…"
                            lab && state.phase == Phase.Starting -> "测试 VPN 将在约 30 秒后自动关闭"
                            state.phase == Phase.Starting -> "正在验证节点连通性"
                            state.phase == Phase.Waiting -> "网络恢复后将自动重新验证节点"
                            state.phase == Phase.Recovering -> "正在重新验证节点，请稍候"
                            state.phase == Phase.Held -> "验证失败，VPN 仍保留。断开将恢复直连。"
                            state.phase == Phase.Up -> "中继已确认 · 已加载签名规则"
                            state.phase == Phase.Stopping -> "正在释放 VPN 接口"
                            state.nodes.isEmpty() -> "请同步配置以获取可用节点"
                            else -> "配置已验证 · ${state.nodes.size} 个节点"
                        }
                    Text(
                        hint,
                        announce.padding(horizontal = 22.dp),
                        textAlign = TextAlign.Center,
                        fontSize = 15.sp,
                        color = if (state.message != null) colors.error else colors.onSurfaceVariant,
                    )
                    Column(
                        Modifier.widthIn(max = 390.dp)
                            .padding(horizontal = 22.dp, vertical = if (compact) 8.dp else 22.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        if (state.signedIn) Connect(state, app, toggle) else Login(state, app)
                    }
                    Spacer(Modifier.weight(1f))
                    Text(
                        when {
                            lab && !state.signedIn -> "工程预览 · 不会发送真实邮件"
                            lab && LocalDensity.current.fontScale > 1.4f ->
                                "仅接管 Segue\n无真实中继，无 AI 保护"
                            lab -> "仅接管 Segue，不接管其他应用\n无真实中继，不提供 AI 保护"
                            else -> "仅在 VPN 运行时按规则分流 AI 流量。断开、撤销授权或系统结束服务后，不再阻止直连。"
                        },
                        Modifier.padding(
                            horizontal = 22.dp,
                            vertical = if (compact) 12.dp else 24.dp,
                        ),
                        fontSize = 13.sp,
                        lineHeight = 21.sp,
                        color = colors.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                    )
                }
            }
        }
    }
}

@Composable
private fun Header(state: Screen, app: Segue) {
    var menu by remember { mutableStateOf(false) }
    var confirm by remember { mutableStateOf(false) }
    var instructions by remember { mutableStateOf(false) }
    val colors = MaterialTheme.colorScheme
    val idle = state.phase.idle && !state.busy
    Row(
        full.padding(start = 22.dp, end = 12.dp, top = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            painterResource(R.drawable.waves),
            null,
            Modifier.size(27.dp),
            tint = Color(0xffe65c38),
        )
        Text(
            "Segue",
            Modifier.padding(start = 7.dp),
            fontWeight = FontWeight.Bold,
            fontSize = if (LocalDensity.current.fontScale > 1.4f) 19.sp else 23.sp,
            letterSpacing = (-.6).sp,
        )
        Spacer(Modifier.weight(1f))
        if (lab)
            TextButton({ instructions = true }) {
                Text(
                    if (LocalDensity.current.fontScale > 1.4f) "Lab" else "Lab · 接入",
                    fontSize = 13.sp,
                    modifier =
                        Modifier.background(colors.primary.copy(.07f), CircleShape)
                            .padding(12.dp, 5.dp),
                )
            }
        if (state.signedIn)
            Box {
                IconButton(
                    { menu = true },
                    Modifier.size(48.dp).semantics { contentDescription = "更多操作" },
                ) {
                    Canvas(Modifier.size(24.dp)) {
                        for (i in -1..1) drawCircle(
                            colors.onSurface,
                            1.9.dp.toPx(),
                            center + Offset(i * 7.dp.toPx(), 0f),
                        )
                    }
                }
                DropdownMenu(menu, { menu = false }) {
                    DropdownMenuItem(
                        { Text("同步配置") },
                        {
                            menu = false
                            app.sync()
                        },
                        enabled = idle,
                    )
                    DropdownMenuItem(
                        { Text("退出登录") },
                        {
                            menu = false
                            confirm = true
                        },
                        enabled = idle,
                    )
                }
            }
    }
    if (confirm)
        AlertDialog(
            { confirm = false },
            title = { Text("退出登录？") },
            text = { Text("将清除本机登录和节点配置。下次需要重新验证邮箱。") },
            confirmButton = {
                TextButton(
                    {
                        confirm = false
                        app.logout()
                    },
                    enabled = idle,
                ) {
                    Text("退出登录", color = colors.error)
                }
            },
            dismissButton = { TextButton({ confirm = false }) { Text("取消") } },
        )
    if (instructions)
        AlertDialog(
            { instructions = false },
            title = { Text("接入测试服务") },
            text = {
                Text(
                    "1. 在电脑的项目根目录构建云端服务，运行 node apps/android/lab.mjs。\n\n2. 打开 USB 调试，连接测试手机，在另一终端运行：\nadb reverse tcp:18764 tcp:18764\n\n3. 点击发送验证码，在服务终端查看六位数字。\n\n授权会替换当前 VPN。测试仅接管 Segue，无真实中继，不提供 AI 保护。",
                    Modifier.verticalScroll(rememberScrollState()),
                )
            },
            confirmButton = { TextButton({ instructions = false }) { Text("知道了") } },
        )
}

@Composable
private fun Login(state: Screen, app: Segue) {
    var email by rememberSaveable { mutableStateOf(if (lab) "android@segue.example" else "") }
    var code by remember { mutableStateOf("") }
    val otp = state.sentTo != null
    val focus = LocalFocusManager.current
    val valid = !state.busy && if (otp) code.length == 6 else '@' in email && email.isNotBlank()
    val submit = {
        focus.clearFocus()
        if (otp) app.verify(code) else app.send(email.trim())
    }
    if (lab && !otp)
        Text(email, Modifier.padding(vertical = 12.dp), color = MaterialTheme.colorScheme.primary)
    else
        TextField(
            if (otp) code else email,
            { value ->
                if (otp) code = value.filter { it in '0'..'9' }.take(6) else email = value.take(254)
            },
            full,
            enabled = !state.busy,
            singleLine = true,
            label = { Text(if (otp) "6 位验证码" else "邮箱地址") },
            colors =
                TextFieldDefaults.colors(
                    focusedContainerColor = Color.Transparent,
                    unfocusedContainerColor = Color.Transparent,
                ),
            keyboardOptions =
                KeyboardOptions(
                    keyboardType = if (otp) KeyboardType.NumberPassword else KeyboardType.Email,
                    imeAction = ImeAction.Done,
                ),
            keyboardActions = KeyboardActions(onDone = { if (valid) submit() }),
        )
    Spacer(Modifier.height(16.dp))
    Button(submit, action, enabled = valid) {
        Text(if (state.busy) "请稍候…" else if (otp) "验证登录" else "发送验证码", fontSize = 17.sp)
    }
    if (otp) {
        val lifecycle = LocalLifecycleOwner.current.lifecycle
        fun secondsLeft() =
            ((state.resendAt - SystemClock.elapsedRealtime() + 999) / 1000).coerceAtLeast(0).toInt()
        var remaining by remember(state.resendAt) { mutableIntStateOf(secondsLeft()) }
        LaunchedEffect(state.resendAt, lifecycle) {
            lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
                remaining = secondsLeft()
                while (remaining > 0) {
                    delay(1000)
                    remaining = secondsLeft()
                }
            }
        }
        Row(full, horizontalArrangement = Arrangement.SpaceBetween) {
            TextButton(
                {
                    code = ""
                    app.changeEmail()
                },
                enabled = !state.busy,
            ) {
                Text(if (lab) "返回" else "更换邮箱")
            }
            TextButton(
                {
                    code = ""
                    app.send(checkNotNull(state.sentTo))
                },
                enabled = !state.busy && remaining == 0,
            ) {
                Text(if (remaining > 0) "重新发送 · ${remaining}s" else "重新发送")
            }
        }
    }
}

@Composable
private fun Connect(state: Screen, app: Segue, toggle: () -> Unit) {
    if (state.phase.idle && state.nodes.isEmpty() && !state.busy) {
        Spacer(Modifier.height(16.dp))
        Button(app::sync, action) { Text("同步配置", fontSize = 17.sp) }
        return
    }
    var choosing by remember { mutableStateOf(false) }
    val idle = state.phase.idle && !state.busy
    val colors = MaterialTheme.colorScheme
    fun name(node: String) = if (node == "auto") "自动选择" else node
    if (choosing && idle)
        AlertDialog(
            onDismissRequest = { choosing = false },
            title = { Text("选择节点") },
            confirmButton = { TextButton({ choosing = false }) { Text("取消") } },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    for (node in listOf("auto") + state.nodes) {
                        Row(
                            full
                                .selectable(node == state.selected, role = Role.RadioButton) {
                                    app.state.update { it.copy(selected = node) }
                                    choosing = false
                                }
                                .heightIn(min = 52.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(node == state.selected, null, Modifier.padding(end = 14.dp))
                            Text(name(node))
                        }
                    }
                }
            },
        )
    val enabled = idle && state.nodes.isNotEmpty()
    Row(
        Modifier.heightIn(min = 48.dp)
            .clickable(enabled, role = Role.Button, onClickLabel = "选择节点") { choosing = true }
            .padding(horizontal = 16.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text("节点", color = colors.onSurfaceVariant, fontSize = 14.sp)
        Text(
            if (state.nodes.isEmpty()) "暂无节点" else name(state.selected),
            Modifier.padding(horizontal = 10.dp).weight(1f, false),
            color = colors.primary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            fontWeight = FontWeight.SemiBold,
        )
        if (enabled)
            Canvas(Modifier.size(12.dp)) {
                val end = Offset(center.x, size.height * .73f)
                for (x in listOf(0f, size.width)) drawLine(
                    colors.primary,
                    Offset(x, size.height * .27f),
                    end,
                    1.6.dp.toPx(),
                    StrokeCap.Round,
                )
            }
    }
    Spacer(Modifier.height(16.dp))
    if (state.phase.idle)
        Button(toggle, action, enabled = enabled) {
            Text(if (state.phase == Phase.Failed) "重新连接" else "连接", fontSize = 17.sp)
        }
    else
        OutlinedButton(
            toggle,
            action,
            enabled = state.phase != Phase.Stopping,
            border = BorderStroke(1.dp, colors.primary.copy(.58f)),
        ) {
            Text(
                when (state.phase) {
                    Phase.Starting -> "取消连接"
                    Phase.Stopping -> "正在断开"
                    else -> "断开连接"
                },
                fontSize = 17.sp,
            )
        }
}
