package app.segue.android

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.update

class MainActivity : ComponentActivity() {
    private val app get() = application as Segue
    private val consent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK && VpnService.prepare(this) == null) app.start()
        else app.message("未授予 VPN 权限，连接已取消。")
    }
    private val notifications = registerForActivityResult(ActivityResultContracts.RequestPermission()) { prepare() }

    private fun prepare() {
        try { VpnService.prepare(this)?.let { consent.launch(it) } ?: app.start() }
        catch (_: RuntimeException) { app.message("系统无法授权 VPN，请检查设备设置。") }
    }

    private fun toggle() {
        if (app.state.value.phase != Phase.Off) {
            startService(Intent(this, TunnelService::class.java).setAction(TunnelService.STOP))
        } else if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else prepare()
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

private val Round = RoundedCornerShape(18.dp)
private val full = Modifier.fillMaxWidth()

@Composable
internal fun Home(state: Screen, app: Segue, toggle: () -> Unit, night: Boolean = isSystemInDarkTheme()) {
    val colors = if (night) darkColorScheme(primary = Color(0xffa6d9ce), onPrimary = Color(0xff133936),
        surface = Color(0xff10242a), onSurface = Color(0xfff1f2e9), onSurfaceVariant = Color(0xffabc3c3))
    else lightColorScheme(primary = Color(0xff165959), onPrimary = Color.White,
        surface = Color(0xfffffdf7), onSurface = Color(0xff172e35), onSurfaceVariant = Color(0xff586e70))
    MaterialTheme(colorScheme = colors) {
        Surface(Modifier.fillMaxSize()) {
            Column(Modifier.safeDrawingPadding().imePadding().verticalScroll(rememberScrollState()),
                horizontalAlignment = Alignment.CenterHorizontally) {
                Row(Modifier.widthIn(max = 500.dp).fillMaxWidth().padding(horizontal = 27.dp, vertical = 18.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Icon(painterResource(R.drawable.waves), null, Modifier.size(31.dp), tint = colors.primary)
                    Text("Segue", Modifier.padding(start = 9.dp), fontFamily = FontFamily.Serif, fontWeight = FontWeight.Bold, fontSize = 29.sp)
                    Spacer(Modifier.weight(1f))
                    if (lab) Text("隔离测试", color = colors.primary, fontSize = 12.sp, letterSpacing = 1.sp,
                        modifier = Modifier.background(colors.primary.copy(.08f), RoundedCornerShape(50)).padding(12.dp, 6.dp))
                }
                Spacer(Modifier.height(18.dp))
                Box(Modifier.widthIn(max = 520.dp)) { Pond(state.phase, night) }
                Column(Modifier.widthIn(max = 460.dp).padding(horizontal = 28.dp, vertical = 22.dp),
                    horizontalAlignment = Alignment.CenterHorizontally) {
                    val title = when {
                        state.signedIn -> state.phase.title
                        state.sentTo != null -> "输入验证码"
                        else -> "登录 Segue"
                    }
                    Text(title, fontSize = 30.sp, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(10.dp))
                    val hint = when {
                        !state.signedIn && state.sentTo == null -> if (lab) "请先用 USB 连接测试服务" else "使用受邀邮箱获取验证码"
                        !state.signedIn -> if (lab) "在电脑测试服务中查看 6 位验证码" else "验证码已发送至 ${state.sentTo}"
                        state.busy -> "正在同步配置…"
                        state.phase == Phase.Starting -> "正在验证节点连通性"
                        state.phase == Phase.Recovering -> "网络已变化，正在重新验证节点"
                        state.phase == Phase.Held -> "验证失败，VPN 仍保留。断开将恢复直连。"
                        state.phase == Phase.Up -> "节点可达 · 已加载签名规则"
                        state.phase == Phase.Stopping -> "正在释放 VPN 接口"
                        state.nodes.isEmpty() -> "请同步配置后再连接"
                        else -> "配置已验证 · ${state.nodes.size} 个节点"
                    }
                    Text(hint, color = colors.onSurfaceVariant, textAlign = TextAlign.Center, fontSize = 15.sp)
                    Spacer(Modifier.height(30.dp))
                    if (state.signedIn) Connect(state, app, toggle) else Login(state, app)
                    state.message?.let { Text(it, Modifier.padding(top = 12.dp), color = colors.error, textAlign = TextAlign.Center) }
                    Spacer(Modifier.height(28.dp))
                    Text(when {
                        lab && !state.signedIn -> "仅限测试邮箱，不会发送真实邮件。"
                        lab -> "测试 VPN 仅接管 Segue。节点没有真实中继，不提供 AI 保护。"
                        else -> "仅在 VPN 运行时按规则分流 AI 流量。断开、撤销授权或系统结束服务后，不再阻止直连。"
                    }, fontSize = 13.sp, lineHeight = 21.sp, color = colors.onSurfaceVariant, textAlign = TextAlign.Center)
                }
            }
        }
    }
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
    OutlinedTextField(if (otp) code else email, { value ->
        if (otp) code = value.filter { it in '0'..'9' }.take(6) else email = value.take(254)
    }, full, enabled = !state.busy, readOnly = lab && !otp, singleLine = true,
        label = { Text(if (otp) "6 位验证码" else "邮箱地址") }, shape = Round,
        keyboardOptions = KeyboardOptions(keyboardType = if (otp) KeyboardType.NumberPassword else KeyboardType.Email, imeAction = ImeAction.Done),
        keyboardActions = KeyboardActions(onDone = { if (valid) submit() }))
    Spacer(Modifier.height(16.dp))
    Button(submit, full.heightIn(min = 56.dp), enabled = valid, shape = Round) {
        Text(if (state.busy) "请稍候…" else if (otp) "验证登录" else "发送验证码", fontSize = 17.sp)
    }
    if (otp) {
        var remaining by remember { mutableIntStateOf(60) }
        LaunchedEffect(remaining) { if (remaining > 0) { delay(1000); remaining-- } }
        Row(full, horizontalArrangement = Arrangement.SpaceBetween) {
            TextButton({ code = ""; app.changeEmail() }, enabled = !state.busy) { Text("更换邮箱") }
            TextButton({ remaining = 60; code = ""; app.send(checkNotNull(state.sentTo)) }, enabled = !state.busy && remaining == 0) {
                Text(if (remaining > 0) "重新发送 · ${remaining}s" else "重新发送")
            }
        }
    }
}

@Composable
private fun Connect(state: Screen, app: Segue, toggle: () -> Unit) {
    var choosing by remember { mutableStateOf(false) }
    val idle = state.phase == Phase.Off && !state.busy
    val colors = MaterialTheme.colorScheme
    fun name(node: String) = if (node == "auto") "自动选择" else node
    if (choosing && idle) AlertDialog(onDismissRequest = { choosing = false }, title = { Text("选择节点") },
        confirmButton = { TextButton({ choosing = false }) { Text("取消") } },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                for (node in listOf("auto") + state.nodes) {
                    Row(full.clickable {
                        app.state.update { it.copy(selected = node) }
                        choosing = false
                    }.heightIn(min = 52.dp), verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(node == state.selected, null, Modifier.padding(end = 14.dp))
                        Text(name(node))
                    }
                }
            }
        })
    Surface({ choosing = true }, full, enabled = idle && state.nodes.isNotEmpty(), shape = Round, color = colors.primary.copy(.065f)) {
        Row(Modifier.padding(20.dp, 18.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("节点", color = colors.onSurfaceVariant)
            Spacer(Modifier.weight(1f))
            Text(if (state.nodes.isEmpty()) "暂无节点" else name(state.selected), fontWeight = FontWeight.Medium)
            if (idle) Text("  ›", fontSize = 20.sp, color = colors.primary)
        }
    }
    Spacer(Modifier.height(16.dp))
    Button(toggle, full.heightIn(min = 56.dp), shape = Round,
        enabled = !state.busy && state.nodes.isNotEmpty() && state.phase != Phase.Stopping) {
        Text(if (idle) "连接" else if (state.phase == Phase.Starting) "取消连接" else "断开连接", fontSize = 17.sp)
    }
    Row(full, horizontalArrangement = Arrangement.SpaceBetween) {
        TextButton(app::sync, enabled = idle) { Text("同步配置") }
        TextButton(app::logout, enabled = idle) { Text("退出登录") }
    }
}
