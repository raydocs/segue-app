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
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.PressInteraction
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInRoot
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.rememberTextMeasurer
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
private val action = full.heightIn(min = 60.dp)
private val Screen.preview
    get() = lab && phase == Phase.Up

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
                primary = Color(0xff9cddd1),
                onPrimary = Color(0xff102f30),
                surface = Color(0xff0c2025),
                surfaceContainer = Color(0xff162f34),
                surfaceContainerHigh = Color(0xff1b383c),
                onSurface = Color(0xfff4f4ea),
                onSurfaceVariant = Color(0xffabcbc7),
            )
        else
            lightColorScheme(
                primary = Color(0xff164c4d),
                onPrimary = Color.White,
                surface = Color(0xfffaf9f1),
                surfaceContainer = Color(0xfffaf9f1),
                surfaceContainerHigh = Color(0xfffaf9f1),
                onSurface = Color(0xff172e35),
                onSurfaceVariant = Color(0xff466564),
            )
    MaterialTheme(colorScheme = colors) {
        Surface(Modifier.fillMaxSize()) {
            BoxWithConstraints(
                Modifier.safeDrawingPadding().imePadding(),
                contentAlignment = Alignment.TopCenter,
            ) {
                val compact = maxHeight < 650.dp || LocalDensity.current.fontScale > 1.25f
                val narrow = maxWidth < 360.dp
                val gutter = if (narrow) 20.dp else 28.dp
                val press = remember { MutableInteractionSource() }
                var origin by remember { mutableStateOf(Offset.Zero) }
                val motion = pondMotionEnabled()
                var wave by remember(motion) { mutableStateOf<PressInteraction.Press?>(null) }
                LaunchedEffect(motion) {
                    if (!motion) return@LaunchedEffect
                    press.interactions.collect {
                        if (it is PressInteraction.Press)
                            wave = PressInteraction.Press(origin + it.pressPosition)
                    }
                }
                Column(
                    Modifier.widthIn(max = 600.dp)
                        .verticalScroll(rememberScrollState())
                        .heightIn(min = maxHeight),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Header(state, app)
                    Pond(state.phase, night, motion, Modifier.weight(1f))
                    Column(full.padding(horizontal = gutter)) {
                        val title =
                            when {
                                state.preview -> "双鱼模拟预览"
                                state.signedIn && !state.busy && state.nodes.isEmpty() -> "需要同步"
                                state.signedIn -> state.phase.title
                                state.sentTo != null -> "输入验证码"
                                else -> "登录 Segue"
                            }
                        val warning = state.message != null || state.phase == Phase.Held
                        val large = LocalDensity.current.fontScale > 1.4f
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                title,
                                announce.semantics { heading() }.weight(1f, false),
                                fontSize =
                                    when {
                                        large -> 24.sp
                                        compact -> 30.sp
                                        else -> 36.sp
                                    },
                                lineHeight = if (compact) 34.sp else 46.sp,
                                letterSpacing = (-.8).sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                            if (
                                state.signedIn && !state.preview && (warning || !state.phase.idle)
                            ) {
                                val dot =
                                    when {
                                        warning ->
                                            if (night) Color(0xffff9568) else Color(0xffdf582c)
                                        state.phase == Phase.Up ->
                                            if (night) Color(0xff64edbf) else Color(0xff098164)
                                        else -> Color(0xffe58835)
                                    }
                                Canvas(Modifier.padding(start = 12.dp).size(18.dp)) {
                                    drawCircle(dot.copy(alpha = .13f))
                                    drawCircle(dot, 4.dp.toPx())
                                }
                            }
                        }
                        val hint =
                            when {
                                state.preview -> "仅展示动画，未建立真实隧道"
                                state.message != null -> state.message
                                !state.signedIn && state.sentTo == null ->
                                    if (lab) "连接电脑后，用测试邮箱获取验证码" else "使用受邀邮箱获取验证码"
                                !state.signedIn ->
                                    if (lab) "在电脑测试服务中查看 6 位验证码" else "验证码已发送至 ${state.sentTo}"
                                state.busy -> "正在同步配置…"
                                lab && state.phase == Phase.Starting -> "正在尝试连接测试节点，约 30 秒后关闭"
                                state.phase == Phase.Starting -> "正在验证节点连通性"
                                state.phase == Phase.Waiting -> "请检查网络，恢复后会自动重连"
                                state.phase == Phase.Recovering -> "正在重新验证节点，请稍候"
                                state.phase == Phase.Held -> "验证失败，请断开后同步配置。断开将恢复直连。"
                                state.phase == Phase.Up -> "中继已确认 · 已加载签名规则"
                                state.phase == Phase.Stopping -> "正在释放 VPN 接口"
                                state.nodes.isEmpty() -> "请同步配置以获取可用节点"
                                else -> null
                            }
                        if (hint != null) {
                            Spacer(Modifier.height(if (compact) 4.dp else 8.dp))
                            Text(
                                hint,
                                announce,
                                fontSize = if (large) 14.sp else 15.sp,
                                lineHeight = if (compact) 20.sp else 23.sp,
                                color = colors.onSurfaceVariant,
                            )
                        }
                        Spacer(
                            Modifier.height(
                                when {
                                    !state.signedIn || state.nodes.isEmpty() ->
                                        if (compact) 12.dp else 24.dp
                                    compact -> 4.dp
                                    else -> 10.dp
                                }
                            )
                        )
                        if (state.signedIn)
                            Connect(
                                state,
                                app,
                                toggle,
                                compact,
                                press,
                                action.onGloballyPositioned { origin = it.positionInRoot() },
                            )
                        else Login(state, app)
                        Text(
                            when {
                                lab && !state.signedIn -> "工程预览 · 不会发送真实邮件"
                                lab && (large || narrow) -> "仅接管 Segue\n无真实中继，无 AI 保护"
                                lab -> "仅接管 Segue · 无真实中继及 AI 保护"
                                else -> "仅在 VPN 运行时按规则分流 AI 流量。断开、撤销授权或系统结束服务后，不再阻止直连。"
                            },
                            full.padding(
                                top = if (compact) 10.dp else 18.dp,
                                bottom = if (compact) 14.dp else 36.dp,
                            ),
                            fontSize = 12.sp,
                            lineHeight = 17.sp,
                            color = colors.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                    }
                }
                if (motion) ConnectWave(wave, night, Modifier.matchParentSize())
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
        full.padding(start = 22.dp, end = 12.dp, top = 12.dp),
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
            TextButton({ instructions = true }, Modifier.heightIn(min = 48.dp)) {
                Text(
                    if (LocalDensity.current.fontScale > 1.4f) "Lab" else "Lab · 接入",
                    fontSize = 13.sp,
                    modifier =
                        Modifier.background(colors.onSurface.copy(.055f), CircleShape)
                            .padding(12.dp, 5.dp),
                    color = colors.onSurfaceVariant,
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
        Text(
            email,
            Modifier.padding(vertical = 12.dp),
            color = MaterialTheme.colorScheme.onSurface,
            fontWeight = FontWeight.Medium,
        )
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

// Keep hyphens with the preceding word and preserve the exact identifier for accessibility.
@Composable
private fun NodeName(
    name: String,
    peers: List<String>,
    selected: Boolean,
    modifier: Modifier,
    singleLine: Boolean = false,
) {
    val style =
        LocalTextStyle.current.copy(
            fontSize = 17.sp,
            fontWeight =
                when {
                    singleLine -> FontWeight.Medium
                    selected -> FontWeight.SemiBold
                    else -> FontWeight.Normal
                },
            color =
                if (singleLine) MaterialTheme.colorScheme.onSurfaceVariant
                else LocalContentColor.current,
        )
    val measurer = rememberTextMeasurer()
    var expanded by remember(name) { mutableStateOf(false) }
    BoxWithConstraints(modifier) {
        val width = constraints.maxWidth
        val (fullName, summary) =
            remember(name, peers, width, measurer, style, singleLine) {
                fun fits(value: String) =
                    measurer.measure(value, style, softWrap = false).size.width <= width
                if (fits(name)) return@remember name to name
                val lines = mutableListOf<String>()
                var current = ""
                val words = name.split('-')
                for ((index, word) in words.withIndex()) {
                    val part = if (index == words.lastIndex) word else "$word-"
                    if (current.isNotEmpty() && !fits(current + part)) {
                        lines.add(current)
                        current = part
                    } else current += part
                }
                lines.add(current)
                val wrapped = if (singleLine) name else lines.joinToString("\n")
                val first = words.first()
                val tail =
                    name.trimEnd('-').substringAfterLast('-') + name.takeLastWhile { it == '-' }
                // Never hide the only difference between two choices.
                val compact =
                    if (
                        (singleLine || lines.size > 2) &&
                            words.size > 2 &&
                            fits("$first-…-$tail") &&
                            peers.isNotEmpty() &&
                            peers.none {
                                it != name && it.startsWith("$first-") && it.endsWith("-$tail")
                            }
                    )
                        "$first-…-$tail"
                    else wrapped
                wrapped to compact
            }
        Column {
            Text(
                if (expanded) fullName else summary,
                Modifier.clearAndSetSemantics { text = AnnotatedString(name) },
                style = style,
                maxLines = if (singleLine) 1 else Int.MAX_VALUE,
                overflow = if (singleLine) TextOverflow.MiddleEllipsis else TextOverflow.Clip,
            )
            if (!singleLine && summary != fullName) {
                TextButton(
                    { expanded = !expanded },
                    contentPadding = PaddingValues(horizontal = 4.dp),
                ) {
                    Text(if (expanded) "收起" else "查看全名")
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun Connect(
    state: Screen,
    app: Segue,
    toggle: () -> Unit,
    compact: Boolean,
    press: MutableInteractionSource,
    modifier: Modifier,
) {
    if (state.phase.idle && state.nodes.isEmpty() && !state.busy) {
        Button(app::sync, action) { Text("同步配置", fontSize = 17.sp) }
        return
    }
    var choosing by remember { mutableStateOf(false) }
    val idle = state.phase.idle && !state.busy
    val colors = MaterialTheme.colorScheme
    fun name(node: String) = if (node == "auto") "自动选择" else node
    if (choosing)
        ModalBottomSheet(
            onDismissRequest = { choosing = false },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = colors.surface,
            scrimColor = Color(0xff08282b).copy(.36f),
        ) {
            Row(
                full.padding(start = 28.dp, end = 16.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    if (idle) "选择节点" else "当前节点",
                    Modifier.weight(1f).semantics { heading() },
                    fontSize = 21.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                TextButton({ choosing = false }) { Text(if (idle) "取消" else "知道了") }
            }
            Column(full.padding(12.dp, 16.dp).verticalScroll(rememberScrollState())) {
                if (idle) {
                    for (node in listOf("auto") + state.nodes) {
                        val selected = node == state.selected
                        Row(
                            full
                                .clip(RoundedCornerShape(16.dp))
                                .background(
                                    if (selected) colors.primary.copy(.09f) else Color.Transparent
                                )
                                .selectable(selected, role = Role.RadioButton) {
                                    app.state.update { it.copy(selected = node) }
                                    choosing = false
                                }
                                .heightIn(min = 60.dp)
                                .padding(horizontal = 16.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            NodeName(name(node), state.nodes, selected, Modifier.weight(1f))
                            Canvas(Modifier.padding(start = 12.dp).size(22.dp)) {
                                if (!selected) return@Canvas
                                val turn = Offset(size.width * .38f, size.height * .76f)
                                for (end in listOf(Offset(.12f, .51f), Offset(.9f, .23f))) {
                                    drawLine(
                                        colors.primary,
                                        turn,
                                        end * size.width,
                                        2.dp.toPx(),
                                        StrokeCap.Round,
                                    )
                                }
                            }
                        }
                    }
                } else
                    NodeName(
                        name(state.selected),
                        emptyList(),
                        false,
                        Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                    )
            }
        }
    val enabled = idle && state.nodes.isNotEmpty()
    Row(
        full.heightIn(min = if (compact) 52.dp else 56.dp).clickable(
            state.nodes.isNotEmpty(),
            role = Role.Button,
            onClickLabel = if (enabled) "选择节点" else "查看当前节点",
        ) {
            choosing = true
        },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Canvas(Modifier.size(20.dp)) {
            val stroke = Stroke(1.5.dp.toPx())
            val hue = colors.onSurfaceVariant
            drawCircle(hue, size.width * .45f, style = stroke)
            drawOval(
                hue,
                Offset(size.width * .31f, size.height * .05f),
                Size(size.width * .38f, size.height * .9f),
                style = stroke,
            )
            drawLine(
                hue,
                Offset(size.width * .05f, center.y),
                Offset(size.width * .95f, center.y),
                stroke.width,
            )
        }
        NodeName(
            if (state.nodes.isEmpty()) "暂无节点" else name(state.selected),
            state.nodes,
            false,
            Modifier.weight(1f, fill = false).padding(horizontal = 10.dp),
            singleLine = true,
        )
        if (state.nodes.isNotEmpty())
            Canvas(Modifier.size(15.dp)) {
                for (x in listOf(.14f, .86f)) drawLine(
                    colors.onSurfaceVariant,
                    Offset(size.width * x, size.height * .35f),
                    Offset(center.x, size.height * .7f),
                    1.6.dp.toPx(),
                    StrokeCap.Round,
                )
            }
    }
    Spacer(Modifier.height(if (compact) 10.dp else 24.dp))
    if (state.phase.idle)
        Button(toggle, modifier, enabled = enabled, interactionSource = press) {
            val ink = LocalContentColor.current
            Canvas(Modifier.padding(end = 10.dp).size(20.dp)) {
                val stroke = 2.dp.toPx()
                drawArc(
                    ink,
                    -55f,
                    290f,
                    false,
                    Offset(stroke, stroke),
                    Size(size.width - 2 * stroke, size.height - 2 * stroke),
                    style = Stroke(stroke, cap = StrokeCap.Round),
                )
                drawLine(ink, Offset(center.x, stroke / 2), center, stroke, StrokeCap.Round)
            }
            Text(
                if (state.phase == Phase.Failed || state.message != null) "重新连接" else "连接",
                fontSize = 18.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }
    else
        OutlinedButton(
            toggle,
            action,
            enabled = !state.preview && state.phase != Phase.Stopping,
            colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.onSurface),
            border = BorderStroke(1.3.dp, colors.onSurface.copy(.7f)),
        ) {
            Text(
                when {
                    state.preview -> "未连接"
                    state.phase == Phase.Starting -> "取消连接"
                    state.phase == Phase.Stopping -> "正在断开"
                    else -> "断开连接"
                },
                fontSize = 17.sp,
            )
        }
}
