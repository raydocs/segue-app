package app.segue.android

import android.Manifest
import android.animation.ValueAnimator
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.view.HapticFeedbackConstants
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.*
import androidx.compose.foundation.*
import androidx.compose.foundation.gestures.detectTapGestures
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
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInWindow
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalView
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
import androidx.core.view.WindowCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.compose.currentStateAsState
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.update

class MainActivity : ComponentActivity() {
    private val app
        get() = application as Segue

    private val consent =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            if (it.resultCode == RESULT_OK) prepare(authorized = true)
            else stopAuthorization(Phase.Denied, "未获 VPN 授权，连接未启动。")
        }
    private val notifications =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { prepare() }

    private fun stopAuthorization(phase: Phase, reason: String) {
        app.state.update {
            if (it.phase == Phase.Authorizing) it.copy(phase = phase, message = reason) else it
        }
    }

    private fun prepare(authorized: Boolean = false) {
        app.expireIfNeeded()
        if (app.state.value.phase != Phase.Authorizing) return
        if (!lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED))
            return stopAuthorization(Phase.Failed, "授权已中断，请重试。")
        app.checkVpn().problem?.let {
            return stopAuthorization(Phase.Failed, it)
        }
        try {
            val request = VpnService.prepare(this)
            if (request == null) app.start()
            else if (!authorized) consent.launch(request)
            else stopAuthorization(Phase.Denied, "VPN 授权已失效，请重试。")
        } catch (_: RuntimeException) {
            stopAuthorization(Phase.Failed, "系统无法授权 VPN，请检查设备设置。")
        }
    }

    private fun act(screen: Screen) {
        app.expireIfNeeded()
        // A second tap on the old confirmation must never become a disconnect.
        if (!screen.phase.idle) {
            val current = app.state.value
            if (
                current.runId != screen.runId ||
                    current.phase.idle ||
                    current.phase == Phase.Authorizing ||
                    current.phase == Phase.Stopping
            )
                return
            try {
                checkNotNull(
                    startService(
                        Intent(this, TunnelService::class.java)
                            .setAction(TunnelService.STOP)
                            .putExtra(TunnelService.RUN, screen.runId)
                    )
                )
                app.state.update { it.copy(phase = Phase.Stopping) }
            } catch (_: RuntimeException) {
                app.message("未能断开，请在系统 VPN 设置中断开。")
            }
            return
        }
        if (
            screen.busy ||
                screen.nodes.isEmpty() ||
                !app.state.compareAndSet(
                    screen,
                    screen.copy(phase = Phase.Authorizing, message = null),
                )
        )
            return
        if (
            Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) !=
                    PackageManager.PERMISSION_GRANTED
        ) {
            app.checkVpn().problem?.let {
                return stopAuthorization(Phase.Failed, it)
            }
            try {
                notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
            } catch (_: RuntimeException) {
                // Notification access is optional. VPN consent is not.
                prepare()
            }
        } else prepare()
    }

    override fun onDestroy() {
        if (isFinishing) stopAuthorization(Phase.Failed, "授权已中断，请重试。")
        super.onDestroy()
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
            val systemNight = isSystemInDarkTheme()
            var requestedNight by rememberSaveable(systemNight) { mutableStateOf(systemNight) }
            val stage = remember { PondStage(requestedNight) }
            LaunchedEffect(stage.night) {
                WindowCompat.getInsetsController(window, window.decorView).apply {
                    isAppearanceLightStatusBars = !stage.night
                    isAppearanceLightNavigationBars = !stage.night
                }
            }
            Home(state, app, stage, requestedNight, { requestedNight = !requestedNight }, ::act)
        }
    }
}

private val full = Modifier.fillMaxWidth()
private val announce = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
private val action = full.heightIn(min = 60.dp)

@Composable
private fun Home(
    actual: Screen,
    app: Segue,
    stage: PondStage,
    requestedNight: Boolean,
    changeTheme: () -> Unit,
    act: (Screen) -> Unit,
) {
    val night = stage.night
    var still by rememberSaveable { mutableStateOf(false) }
    var consent by remember(actual) { mutableStateOf<VpnCheck?>(null) }
    // A preview is local to this composition. It cannot obtain consent, write the account
    // state or outlive a change to the actual service phase.
    var demo by
        remember(actual.phase, actual.signedIn, actual.busy) { mutableStateOf<Phase?>(null) }
    val preview = lab && (demo != null || actual.phase == Phase.Up)
    val state =
        if (preview)
            actual.copy(
                signedIn = true,
                phase = demo ?: Phase.Up,
                message = null,
                nodes = actual.nodes.ifEmpty { listOf("lab-west", "lab-east") },
            )
        else actual
    BackHandler(demo != null) { demo = null }
    val lifecycle by LocalLifecycleOwner.current.lifecycle.currentStateAsState()
    val resumed = lifecycle == Lifecycle.State.RESUMED
    LaunchedEffect(demo, resumed) {
        if (!resumed) return@LaunchedEffect
        when (demo) {
            Phase.Starting -> {
                delay(2400)
                demo = Phase.Up
            }
            Phase.Waiting -> {
                delay(1800)
                demo = Phase.Recovering
            }
            Phase.Recovering -> {
                delay(1770)
                demo = Phase.Up
            }
            else -> Unit
        }
    }
    val colors =
        if (night)
            darkColorScheme(
                primary = Color(0xffa2e4d5),
                onPrimary = Color(0xff09252a),
                surface = Color(0xff0d2025),
                surfaceContainer = Color(0xff10282d),
                surfaceContainerHigh = Color(0xff1b383c),
                primaryContainer = Color(0xff1d4144),
                onSurface = Color(0xffeff6eb),
                onSurfaceVariant = Color(0xffacc9c5),
            )
        else
            lightColorScheme(
                primary = Color(0xff164f50),
                onPrimary = Color.White,
                surface = Color(0xfff9f8ee),
                surfaceContainer = Color(0xfffaf9f2),
                surfaceContainerHigh = Color(0xfffaf9f1),
                primaryContainer = Color(0xffe3efea),
                onSurface = Color(0xff102f33),
                onSurfaceVariant = Color(0xff425f5f),
            )
    MaterialTheme(colorScheme = colors) {
        consent?.let { check ->
            VpnConsent(check, { consent = null }) {
                consent = null
                act(actual)
            }
        }
        Surface(Modifier.fillMaxSize()) {
            BoxWithConstraints(
                Modifier.safeDrawingPadding().imePadding(),
                contentAlignment = Alignment.TopCenter,
            ) {
                val density = LocalDensity.current
                val large = density.fontScale > 1.25f
                val compact = maxHeight < 700.dp || maxWidth < 365.dp
                val gutter =
                    when {
                        large -> 18.dp
                        compact -> 21.dp
                        else -> 31.dp
                    }
                val motion = resumed && ValueAnimator.areAnimatorsEnabled() && !still
                val view = LocalView.current
                val pool =
                    remember(maxWidth, maxHeight, large) {
                        Pool(maxWidth.value, maxHeight.value, large)
                    }
                var origin by remember { mutableStateOf(Offset.Zero) }
                val available = maxHeight
                Box(
                    Modifier.fillMaxSize()
                        .onGloballyPositioned { origin = it.positionInWindow() }
                        .pointerInput(pool, state.phase, motion) {
                            if (motion)
                                detectTapGestures {
                                    if (stage.tap(pool, state.phase, it / this.density)) {
                                        view.performHapticFeedback(
                                            HapticFeedbackConstants.CLOCK_TICK
                                        )
                                    }
                                }
                        },
                    contentAlignment = Alignment.TopCenter,
                ) {
                    stage.Draw(
                        pool,
                        state.phase,
                        requestedNight,
                        motion,
                        Modifier.matchParentSize(),
                    )
                    Column(
                        Modifier.widthIn(max = 600.dp)
                            .verticalScroll(rememberScrollState())
                            .heightIn(min = available),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Header(
                            state,
                            app,
                            compact,
                            night,
                            changeTheme,
                            still,
                            { still = !still },
                            preview,
                            { demo = it },
                        )
                        Spacer(Modifier.weight(1f))
                        val controls =
                            state.signedIn &&
                                (state.nodes.isNotEmpty() || state.busy || !state.phase.idle)
                        val stacked = large || !controls
                        Column(
                            full
                                .drawBehind {
                                    val fade = if (large && compact) 24.dp.toPx() else 60.dp.toPx()
                                    drawRect(
                                        Brush.verticalGradient(
                                            listOf(colors.surface.copy(0f), colors.surface),
                                            -fade,
                                            0f,
                                        ),
                                        topLeft = Offset(0f, -fade),
                                        size = Size(size.width, size.height + fade),
                                    )
                                }
                                .padding(horizontal = gutter)
                        ) {
                            val control: @Composable () -> Unit = {
                                // Cancel a held press before clickable can retarget it to another
                                // run.
                                key(state.runId, preview, state.phase.idle) {
                                    ConnectionKey(
                                        state,
                                        night,
                                        large,
                                        compact,
                                        motion,
                                        preview,
                                        stage,
                                        origin,
                                    ) {
                                        if (preview) demo = null
                                        else {
                                            stage.presses++
                                            if (state.phase.idle) consent = app.checkVpn()
                                            else act(actual)
                                        }
                                    }
                                }
                            }
                            Row(full, verticalAlignment = Alignment.Bottom) {
                                Column(
                                    Modifier.weight(1f)
                                        .heightIn(
                                            min =
                                                if (stacked) 0.dp
                                                else if (compact) 99.dp else 112.dp
                                        ),
                                    verticalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Column {
                                        val title =
                                            when {
                                                preview && state.phase == Phase.Up -> "双鱼预览"
                                                preview && state.phase == Phase.Starting -> "模拟连接中"
                                                state.signedIn &&
                                                    !state.busy &&
                                                    state.nodes.isEmpty() -> "需要同步"
                                                state.signedIn -> state.phase.title
                                                state.sentTo != null -> "输入验证码"
                                                else -> "登录 Segue"
                                            }
                                        val titleSize =
                                            when {
                                                large -> 24
                                                compact && title.length > 4 -> 26
                                                compact -> 30
                                                !state.signedIn -> 34
                                                title.length > 4 -> 31
                                                state.phase == Phase.Off -> 40
                                                else -> 36
                                            }
                                        Text(
                                            title,
                                            announce.semantics { heading() },
                                            fontSize = titleSize.sp,
                                            lineHeight = (titleSize * 1.32).sp,
                                            fontWeight = FontWeight.Bold,
                                        )
                                        val hint =
                                            when {
                                                preview ->
                                                    when (state.phase) {
                                                        Phase.Waiting -> "模拟切换至移动网络"
                                                        Phase.Recovering -> "模拟重新验证节点"
                                                        else -> "仅模拟 · VPN 未连接"
                                                    }
                                                state.message != null -> state.message
                                                !state.signedIn && state.sentTo == null ->
                                                    if (lab) "连接电脑后，用测试邮箱获取验证码" else "使用受邀邮箱获取验证码"
                                                !state.signedIn ->
                                                    if (lab) "在电脑测试服务中查看 6 位验证码"
                                                    else "验证码已发送至 ${state.sentTo}"
                                                state.busy -> "正在同步配置…"
                                                state.phase == Phase.Authorizing ->
                                                    "请在系统提示中确认 VPN 连接"
                                                lab && state.phase == Phase.Starting ->
                                                    "测试连接约 30 秒后关闭"
                                                state.phase == Phase.Starting -> "正在验证节点连通性"
                                                state.phase == Phase.Waiting ->
                                                    "网络恢复后自动重连\n停止重连将关闭 VPN"
                                                state.phase == Phase.Recovering ->
                                                    "正在验证，尚未连接\n停止重连将关闭 VPN"
                                                state.phase == Phase.Held ->
                                                    "验证失败，请断开后同步配置。断开将恢复直连。"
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
                                                fontSize = if (large) 13.sp else 14.sp,
                                                lineHeight = if (large) 18.sp else 21.sp,
                                                color = colors.onSurfaceVariant,
                                            )
                                        }
                                    }
                                    if (controls) NodePicker(state, app, large)
                                }
                                if (!stacked) {
                                    Spacer(Modifier.width(12.dp))
                                    control()
                                }
                            }
                            if (stacked) {
                                Spacer(Modifier.height(if (large) 9.dp else 16.dp))
                                when {
                                    controls -> control()
                                    state.signedIn ->
                                        Button(app::sync, action) { Text("同步配置", fontSize = 17.sp) }
                                    else -> Login(state, app)
                                }
                            }
                            Text(
                                when {
                                    preview &&
                                        (state.phase == Phase.Up ||
                                            state.phase == Phase.Starting) -> "无真实中继 · 无 AI 保护"
                                    preview ->
                                        if (large) "仅模拟，VPN 未连接\n无真实中继及 AI 保护"
                                        else "仅模拟 · VPN 未连接 · 无 AI 保护"
                                    lab && !state.signedIn -> "工程预览 · 不会发送真实邮件"
                                    lab && large -> "仅接管 Segue\n无真实中继，无 AI 保护"
                                    lab -> "仅接管 Segue · 无真实中继及 AI 保护"
                                    else -> "仅在 VPN 运行时按规则分流 AI 流量。断开、撤销授权或系统结束服务后，不再阻止直连。"
                                },
                                full.padding(
                                    top =
                                        if (large) 16.dp
                                        else if (compact || !controls) 24.dp else 37.dp,
                                    bottom = if (large) 22.dp else if (compact) 32.dp else 48.dp,
                                ),
                                fontSize = 12.sp,
                                lineHeight = 17.sp,
                                color = colors.onSurfaceVariant,
                                textAlign = TextAlign.Center,
                            )
                        }
                    }
                    if (motion) stage.Lift(pool, state.phase, Modifier.matchParentSize())
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun VpnConsent(check: VpnCheck, cancel: () -> Unit, proceed: () -> Unit) {
    ModalBottomSheet(
        onDismissRequest = cancel,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = MaterialTheme.colorScheme.surfaceContainer,
    ) {
        Column(full.padding(horizontal = 24.dp).padding(bottom = 16.dp)) {
            Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())) {
                Text(
                    when (check) {
                        VpnCheck.Active -> "检测到 VPN"
                        VpnCheck.Own -> "仍检测到 Segue VPN"
                        VpnCheck.Unknown -> "无法检查 VPN"
                        VpnCheck.Clear -> if (lab) "启用测试 VPN？" else "启用 Segue VPN？"
                    },
                    Modifier.semantics { heading() },
                    fontSize = 21.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(Modifier.height(12.dp))
                Text(
                    when (check) {
                        VpnCheck.Active -> "工作资料或私密空间的 VPN 也可能阻止连接。请保留现有保护。若刚断开，请稍后重试。"
                        VpnCheck.Own -> "本次未发起新连接。若刚断开，请稍后重试。"
                        VpnCheck.Unknown -> "网络状态发生变化或暂时不可用。未请求授权，请稍后重试。"
                        VpnCheck.Clear ->
                            "授权可能替换其他 VPN，导致直连。若已启用 VPN、始终开启或锁定模式，请取消。\n" +
                                if (lab) "仅接管 Segue，无真实中继，不提供 AI 保护。"
                                else "本用户下其他应用的流量将按规则分流。断开或撤销后可能直连。"
                    },
                    fontSize = 16.sp,
                    lineHeight = 22.sp,
                )
            }
            Spacer(Modifier.height(18.dp))
            if (check == VpnCheck.Clear) {
                Button(proceed, action) { Text("继续授权", fontSize = 17.sp) }
                TextButton(cancel, full.heightIn(min = 52.dp)) { Text("取消", fontSize = 16.sp) }
            } else Button(cancel, action) { Text("知道了", fontSize = 17.sp) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun Header(
    state: Screen,
    app: Segue,
    compact: Boolean,
    night: Boolean,
    theme: () -> Unit,
    still: Boolean,
    reduce: () -> Unit,
    preview: Boolean,
    simulate: (Phase) -> Unit,
) {
    var menu by remember { mutableStateOf(false) }
    var confirm by remember { mutableStateOf(false) }
    var instructions by remember { mutableStateOf(false) }
    val colors = MaterialTheme.colorScheme
    val idle = state.phase.idle && !state.busy
    Row(
        full.padding(
            start = if (compact) 18.dp else 24.dp,
            end = if (compact) 8.dp else 13.dp,
            top = if (compact) 12.dp else 22.dp,
        ),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            painterResource(R.drawable.waves),
            null,
            Modifier.size(if (compact) 24.dp else 28.dp),
            tint = colors.primary,
        )
        Text(
            "Segue",
            Modifier.padding(start = 7.dp),
            fontWeight = FontWeight.Bold,
            fontSize = with(LocalDensity.current) { 25.dp.toSp() },
            letterSpacing = (-1).sp,
        )
        Spacer(Modifier.weight(1f))
        if (lab || state.signedIn)
            Box(
                Modifier.heightIn(min = 48.dp)
                    .semantics { contentDescription = "更多操作" }
                    .clip(CircleShape)
                    .clickable(role = Role.Button) { menu = true },
                contentAlignment = Alignment.Center,
            ) {
                Row(
                    Modifier.border(1.dp, colors.primary.copy(.24f), CircleShape)
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        when {
                            !lab -> "账户"
                            preview -> "Lab · 模拟"
                            state.signedIn -> "Lab · 选项"
                            else -> "Lab · 接入"
                        },
                        fontSize = with(LocalDensity.current) { minOf(13.sp.toDp(), 17.dp).toSp() },
                        lineHeight = with(LocalDensity.current) { 20.dp.toSp() },
                        color = colors.primary,
                        fontWeight = FontWeight.Medium,
                    )
                    Canvas(Modifier.padding(start = 7.dp).size(12.dp)) {
                        for (x in listOf(.17f, .83f)) drawLine(
                            colors.primary,
                            Offset(size.width * x, size.height * .36f),
                            Offset(center.x, size.height * .67f),
                            1.6.dp.toPx(),
                            StrokeCap.Round,
                        )
                    }
                }
            }
        IconButton(
            theme,
            Modifier.size(48.dp).semantics { contentDescription = if (night) "切换到浅色" else "切换到深色" },
        ) {
            Canvas(Modifier.size(22.dp)) {
                val stroke = Stroke(1.6.dp.toPx(), cap = StrokeCap.Round)
                if (night) {
                    drawCircle(colors.onSurface, 4.4.dp.toPx(), style = stroke)
                    repeat(8) { i ->
                        val a = i * Math.PI / 4
                        val d = Offset(kotlin.math.cos(a).toFloat(), kotlin.math.sin(a).toFloat())
                        drawLine(
                            colors.onSurface,
                            center + d * 8.dp.toPx(),
                            center + d * 10.dp.toPx(),
                            stroke.width,
                            StrokeCap.Round,
                        )
                    }
                } else {
                    val p =
                        Path().apply {
                            moveTo(20.dp.toPx(), 13.dp.toPx())
                            cubicTo(
                                12.dp.toPx(),
                                15.dp.toPx(),
                                7.dp.toPx(),
                                9.dp.toPx(),
                                10.dp.toPx(),
                                3.dp.toPx(),
                            )
                            cubicTo(
                                (-4).dp.toPx(),
                                6.dp.toPx(),
                                5.dp.toPx(),
                                29.dp.toPx(),
                                20.dp.toPx(),
                                13.dp.toPx(),
                            )
                        }
                    drawPath(p, colors.onSurface, style = stroke)
                }
            }
        }
    }
    if (menu)
        ModalBottomSheet(
            { menu = false },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = colors.surfaceContainer,
            scrimColor = Color(0xff08282b).copy(.36f),
        ) {
            Column(full.verticalScroll(rememberScrollState()).padding(bottom = 22.dp)) {
                SheetHeading(if (lab) "Lab 选项" else "账户", "关闭") { menu = false }
                Spacer(Modifier.height(10.dp))
                @Composable
                fun option(label: String, icon: Int, enabled: Boolean = true, apply: () -> Unit) {
                    Row(
                        full
                            .padding(horizontal = 12.dp)
                            .clip(RoundedCornerShape(16.dp))
                            .clickable(enabled, role = Role.Button) {
                                menu = false
                                apply()
                            }
                            .heightIn(min = 56.dp)
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(16.dp),
                    ) {
                        val alpha = if (enabled) 1f else .44f
                        Icon(
                            painterResource(icon),
                            null,
                            Modifier.size(22.dp),
                            colors.primary.copy(alpha),
                        )
                        Text(label, color = colors.onSurface.copy(alpha), fontSize = 16.sp)
                    }
                }
                if (lab) {
                    if (preview)
                        option("模拟切网", R.drawable.waves, state.phase == Phase.Up) {
                            simulate(Phase.Waiting)
                        }
                    else option("双鱼模拟预览", R.drawable.waves, idle) { simulate(Phase.Starting) }
                    option("接入测试服务", R.drawable.guide) { instructions = true }
                }
                val systemMotion = ValueAnimator.areAnimatorsEnabled()
                option(
                    when {
                        !systemMotion -> "减少动态效果 · 系统已开启"
                        still -> "减少动态效果 · 开"
                        else -> "减少动态效果 · 关"
                    },
                    R.drawable.ripple,
                    systemMotion,
                ) {
                    reduce()
                }
                if (state.signedIn && !preview) {
                    HorizontalDivider(
                        Modifier.padding(horizontal = 28.dp, vertical = 6.dp),
                        color = colors.primary.copy(.12f),
                    )
                    option("同步配置", R.drawable.sync, idle) { app.sync() }
                    option("退出登录", R.drawable.leave, idle) { confirm = true }
                }
                if (lab)
                    Text(
                        "双鱼预览和模拟切网不会启用 VPN。测试连接仅接管 Segue，无真实中继和 AI 保护。",
                        Modifier.padding(horizontal = 28.dp, vertical = 10.dp),
                        color = colors.onSurfaceVariant,
                        fontSize = 14.sp,
                        lineHeight = 22.sp,
                    )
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
    val colors = MaterialTheme.colorScheme
    val fieldShape = RoundedCornerShape(16.dp)
    val wash = colors.primary.copy(.065f)
    if (lab && !otp)
        Row(
            full
                .background(wash, fieldShape)
                .heightIn(min = 56.dp)
                .padding(horizontal = 16.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(painterResource(R.drawable.mail), null, Modifier.size(21.dp), colors.primary)
            Text(email, fontWeight = FontWeight.Medium)
        }
    else
        OutlinedTextField(
            if (otp) code else email,
            { value ->
                if (otp) code = value.filter { it in '0'..'9' }.take(6) else email = value.take(254)
            },
            full,
            enabled = !state.busy,
            singleLine = true,
            shape = fieldShape,
            textStyle =
                LocalTextStyle.current.copy(
                    fontSize = if (otp) 20.sp else 16.sp,
                    letterSpacing = if (otp) 6.sp else 0.sp,
                    textAlign = if (otp) TextAlign.Center else TextAlign.Start,
                ),
            placeholder = {
                Text(
                    if (otp) "6 位验证码" else "邮箱地址",
                    full,
                    textAlign = if (otp) TextAlign.Center else TextAlign.Start,
                )
            },
            colors =
                OutlinedTextFieldDefaults.colors(
                    focusedContainerColor = wash,
                    unfocusedContainerColor = wash,
                    unfocusedBorderColor = colors.primary.copy(.24f),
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
    inspect: (() -> Unit)? = null,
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
                if (singleLine || selected) MaterialTheme.colorScheme.primary
                else LocalContentColor.current,
        )
    val measurer = rememberTextMeasurer()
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
                summary,
                Modifier.clearAndSetSemantics { text = AnnotatedString(name) },
                style = style,
                maxLines = if (singleLine) 1 else Int.MAX_VALUE,
                overflow = if (singleLine) TextOverflow.MiddleEllipsis else TextOverflow.Clip,
            )
            if (inspect != null && summary != fullName) {
                TextButton(inspect, contentPadding = PaddingValues(horizontal = 4.dp)) {
                    Text("查看全名")
                }
            }
        }
    }
}

@Composable
private fun SheetHeading(title: String, action: String, close: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Row(full.padding(start = 28.dp, end = 16.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(
            title,
            Modifier.weight(1f).semantics { heading() },
            fontSize = 22.sp,
            fontWeight = FontWeight.Bold,
        )
        TextButton(close) { Text(action) }
    }
    HorizontalDivider(Modifier.padding(top = 6.dp), color = colors.primary.copy(.14f))
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun NodePicker(state: Screen, app: Segue, large: Boolean) {
    var choosing by remember(state.phase.idle) { mutableStateOf(false) }
    val idle = state.phase.idle && !state.busy
    val colors = MaterialTheme.colorScheme
    fun name(node: String) = if (node == "auto") "自动选择" else node
    fun select(node: String) {
        app.state.compareAndSet(state, state.copy(selected = node))
        choosing = false
    }
    if (choosing)
        ModalBottomSheet(
            onDismissRequest = { choosing = false },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = colors.surfaceContainer,
            scrimColor = Color(0xff08282b).copy(.36f),
        ) {
            val listScroll = rememberScrollState()
            var inspecting by remember { mutableStateOf<String?>(null) }
            val detail = inspecting
            SheetHeading(
                if (detail != null) "节点全名" else if (idle) "选择节点" else "当前节点",
                if (detail != null) "返回" else if (idle) "取消" else "知道了",
            ) {
                if (detail != null) inspecting = null else choosing = false
            }
            if (detail != null) {
                NodeName(
                    detail,
                    emptyList(),
                    false,
                    full.weight(1f).verticalScroll(rememberScrollState()).padding(24.dp),
                )
                Box(full.padding(16.dp)) {
                    Button({ select(detail) }, action) {
                        Text(if (state.selected == detail) "已选中" else "选择此节点", fontSize = 16.sp)
                    }
                }
            } else
                Column(
                    full
                        .padding(12.dp)
                        .drawWithContent {
                            drawContent()
                            val edge = 22.dp.toPx()
                            val paper = colors.surfaceContainer
                            val clear = paper.copy(0f)
                            fun fade(y: Float, from: Color, to: Color) {
                                drawRect(
                                    Brush.verticalGradient(listOf(from, to), y, y + edge),
                                    topLeft = Offset(0f, y),
                                    size = Size(size.width, edge),
                                )
                            }
                            if (listScroll.canScrollBackward) fade(0f, paper, clear)
                            if (listScroll.canScrollForward) fade(size.height - edge, clear, paper)
                        }
                        .verticalScroll(listScroll)
                        .padding(vertical = 12.dp)
                ) {
                    if (idle) {
                        for (node in listOf("auto") + state.nodes) {
                            val selected = node == state.selected
                            Row(
                                full
                                    .clip(RoundedCornerShape(16.dp))
                                    .background(
                                        if (selected) colors.primaryContainer else Color.Transparent
                                    )
                                    .selectable(selected, role = Role.RadioButton) { select(node) }
                                    .heightIn(min = 60.dp)
                                    .padding(horizontal = 16.dp, vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                if (!large)
                                    Icon(
                                        painterResource(
                                            if (node == "auto") R.drawable.waves
                                            else R.drawable.ripple
                                        ),
                                        null,
                                        Modifier.padding(end = 16.dp).size(22.dp),
                                        if (selected) colors.primary else colors.onSurfaceVariant,
                                    )
                                NodeName(name(node), state.nodes, selected, Modifier.weight(1f)) {
                                    inspecting = node
                                }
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
        full.heightIn(min = if (large) 56.dp else 48.dp).clickable(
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
            val hue = colors.primary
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
                    colors.primary,
                    Offset(size.width * x, size.height * .35f),
                    Offset(center.x, size.height * .7f),
                    1.6.dp.toPx(),
                    StrokeCap.Round,
                )
            }
    }
}

@Composable
private fun ConnectionKey(
    state: Screen,
    night: Boolean,
    large: Boolean,
    compact: Boolean,
    motion: Boolean,
    preview: Boolean,
    stage: PondStage,
    origin: Offset,
    toggle: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val idle = state.phase.idle
    val starting = state.phase == Phase.Starting
    val enabled =
        if (idle) !state.busy && state.nodes.isNotEmpty()
        else state.phase != Phase.Stopping && state.phase != Phase.Authorizing
    val label =
        when {
            preview -> "结束预览"
            state.phase == Phase.Authorizing -> "等待确认"
            state.phase == Phase.Denied -> "重新授权"
            starting -> "取消连接"
            state.phase == Phase.Stopping -> "正在断开"
            state.phase == Phase.Waiting || state.phase == Phase.Recovering -> "停止重连"
            !idle -> "断开连接"
            state.phase == Phase.Failed || state.message != null -> "重新连接"
            else -> "连接"
        }
    val hue = if (idle) colors.onPrimary else colors.primary
    val turning = !large && (starting || state.phase == Phase.Recovering)
    val rotation = remember { Animatable(-120f) }
    LaunchedEffect(turning, motion) {
        rotation.snapTo(-120f)
        if (turning && motion)
            rotation.animateTo(
                505f,
                tween(
                    if (starting) 2400 else 1770,
                    easing = CubicBezierEasing(.17f, .46f, .37f, 1f),
                ),
            )
    }
    val density = LocalDensity.current.density
    val shape =
        if (large) full.heightIn(min = 68.dp) else Modifier.size(if (compact) 91.dp else 108.dp)
    Box(
        shape
            .onGloballyPositioned {
                stage.radius = it.size.height / (density * 2)
                stage.button =
                    (it.positionInWindow() - origin +
                        Offset(it.size.width * .5f, it.size.height * .5f)) / density
            }
            .drawBehind {
                if (!large && (idle || turning)) {
                    val r = size.width / 2 + 6.dp.toPx()
                    drawCircle(
                        colors.primary.copy(.15f),
                        r,
                        style = Stroke(if (turning) 2.dp.toPx() else 1.dp.toPx()),
                    )
                    if (turning)
                        drawArc(
                            colors.primary,
                            rotation.value,
                            180f,
                            false,
                            center - Offset(r, r),
                            Size(r * 2, r * 2),
                            style = Stroke(2.dp.toPx()),
                        )
                }
            }
            .clip(CircleShape)
            .drawBehind {
                when {
                    !enabled -> drawRect(colors.primary.copy(.36f))
                    !idle -> {
                        drawRect(colors.surface)
                        drawRect(colors.primary.copy(.04f))
                    }
                    large -> drawRect(colors.primary)
                    night ->
                        drawRect(
                            Brush.radialGradient(
                                listOf(Color(0xffd7f7de), Color(0xff98e1d3), Color(0xff6bbeb8)),
                                Offset(size.width * .28f, 0f),
                                size.width * 1.18f,
                            )
                        )
                    else ->
                        drawRect(
                            Brush.radialGradient(
                                listOf(Color(0xff29746b), Color(0xff105956), Color(0xff083d43)),
                                Offset(size.width * .24f, size.height * .05f),
                                size.width * 1.09f,
                            )
                        )
                }
            }
            .then(
                if (!idle) Modifier.border(1.5.dp, colors.primary.copy(.72f), CircleShape)
                else Modifier
            )
            .clickable(enabled, role = Role.Button, onClick = toggle),
        contentAlignment = Alignment.Center,
    ) {
        val icon: @Composable () -> Unit = {
            if (idle || state.phase == Phase.Authorizing)
                Icon(
                    painterResource(R.drawable.waves),
                    null,
                    Modifier.size(if (compact) 27.dp else 30.dp),
                    tint = hue,
                )
            else
                Canvas(Modifier.size(24.dp)) {
                    val d = 7.dp.toPx()
                    if (starting)
                        for (x in listOf(-d, d)) drawLine(
                            hue,
                            center - Offset(x, d),
                            center + Offset(x, d),
                            2.dp.toPx(),
                            StrokeCap.Round,
                            alpha = if (motion) stage.cancelAlpha else 1f,
                        )
                    else
                        drawRoundRect(
                            hue,
                            center - Offset(d, d),
                            Size(2 * d, 2 * d),
                            androidx.compose.ui.geometry.CornerRadius(3.dp.toPx()),
                        )
                }
        }
        val text: @Composable () -> Unit = {
            Text(
                label,
                color = hue,
                fontSize =
                    when {
                        large -> 17.sp
                        compact -> 14.sp
                        idle -> 18.sp
                        else -> 16.sp
                    },
                fontWeight = FontWeight.SemiBold,
            )
        }
        if (large)
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                icon()
                text()
            }
        else
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(5.dp),
            ) {
                icon()
                text()
            }
    }
}
