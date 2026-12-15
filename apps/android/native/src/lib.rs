mod admission;
mod probe;

use jni::{
    objects::{GlobalRef, JByteArray, JObject, JValue},
    sys::{jint, jstring},
    JNIEnv, JavaVM,
};
use probe::Proof;
use segue_engine::{TunFdClosePolicy, TunFdConfig, TunFdPacketFormat, TunFdRuntime};
use segue_kernel::{
    dial::EngineDialer, dns::SmartDns, fakeip::FakeIpPool, killswitch::Posture, policy::unix_now,
    session::KernelDialer, socks::Kernel, tun::TunStack, udp::Udp,
};
use segue_transport::{SocketHandle, SocketProtector, TransportDialer};
use segue_tun::{TunConfig, TunEndpoint};
use std::{io, sync::Arc, time::Duration};
use tokio::time::{self, Instant};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Vpn(JavaVM, GlobalRef);

impl SocketProtector for Vpn {
    fn protect(&self, socket: SocketHandle) -> io::Result<()> {
        let mut env = self.0.attach_current_thread().map_err(io::Error::other)?;
        let ok = env
            .call_method(
                &self.1,
                "protect",
                "(I)Z",
                &[JValue::Int(socket.raw() as i32)],
            )
            .and_then(|v| v.z())
            .unwrap_or(false);
        if !ok {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
}

// The service owns the fd until this call returns. No detached runtime, control port,
// or handle that could outlive this VPN generation.
async fn run(env: &mut JNIEnv<'_>, service: JObject<'_>, fd: i32, input: &[u8]) -> Result<()> {
    let plan = admission::verify(input, unix_now())?;
    let config = plan.kernel()?;
    let vpn = Vpn(env.get_java_vm()?, env.new_global_ref(&service)?);
    let transport = TransportDialer::system_with_socket_protector(Some(Arc::new(vpn)))?;
    let engine = Arc::new(EngineDialer::with_transport_dialer(
        &config.outbounds,
        Arc::new(transport),
    )?);
    let ticket = config
        .segue
        .values()
        .next()
        .ok_or("no session route")?
        .ticket
        .clone();
    let dialer = Arc::new(
        KernelDialer::new(
            engine.clone(),
            config.exits.clone(),
            config.segue,
            config.home,
        )
        .with_warm_carrier(true)
        .with_carrier_kinds(config.carrier_kinds),
    );
    dialer.set_exit(&plan.exit)?;
    let dns = config.dns.ok_or("missing DNS")?;
    let (pool, _) = FakeIpPool::open(
        dns.fake_ip_base,
        dns.fake_ip_prefix,
        dns.fake_ip_ttl,
        dns.fake_ip_grace,
        dns.fake_ip_max_entries,
        dns.fake_ip_state.as_deref(),
    )?;
    let pool = Arc::new(pool);
    let smart = SmartDns::new(config.policy.clone(), pool.clone(), dns.settings);
    let kernel = Kernel {
        policy: config.policy.clone(),
        dialer: dialer.clone(),
        fake_ip: Some(pool.clone()),
        sniff: config.sniff,
        udp: config.udp.map(|u| Arc::new(Udp::new(u))),
        hidden: Default::default(),
        flows: Some(dialer.clone()),
    };
    let mut stack = TunStack::for_kernel(Arc::new(kernel), Some(Arc::new(smart)));
    stack.config.v4_addr = plan.v4.parse()?;
    stack.config.v6_addr = plan.v6.parse()?;
    stack.config.mtu = plan.mtu;
    let endpoint = Arc::new(TunEndpoint::new(TunConfig {
        mtu: plan.mtu,
        queue_depth: 512,
    }));
    let pump = TunFdRuntime::start(
        TunFdConfig::new(fd, TunFdPacketFormat::RawIp, TunFdClosePolicy::Borrowed),
        endpoint.clone(),
    )?;
    let mut stack_task = tokio::spawn(stack.run(endpoint.clone()));
    let mut probe = None;
    let mut next = Instant::now();
    let mut confirmed = None;
    let mut tick = time::interval(Duration::from_millis(500));
    let mut save = time::interval(segue_kernel::fakeip::SAVE_INTERVAL);
    let result: Result<()> = async {
        loop {
            tokio::select! {
                _ = &mut stack_task => break Err("stack stopped".into()),
                _ = save.tick() => { pool.save_durable().await?; },
                _ = tick.tick() => {}
            }
            let stats = endpoint.stats_now();
            let status = dialer.status();
            if stats.tun_fd_read_loop_exits + stats.tun_fd_write_loop_exits != 0
                || status.revoked.is_some()
                || !status.control_refused.is_empty()
                || !config.policy.status().valid
                || unix_now() >= plan.until
            {
                break Err("session invalid".into());
            }
            if probe
                .as_ref()
                .is_some_and(tokio::task::JoinHandle::is_finished)
            {
                confirmed = match probe.take().unwrap().await? {
                    Proof::Accepted(name) => Some(name),
                    Proof::Retry => None,
                    Proof::Refused => break Err("relay refused session".into()),
                };
                next =
                    Instant::now() + Duration::from_secs(if confirmed.is_some() { 60 } else { 5 });
            }
            if confirmed.is_some()
                && (confirmed != status.current_exit || status.posture != Posture::Connected)
            {
                confirmed = None;
                next = Instant::now();
            }
            let up = confirmed.is_some();
            let signal = env
                .call_method(&service, "checkTunnel", "(Z)I", &[JValue::Bool(up.into())])?
                .i()?;
            if signal == 0 {
                break Ok(());
            }
            if probe.is_none() && Instant::now() >= next {
                let d = dialer.clone();
                let engine = engine.clone();
                let exits = config.exits.clone();
                let ticket = ticket.clone();
                probe = Some(tokio::spawn(async move {
                    time::timeout(
                        Duration::from_secs(20),
                        probe::probe(&d, &engine, &exits, &ticket),
                    )
                    .await
                    .unwrap_or(Proof::Retry)
                }));
            }
        }
    }
    .await;
    if let Some(task) = probe {
        task.abort();
    }
    dialer.disconnect();
    stack_task.abort();
    pump.stop().await;
    pool.save_durable().await?;
    result
}

#[no_mangle]
pub extern "system" fn Java_app_segue_android_Native_admit(
    env: JNIEnv,
    _: JObject,
    data: JByteArray,
) -> jstring {
    std::panic::catch_unwind(|| -> Result<_> {
        let plan = admission::verify(&env.convert_byte_array(data)?, unix_now())?;
        Ok(env.new_string(plan.view.to_string())?.into_raw())
    })
    .ok()
    .and_then(|r| r.ok())
    .unwrap_or_default()
}

#[no_mangle]
pub extern "system" fn Java_app_segue_android_Native_runTunnel(
    mut env: JNIEnv,
    _: JObject,
    service: JObject,
    fd: jint,
    data: JByteArray,
) -> jint {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
        let input = env.convert_byte_array(data)?;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(run(&mut env, service, fd, &input))
    }));
    i32::from(!matches!(result, Ok(Ok(()))))
}
