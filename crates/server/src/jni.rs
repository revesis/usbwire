//! Android JNI entry point. The bridge app opens a user-chosen USB device with
//! `UsbManager` (no root), gets its usbdevfs fd from
//! `UsbDeviceConnection.getFileDescriptor()`, and calls `startServer` here to
//! run the usbwire QUIC server in-process over that fd (`--from-fd`). Running
//! in-process avoids handing the fd across `exec` (Android's ProcessBuilder
//! closes child fds). Logs go to `<stateDir>/server.log`, which the app tails.
//!
//! The native method is bound dynamically in [`JNI_OnLoad`] via
//! `RegisterNatives`, not by a mangled `Java_*` export. That keeps the exported
//! symbol package-independent: the app's `applicationId` and UI classes can be
//! renamed freely without rebuilding this library. The only name pinned into
//! the `.so` is [`BRIDGE_CLASS`] below (what `FindClass` looks up), so keep that
//! one small Java class at its stable, library-owned name.

use std::ffi::c_void;
use std::future::pending;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use jni::objects::{JClass, JString};
use jni::sys::{jint, JNI_VERSION_1_6};
use jni::{JNIEnv, JavaVM, NativeMethod};

use crate::server;
use crate::state::State;

/// Fully-qualified name of the Java bridge class, in JNI slash form. Stable and
/// library-owned, deliberately independent of the Android app's `applicationId`.
const BRIDGE_CLASS: &str = "org/usbwire/Native";

static LOG_GUARD: OnceLock<tracing_appender::non_blocking::WorkerGuard> = OnceLock::new();

fn init_logging(state_dir: &str) {
    let appender = tracing_appender::rolling::never(state_dir, "server.log");
    let (writer, guard) = tracing_appender::non_blocking(appender);
    if LOG_GUARD.set(guard).is_err() {
        return; // already initialised
    }
    let _ = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(writer)
        .try_init();
}

/// Called by the JVM when `System.loadLibrary("usbwire_server")` loads this
/// library (from `Native`'s static initialiser, so `FindClass` runs with the
/// app class loader). Binds `org.usbwire.Native.startServer` to [`start_server`]
/// via `RegisterNatives`, so the export carries no Java package in its name.
#[unsafe(no_mangle)]
pub extern "system" fn JNI_OnLoad(vm: JavaVM, _reserved: *mut c_void) -> jint {
    let mut env = match vm.get_env() {
        Ok(env) => env,
        Err(_) => return JNI_VERSION_1_6,
    };
    let class = match env.find_class(BRIDGE_CLASS) {
        Ok(class) => class,
        Err(_) => return JNI_VERSION_1_6, // left unbound -> UnsatisfiedLinkError on call
    };
    let methods = [NativeMethod {
        name: "startServer".into(),
        sig: "(ILjava/lang/String;Ljava/lang/String;)I".into(),
        fn_ptr: start_server as *mut c_void,
    }];
    let _ = env.register_native_methods(class, &methods);
    JNI_VERSION_1_6
}

/// Backing implementation of `Native.startServer(fd, stateDir, listen)` — blocks
/// running the server until the process ends. Returns 0 on a clean shutdown,
/// negative on error. The app calls this on a dedicated background thread.
/// Bound at load time by [`JNI_OnLoad`]; not exported as a `Java_*` symbol.
unsafe extern "system" fn start_server(
    mut env: JNIEnv,
    _class: JClass,
    fd: jint,
    state_dir: JString,
    listen: JString,
) -> jint {
    let state_dir: String = match env.get_string(&state_dir) {
        Ok(s) => s.into(),
        Err(_) => return -1,
    };
    let listen_str: String = env.get_string(&listen).map(Into::into).unwrap_or_default();

    init_logging(&state_dir);

    let listen: Option<SocketAddr> = if listen_str.is_empty() {
        None
    } else {
        match listen_str.parse() {
            Ok(a) => Some(a),
            Err(e) => {
                tracing::error!("bad listen address {listen_str:?}: {e}");
                return -2;
            }
        }
    };

    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!("creating tokio runtime: {e}");
            return -3;
        }
    };

    tracing::info!(fd, ?listen, state = %state_dir, "starting usbwire server from Android fd");
    let result = rt.block_on(async move {
        let state = Arc::new(State::open(Path::new(&state_dir))?);
        server::run(state, listen, Some(fd), pending::<()>()).await
    });
    match result {
        Ok(()) => 0,
        Err(e) => {
            tracing::error!("server exited: {e:#}");
            -4
        }
    }
}
