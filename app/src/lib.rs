//! Reverse++ app. There is one UI, the web UI in `src/bin/reversepp_web/`, and one server for it, the
//! same code as `reversepp serve`. This crate only hosts them:
//!  - Android: `MainActivity` (Java) creates a WebView and passes a port and token through the
//!    environment; `android_main` below runs the server in this process.
//!  - Desktop: starts the server and opens the browser.

// The command line and web server source is shared with the `reversepp` binary.
#[path = "../../src/bin/reversepp.rs"]
#[allow(dead_code, unused_imports)]
pub mod cli;

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
fn android_main(app: android_activity::AndroidApp) {
    android_logger::init_once(
        android_logger::Config::default()
            .with_max_level(log::LevelFilter::Info)
            .with_tag("ReversePP"),
    );
    std::panic::set_hook(Box::new(|info| {
        log::error!("panic: {info}\n{}", std::backtrace::Backtrace::force_capture());
    }));
    let port: u16 = std::env::var("RPP_PORT").ok().and_then(|value| value.parse().ok()).unwrap_or(8765);
    let token = std::env::var("RPP_TOKEN").unwrap_or_default();
    if token.len() < 16 {
        log::error!("no access token from the activity; not starting the server");
        return;
    }
    log::info!("Reverse++ starting");
    let spawned = std::thread::Builder::new().name("reversepp-web".to_string()).spawn(move || {
        cli::web::serve_embedded(port, token, |message| log::info!("{message}"));
    });
    if let Err(error) = spawned {
        log::error!("cannot start the web server thread: {error}");
        return;
    }
    // Keep the native activity alive and answer its lifecycle events.
    let mut running = true;
    while running {
        app.poll_events(Some(std::time::Duration::from_millis(500)), |event| {
            if let android_activity::PollEvent::Main(android_activity::MainEvent::Destroy) = event {
                running = false;
            }
        });
    }
}

/// Desktop entry point: serve the UI on localhost and open it in the default browser.
#[cfg(not(target_os = "android"))]
pub fn run_desktop() -> std::process::ExitCode {
    cli::web::serve(cli::web::ServeOptions {
        host: "127.0.0.1".to_string(),
        port: 8765,
        file: std::env::args().nth(1),
        deep: false,
        open_browser: true,
        wake_lock: false,
    })
}
