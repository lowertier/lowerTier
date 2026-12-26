#[cfg(all(feature = "mimalloc", not(feature = "jemalloc")))]
use mimalloc::MiMalloc;

#[cfg(all(feature = "mimalloc", not(feature = "jemalloc")))]
#[global_allocator]
static GLOBAL_MIMALLOC: MiMalloc = MiMalloc;

#[cfg(all(feature = "mimalloc", not(feature = "jemalloc")))]
fn low_memory_host() -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let pages = unsafe { nix::libc::sysconf(nix::libc::_SC_PHYS_PAGES) };
        let page_size = unsafe { nix::libc::sysconf(nix::libc::_SC_PAGESIZE) };
        if pages > 0 && page_size > 0 {
            let total = (pages as u64).saturating_mul(page_size as u64);
            return total <= 2 * 1024 * 1024 * 1024;
        }
    }
    false
}

#[cfg(all(feature = "mimalloc", not(feature = "jemalloc")))]
fn configure_mimalloc_rss() {
    // Matches mimalloc.h `mi_option_e` (v2.2). Must run before the first
    // heap alloc or the default 1 GiB arena is already reserved.
    const MI_OPTION_EAGER_COMMIT: i32 = 3;
    const MI_OPTION_ARENA_EAGER_COMMIT: i32 = 4;
    const MI_OPTION_PURGE_DELAY: i32 = 15;
    const MI_OPTION_ARENA_RESERVE: i32 = 23;
    let low_mem = low_memory_host();
    let purge_delay = if low_mem { 0 } else { 10 };
    // Internally KiB. 1 MiB arenas on <= 2 GiB embedded/router hosts, 4 MiB otherwise.
    let arena_reserve_kib = if low_mem { 1024 } else { 4096 };
    unsafe extern "C" {
        fn mi_option_set_default(option: i32, value: std::ffi::c_long);
    }
    unsafe {
        mi_option_set_default(MI_OPTION_EAGER_COMMIT, 0);
        mi_option_set_default(MI_OPTION_ARENA_EAGER_COMMIT, 0);
        // Keep a short reuse interval; explicit environment values take precedence.
        mi_option_set_default(MI_OPTION_PURGE_DELAY, purge_delay);
        mi_option_set_default(MI_OPTION_ARENA_RESERVE, arena_reserve_kib);
    }
}

#[cfg(all(feature = "mimalloc", not(feature = "jemalloc"), target_os = "linux"))]
extern "C" fn preinit_mimalloc_rss() {
    configure_mimalloc_rss();
}

#[cfg(all(feature = "mimalloc", not(feature = "jemalloc"), target_os = "linux"))]
#[used]
#[unsafe(link_section = ".preinit_array")]
static PREINIT_MIMALLOC_RSS: [extern "C" fn(); 1] = [preinit_mimalloc_rss];

#[cfg(all(feature = "jemalloc", unix))]
#[global_allocator]
static ALLOC: jemallocator::Jemalloc = jemallocator::Jemalloc;

#[cfg(all(feature = "jemalloc", feature = "jemalloc-prof", unix))]
#[allow(non_upper_case_globals)]
#[unsafe(export_name = "malloc_conf")]
pub static malloc_conf: &[u8] = b"prof:true,prof_active:true,lg_prof_sample:19,retain:false\0";

#[cfg(all(feature = "jemalloc", not(feature = "jemalloc-prof"), unix))]
#[allow(non_upper_case_globals)]
#[unsafe(export_name = "malloc_conf")]
pub static malloc_conf: &[u8] = b"retain:false\0";

rust_i18n::i18n!("locales", fallback = "en");

#[cfg(all(feature = "mimalloc", not(feature = "jemalloc"), unix))]
fn ensure_mimalloc_env() {
    use std::os::unix::process::CommandExt as _;
    // Some allocator initialization precedes main. Re-exec only when a default
    // is missing, without replacing any caller-provided option.
    let low_mem = low_memory_host();
    let defaults: [(&str, &str); 4] = [
        ("MIMALLOC_EAGER_COMMIT", "0"),
        ("MIMALLOC_ARENA_EAGER_COMMIT", "0"),
        ("MIMALLOC_PURGE_DELAY", if low_mem { "0" } else { "10" }),
        ("MIMALLOC_ARENA_RESERVE", if low_mem { "1M" } else { "4M" }),
    ];
    let missing: Vec<_> = defaults
        .into_iter()
        .filter(|(key, _)| std::env::var_os(key).is_none())
        .collect();
    if missing.is_empty() {
        configure_mimalloc_rss();
        return;
    }
    let exe = match std::env::current_exe() {
        Ok(path) => path,
        Err(_) => {
            configure_mimalloc_rss();
            return;
        }
    };
    let error = std::process::Command::new(exe)
        .args(std::env::args_os().skip(1))
        .envs(missing)
        .exec();
    panic!("re-exec with mimalloc RSS options failed: {error}");
}

#[cfg(all(feature = "mimalloc", not(feature = "jemalloc")))]
fn report_mimalloc_options() {
    if std::env::var_os("LOWTIER_ALLOCATOR_DIAGNOSTICS").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    unsafe extern "C" {
        fn mi_option_get(option: i32) -> std::ffi::c_long;
    }
    // These are allocator settings only; no network configuration is logged.
    unsafe {
        eprintln!(
            "LOWTIER_ALLOCATOR eager_commit={} arena_eager_commit={} purge_delay_ms={} arena_reserve_kib={}",
            mi_option_get(3),
            mi_option_get(4),
            mi_option_get(15),
            mi_option_get(23)
        );
    }
}

/// Only the node process needs allocator tuning; management commands skip the re-exec.
fn runs_node() -> bool {
    std::env::args()
        .skip(1)
        .find(|arg| !arg.starts_with('-'))
        .as_deref()
        == Some("run")
}

fn main() -> std::process::ExitCode {
    #[cfg(all(feature = "mimalloc", not(feature = "jemalloc"), unix))]
    if runs_node() {
        ensure_mimalloc_env();
    }
    #[cfg(not(all(feature = "mimalloc", not(feature = "jemalloc"), unix)))]
    let _ = runs_node;
    #[cfg(all(feature = "mimalloc", not(feature = "jemalloc"), not(unix)))]
    configure_mimalloc_rss();
    #[cfg(all(feature = "mimalloc", not(feature = "jemalloc")))]
    report_mimalloc_options();
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(4)
        .thread_keep_alive(std::time::Duration::from_secs(5))
        .enable_all()
        .build()
        .expect("current-thread runtime")
        .block_on(lowertier::cli::main())
}
