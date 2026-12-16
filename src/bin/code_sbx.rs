use std::path::PathBuf;

use code_sbx::cleanup::{CleanupOptions, run_cleanup_command};
use code_sbx::isolation::run_isolation_selftest;
use code_sbx::logout::run_logout;
use code_sbx::open::{is_open_command, parse_open_args, run_open_command};
use code_sbx::selftest::run_selftest;
use code_sbx::session::run_shell_command;
use code_sbx::setup::run_setup;
use code_sbx::{APP_VERSION, DISCLAIMER_LINE};

/// `IMAGE_LOAD_CONFIG_DIRECTORY64` with only `Size` and `DependentLoadFlags` (offset 0x4E) set.
#[repr(C, align(8))]
pub struct LoadConfig {
    size: u32,
    before: [u8; 0x4A],
    dependent_load_flags: u16,
    after: [u8; LOAD_CONFIG_SIZE - 0x50],
}

const LOAD_CONFIG_SIZE: usize = 0x140;
/// LOAD_LIBRARY_SEARCH_SYSTEM32
const DEPENDENT_LOAD_FLAGS: u16 = 0x800;

/// H4 (DLL planting): the loader resolves the static DLL imports of code-sbx.exe from System32
/// only, so a `dwmapi.dll` (or any other import) placed beside the exe is never loaded. The linker
/// (lld, see build.rs) points the PE load-config directory at this symbol.
#[no_mangle]
#[used]
#[allow(non_upper_case_globals)]
pub static _load_config_used: LoadConfig = LoadConfig {
    size: LOAD_CONFIG_SIZE as u32,
    before: [0; 0x4A],
    dependent_load_flags: DEPENDENT_LOAD_FLAGS,
    after: [0; LOAD_CONFIG_SIZE - 0x50],
};

fn print_version() {
    println!("code-sbx v{APP_VERSION} — Created by Ihsan");
}

fn print_help() {
    print_version();
    println!();
    println!("Windows sandbox launcher: VSCodium IDE inside an AppContainer sandbox, shown in its own window.");
    println!();
    println!("Usage:");
    println!("  code-sbx.exe [open|diagnose [folder]] [--accept-host-changes]");
    println!("  code-sbx.exe <COMMAND> [OPTIONS]");
    println!();
    println!("Commands:");
    println!("  (none) | open [folder]  Start the IDE in the sandbox and open its window. The folder is a");
    println!("                          project inside workspace\\ next to code-sbx.exe (default: the last one");
    println!("                          used, else workspace\\ itself); it appears as its own drive letter.");
    println!("                          Closing the window ends everything and restores the host.");
    println!("                          Runs recovery and the launch self-test first.");
    println!("  shell [--workspace <path>] [--accept-host-changes]");
    println!("                          PowerShell 5.1 inside the sandbox (own window station and");
    println!("                          desktop, one job, workspace on its own drive letter).");
    println!("                          Runs recovery and the launch self-test first; exit or");
    println!("                          Ctrl+C ends the job and undoes every host change.");
    println!("  setup [--cache-dir <dir>] [--accept-host-changes]");
    println!("                          Download/verify and install the IDE server, Node, Python, MinGit,");
    println!("                          rg and the WebView2 loader (SHA-256 pinned; offline from --cache-dir)");
    println!("  update                  Update code-sbx to the latest GitHub release (asks first; stops while code-sbx runs;");
    println!("                          replaces only the program files, then runs setup). Only when you run it.");
    println!("  self-test [--host]      Run the checks that need no sandbox session (or --host with reversible HKCU test)");
    println!("  self-test --isolation [--accept-host-changes]");
    println!("                          Start a sandbox session, run the launch self-test, a short command");
    println!("                          and the IDE checks (server in the job, no debug port, clipboard");
    println!("                          read blocked; opens the window briefly), tear down, and print a");
    println!("                          report (Windows build, console or RDP session, station, every");
    println!("                          item, teardown). Exit 0 = all passed");
    println!("  cleanup-host [--dry-run] [--profile] [--workspace <path>]");
    println!("                          Remove what a crashed session left: the station ACE (verified");
    println!("                          against the crash file), stale drive letter and label.");
    println!("                          --dry-run only reports. --profile also deletes the CodeSbx.Cmd");
    println!("                          profile and host-changes.log (otherwise the profile stays).");
    println!("                          code-sbx desktops are only reported. Nothing is removed while a");
    println!("                          code-sbx session is running (session lock held).");
    println!("                          --workspace also looks for a mapping of that workspace folder");
    println!("                          (mappings of earlier sessions are found from their state files).");
    println!("  logout                  Wipe the sandbox sign-in files (Claude, Gemini/Antigravity, IDE state)");
    println!("  log [--all]             Show where the logs are, their sizes, what they hold and never");
    println!("                          hold, and the last 40 lines of data\\security.log (--all: the");
    println!("                          whole file). Read-only; works with or without a session.");
    println!("  diagnose [folder]       The same as open, with extra logging into data\\diagnose\\<time>\\ (the");
    println!("                          window title says \"diagnose mode\"; the sandbox is unchanged). When the");
    println!("                          window closes it writes a redacted report there and opens report.txt");
    println!("                          in Notepad. Nothing is sent anywhere.");
    println!("  report [--isolation] [--no-open]");
    println!("                          Write a redacted report (version, Windows build, install-path class,");
    println!("                          self-test, ends of the logs) to data\\report-<time>.txt and open it in");
    println!("                          Notepad. --isolation also runs the isolation self-test (only when");
    println!("                          no session runs). Read it, then attach it to a GitHub issue.");
    println!("  about                   Show version, licence, and disclaimer information");
    println!("  help                    Show this help message");
    println!();
    println!("Options:");
    println!("  --accept-host-changes   Non-interactively consent to first-run HKCU profile setup");
    println!("  -V, --version           Print version and exit");
    println!("  -h, --help              Print help and exit");
    println!();
    println!("Disclaimer: {DISCLAIMER_LINE}");
}

fn print_about() {
    print_version();
    println!("Licensed under the Fair Core License, Version 1.0, ALv2 Future License (FCL-1.0-ALv2) (see LICENSE and NOTICE).");
    println!(
        "Independent project; not affiliated with or endorsed by Microsoft, Anthropic, Google, or the VSCodium project."
    );
    println!("Disclaimer: {DISCLAIMER_LINE}");
}

fn resolve_dist_root() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.to_path_buf();
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

fn main() {
    // staged link tools (H22): tools\link\rundll32.exe and code-sbx-open.exe dispatch on their file name
    if let Some(code) = code_sbx::link::dispatch_by_exe_name() {
        std::process::exit(code);
    }
    let mut args: Vec<String> = std::env::args().collect();
    let already_detached = code_sbx::host::strip_detached_marker(&mut args);
    // a staged copy (dist\tools\code-sbx-probe.exe, tools\link\*) runs only the in-sandbox subcommands
    if let Some(msg) = std::env::current_exe()
        .ok()
        .and_then(|exe| code_sbx::staged_copy_refusal(&exe, args.get(1).map(String::as_str)))
    {
        eprintln!("{msg}");
        std::process::exit(2);
    }
    let dist_root = resolve_dist_root();
    // an earlier `update` left the old program file behind
    code_sbx::update::remove_old_exe(&dist_root);
    // release builds abort on a panic: leave one line (location only) in data\security.log first
    {
        let log_path = dist_root.join("data").join(code_sbx::watcher::SECURITY_LOG_FILE);
        std::panic::set_hook(Box::new(move |info| {
            let at = info.location().map_or_else(|| "unknown location".to_string(), |l| format!("{}:{}", l.file(), l.line()));
            let log = code_sbx::netutil::NetLog::with_cap(Some(&log_path), code_sbx::netutil::SECURITY_LOG_CAP);
            log.log(&format!("{} panic at {at}; the next launch or cleanup-host repairs host changes", code_sbx::netutil::local_stamp()));
            eprintln!("code-sbx: internal error at {at}");
        }));
    }

    // double-click / shortcut start (the console is ours alone): run again without a console so only the
    // IDE window shows; if that fails, carry on here with the console
    if code_sbx::host::should_detach(code_sbx::host::console_process_count(), already_detached, &args[1..])
        && code_sbx::host::relaunch_detached(&args[1..])
    {
        return;
    }

    match args.get(1).map(String::as_str) {
        Some("--version" | "-V") => print_version(),
        Some("--help" | "-h" | "help") => print_help(),
        Some("about") => print_about(),
        Some("log") => {
            let all = args.iter().any(|a| a == "--all");
            std::process::exit(code_sbx::logs::run_log_command(&dist_root, all));
        }
        Some("report") => {
            std::process::exit(code_sbx::report::run_report_command(&dist_root, &args[2..]));
        }
        Some("setup") => {
            let cache_dir = flag_value(&args, "--cache-dir").map(PathBuf::from);
            let accept_host = args.iter().any(|a| a == "--accept-host-changes");
            if let Err(e) = run_setup(&dist_root, cache_dir.as_deref(), accept_host) {
                eprintln!("setup failed: {e}");
                std::process::exit(1);
            }
        }
        Some("update") => std::process::exit(code_sbx::update::run_update_command(&dist_root)),
        Some("logout") => {
            if let Err(e) = run_logout(&dist_root) {
                eprintln!("logout failed: {e}");
                std::process::exit(1);
            }
        }
        Some("shell") => {
            let workspace = flag_value(&args, "--workspace");
            let accept_host = args.iter().any(|a| a == "--accept-host-changes");
            std::process::exit(run_shell_command(&dist_root, workspace, accept_host));
        }
        // hidden: in-sandbox isolation probe started by the launch self-test (not in --help)
        Some(code_sbx::probe::PROBE_ARG) => std::process::exit(code_sbx::probe::run(&args[2..])),
        Some(code_sbx::probe::PROBE_OLE_ARG) => std::process::exit(code_sbx::probe::run_ole_child()),
        // hidden: in-sandbox loopback relay started by the host tunnel (not in --help)
        Some(code_sbx::relay::RELAY_ARG) => std::process::exit(code_sbx::relay::run(&args[2..])),
        // hidden: in-sandbox network proxy and its launch check (M012 Step 1A, not in --help)
        Some(code_sbx::netproxy::NETPROXY_ARG) => std::process::exit(code_sbx::netproxy::run(&args[2..])),
        Some(code_sbx::netcheck::NETCHECK_ARG) => std::process::exit(code_sbx::netcheck::run(&args[2..])),
        // hidden: stdio MCP server `sbx-shell` for Antigravity's agent, started by agy inside the sandbox
        Some(code_sbx::mcp_shell::MCP_SHELL_ARG) => {
            std::process::exit(code_sbx::mcp_shell::run(&args[2..]))
        }
        Some("self-test") => {
            if args.iter().any(|a| a == "--isolation") {
                let accept_host = args.iter().any(|a| a == "--accept-host-changes");
                std::process::exit(run_isolation_selftest(&dist_root, accept_host));
            }
            let host_mode = args.iter().any(|a| a == "--host");
            std::process::exit(run_selftest(&dist_root, host_mode));
        }
        Some("cleanup-host") => {
            let workspace = flag_value(&args, "--workspace");
            // the optional dist root is the first plain argument that is not the --workspace value
            let root = args[2..]
                .iter()
                .enumerate()
                .find(|(i, a)| {
                    !a.starts_with("--") && !(*i > 0 && args[2 + i - 1] == "--workspace")
                })
                .map(|(_, a)| PathBuf::from(a))
                .unwrap_or_else(resolve_dist_root);
            let opts = CleanupOptions {
                dry_run: args.iter().any(|a| a == "--dry-run"),
                profile: args.iter().any(|a| a == "--profile"),
            };
            std::process::exit(run_cleanup_command(&root, opts, workspace.as_deref()));
        }
        _ if is_open_command(&args[1..]) => match parse_open_args(&args[1..]) {
            Ok(open_args) => std::process::exit(run_open_command(&dist_root, &open_args)),
            Err(e) => {
                code_sbx::host::notify_error(&format!("code-sbx open: {e} (see `code-sbx help`)"));
                std::process::exit(2);
            }
        },
        Some(other) => {
            eprintln!("code-sbx: unknown command `{other}` (see `code-sbx help`)");
            std::process::exit(2);
        }
        None => unreachable!("no arguments is the open command"),
    }
}
