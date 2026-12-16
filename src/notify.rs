//! Desktop notifications, with what each system already has: `osascript` on
//! macOS, a PowerShell toast on Windows 10 and later, `notify-send` on Linux.
//! Sent on a thread and never fatal: if the system can't show one, the
//! window's attention request (a Dock bounce, a flashing taskbar button) and
//! the timeline still tell what happened.

pub fn send(title: &str, body: &str) {
    let (title, body) = (clean(title), clean(body));
    std::thread::spawn(move || {
        if let Err(e) = show(&title, &body) {
            crate::diag::log(format!("notification: {e}"));
        }
    });
}

/// One line each, without control characters.
fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

#[cfg(target_os = "macos")]
fn show(title: &str, body: &str) -> Result<(), String> {
    // The text goes in as arguments, never into the script itself.
    let script = ["on run argv", "display notification (item 2 of argv) with title (item 1 of argv)", "end run"];
    let mut args: Vec<&str> = script.iter().flat_map(|line| ["-e", *line]).collect();
    args.extend([title, body]);
    run("osascript", &args)
}

#[cfg(windows)]
fn show(title: &str, body: &str) -> Result<(), String> {
    // The text goes in through environment variables, never into the script.
    const SCRIPT: &str = "$ErrorActionPreference='Stop';\
        [Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]>$null;\
        $x=[Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02);\
        $t=$x.GetElementsByTagName('text');\
        $t.Item(0).AppendChild($x.CreateTextNode($env:HAPPYIP_TITLE))>$null;\
        $t.Item(1).AppendChild($x.CreateTextNode($env:HAPPYIP_BODY))>$null;\
        $id='{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe';\
        [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id).Show([Windows.UI.Notifications.ToastNotification]::new($x))";
    let mut cmd = crate::probe::hidden_command("powershell", &["-NoProfile", "-NonInteractive", "-Command", SCRIPT]);
    cmd.env("HAPPYIP_TITLE", title).env("HAPPYIP_BODY", body);
    let out = cmd.output().map_err(|e| e.to_string())?;
    if out.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&out.stderr).trim().to_string()) }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn show(title: &str, body: &str) -> Result<(), String> {
    run("notify-send", &["--app-name=HappyIP", "--", title, body])
}

#[cfg(not(any(unix, windows)))]
fn show(_title: &str, _body: &str) -> Result<(), String> {
    Err("notifications aren't supported on this system".into())
}

#[cfg(unix)]
fn run(program: &str, args: &[&str]) -> Result<(), String> {
    let out = std::process::Command::new(program).args(args).output().map_err(|e| format!("{program}: {e}"))?;
    if out.status.success() { Ok(()) } else { Err(format!("{program}: {}", String::from_utf8_lossy(&out.stderr).trim())) }
}
