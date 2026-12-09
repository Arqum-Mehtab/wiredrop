use std::sync::{Condvar, Mutex, OnceLock};
use std::time::Duration;

#[cfg(windows)]
const ES_CONTINUOUS: u32 = 0x8000_0000;
#[cfg(windows)]
const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn SetThreadExecutionState(es_flags: u32) -> u32;
}

struct KeepAwakeController {
    count: Mutex<usize>,
    cv: Condvar,
}

static KEEPAWAKE: OnceLock<KeepAwakeController> = OnceLock::new();

fn controller() -> &'static KeepAwakeController {
    KEEPAWAKE.get_or_init(|| {
        let ctrl = KeepAwakeController {
            count: Mutex::new(0),
            cv: Condvar::new(),
        };
        let _ = std::thread::Builder::new()
            .name("wiredrop-keepawake".to_string())
            .spawn(|| keep_awake_worker_loop());
        ctrl
    })
}

fn apply_execution_state(active: bool) {
    #[cfg(windows)]
    unsafe {
        if active {
            SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
        } else {
            SetThreadExecutionState(ES_CONTINUOUS);
        }
    }
    #[cfg(not(windows))]
    let _ = active;
}

fn keep_awake_worker_loop() {
    let ctrl = controller();
    let mut was_active = false;
    let mut guard = ctrl.count.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        let active = *guard > 0;
        if active {
            apply_execution_state(true);
            was_active = true;
            let (g, _) = ctrl
                .cv
                .wait_timeout(guard, Duration::from_secs(30))
                .unwrap_or_else(|e| e.into_inner());
            guard = g;
        } else {
            if was_active {
                apply_execution_state(false);
                was_active = false;
            }
            guard = ctrl.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// RAII guard that keeps Windows awake (`ES_CONTINUOUS | ES_SYSTEM_REQUIRED`)
/// while at least one transfer is active or reconnecting.
pub struct KeepAwakeGuard {
    _private: (),
}

impl KeepAwakeGuard {
    pub fn acquire() -> Self {
        let ctrl = controller();
        {
            let mut count = ctrl.count.lock().unwrap_or_else(|e| e.into_inner());
            *count += 1;
            ctrl.cv.notify_all();
        }
        Self { _private: () }
    }
}

impl Drop for KeepAwakeGuard {
    fn drop(&mut self) {
        let ctrl = controller();
        let mut count = ctrl.count.lock().unwrap_or_else(|e| e.into_inner());
        *count = count.saturating_sub(1);
        ctrl.cv.notify_all();
    }
}

pub fn active_keep_awake_count() -> usize {
    let ctrl = controller();
    *ctrl.count.lock().unwrap_or_else(|e| e.into_inner())
}

/// Returns `true` if Windows AC Lid Close Action is currently set to Sleep (`0x00000001`).
#[cfg(windows)]
pub fn check_lid_close_sleeps_on_ac() -> bool {
    use std::os::windows::process::CommandExt;
    let Ok(output) = std::process::Command::new("powercfg")
        .args(["/q", "SCHEME_CURRENT", "SUB_BUTTONS", "LIDACTION"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let lower = line.to_lowercase();
        if lower.contains("current ac power setting index") {
            if let Some(hex_part) = lower.split(':').nth(1) {
                let trimmed = hex_part.trim().trim_start_matches("0x");
                if let Ok(val) = u32::from_str_radix(trimmed, 16) {
                    return val == 1;
                }
            }
        }
    }
    false
}

#[cfg(not(windows))]
pub fn check_lid_close_sleeps_on_ac() -> bool {
    false
}

#[cfg(windows)]
pub fn set_ac_lid_do_nothing() -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let out1 = std::process::Command::new("powercfg")
        .args([
            "/setacvalueindex",
            "SCHEME_CURRENT",
            "SUB_BUTTONS",
            "LIDACTION",
            "0",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to run powercfg: {e}"))?;
    if !out1.status.success() {
        return Err(String::from_utf8_lossy(&out1.stderr).trim().to_string());
    }
    let out2 = std::process::Command::new("powercfg")
        .args(["/setactive", "SCHEME_CURRENT"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to apply power scheme: {e}"))?;
    if !out2.status.success() {
        return Err(String::from_utf8_lossy(&out2.stderr).trim().to_string());
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn set_ac_lid_do_nothing() -> Result<(), String> {
    Ok(())
}
