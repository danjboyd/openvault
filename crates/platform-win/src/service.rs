//! The agent as a Windows service (docs/m5-service.md, "Service"):
//! registered under its virtual account `NT SERVICE\vault-agent`, with an
//! unrestricted service SID (N48), two privileges, no desktop, and restart on
//! failure.
#![allow(
    unsafe_code,
    reason = "FFI to the Service Control Manager; each block is documented"
)]

use crate::sec::{last, wide};
use core::ffi::c_void;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR};
use windows_sys::Win32::Storage::FileSystem::DELETE;
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, RegisterEventSourceW, ReportEventW,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceStatus, RegisterServiceCtrlHandlerExW, SC_ACTION,
    SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
    SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS,
    SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
    SERVICE_CONFIG_SERVICE_SID_INFO, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONS_FLAG,
    SERVICE_FAILURE_ACTIONSW, SERVICE_QUERY_STATUS, SERVICE_REQUIRED_PRIVILEGES_INFOW,
    SERVICE_RUNNING, SERVICE_SID_INFO, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_CURRENT_STATE, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};

/// The service's name; its virtual account is `NT SERVICE\` + this.
pub const SERVICE_NAME: &str = "vault-agent";
/// `SERVICE_SID_TYPE_UNRESTRICTED` (winsvc.h): the token carries the
/// service SID, not as a restricting SID. The restricted type makes the
/// token write-restricted, and then the Platform Crypto Provider can't
/// open the TPM (N48; a TPM-broker split is planned for M9).
const SID_TYPE_UNRESTRICTED: u32 = 1;
/// `ERROR_CALL_NOT_IMPLEMENTED`.
const NOT_IMPLEMENTED: u32 = 120;

/// A Service Control Manager handle, closed on drop.
struct Sc(SC_HANDLE);

impl Drop for Sc {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: an open SCM handle we own, closed once.
            unsafe { CloseServiceHandle(self.0) };
        }
    }
}

fn scm(access: u32) -> io::Result<Sc> {
    // SAFETY: local machine, default database.
    let h = unsafe { OpenSCManagerW(core::ptr::null(), core::ptr::null(), access) };
    if h.is_null() { Err(last()) } else { Ok(Sc(h)) }
}

fn config(svc: &Sc, level: u32, info: *const c_void) -> io::Result<()> {
    // SAFETY: `info` points to the structure `level` names, alive for the
    // call.
    if unsafe { ChangeServiceConfig2W(svc.0, level, info) } == 0 {
        Err(last())
    } else {
        Ok(())
    }
}

/// The service's command line: options first, then `service`, as the
/// agent parses them (`vault-agent [conn] service`). The first draft put
/// `service` first; the agent printed its usage and exited, which the SCM
/// reports as a start timeout (found on the Windows host).
fn command_line(exe: &str, args: &str) -> String {
    if args.is_empty() {
        format!("\"{exe}\" service")
    } else {
        format!("\"{exe}\" {args} service")
    }
}

/// Register the service: `"EXE" ARGS service`, started at boot as
/// `NT SERVICE\vault-agent`.
///
/// # Errors
/// I/O errors (not an administrator; already installed).
pub fn install(exe: &Path, args: &str) -> io::Result<()> {
    let exe = exe
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path is not UTF-8"))?;
    if exe.contains('"') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mgr = scm(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    let name = wide(SERVICE_NAME);
    let display = wide("OpenVault agent");
    let cmd = wide(&command_line(exe, args));
    let account = wide(&format!("NT SERVICE\\{SERVICE_NAME}"));
    // SAFETY: NUL-terminated strings alive for the call; a virtual account
    // takes no password; no load order group, tag or dependencies.
    let h = unsafe {
        CreateServiceW(
            mgr.0,
            name.as_ptr(),
            display.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            cmd.as_ptr(),
            core::ptr::null(),
            core::ptr::null_mut(),
            core::ptr::null(),
            account.as_ptr(),
            core::ptr::null(),
        )
    };
    if h.is_null() {
        return Err(last());
    }
    let svc = Sc(h);
    if let Err(e) = harden_config(&svc) {
        // Never leave an unhardened service registered.
        // SAFETY: the service handle we just created.
        unsafe { DeleteService(svc.0) };
        return Err(e);
    }
    Ok(())
}

fn harden_config(svc: &Sc) -> io::Result<()> {
    let sid = SERVICE_SID_INFO {
        dwServiceSidType: SID_TYPE_UNRESTRICTED,
    };
    config(
        svc,
        SERVICE_CONFIG_SERVICE_SID_INFO,
        (&raw const sid).cast(),
    )?;
    // A double-NUL-terminated list; every other privilege is removed.
    let mut privs: Vec<u16> = "SeChangeNotifyPrivilege\0SeIncreaseWorkingSetPrivilege\0\0"
        .encode_utf16()
        .collect();
    let p = SERVICE_REQUIRED_PRIVILEGES_INFOW {
        pmszRequiredPrivileges: privs.as_mut_ptr(),
    };
    config(
        svc,
        SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
        (&raw const p).cast(),
    )?;
    let mut actions = [SC_ACTION {
        Type: SC_ACTION_RESTART,
        Delay: 5_000,
    }; 3];
    let fa = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86_400,
        lpRebootMsg: core::ptr::null_mut(),
        lpCommand: core::ptr::null_mut(),
        cActions: 3,
        lpsaActions: actions.as_mut_ptr(),
    };
    config(svc, SERVICE_CONFIG_FAILURE_ACTIONS, (&raw const fa).cast())?;
    // Restart after a reported error stop too (a TPM or network hiccup at
    // start), not only after a crash.
    let flag = SERVICE_FAILURE_ACTIONS_FLAG {
        fFailureActionsOnNonCrashFailures: 1,
    };
    config(
        svc,
        SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
        (&raw const flag).cast(),
    )?;
    let mut text = wide("Serves OpenVault secrets to local applications.");
    let d = SERVICE_DESCRIPTIONW {
        lpDescription: text.as_mut_ptr(),
    };
    config(svc, SERVICE_CONFIG_DESCRIPTION, (&raw const d).cast())
}

/// Write an error to the Application event log (a service has no
/// console). Best effort.
pub fn log_error(msg: &str) {
    let src = wide(SERVICE_NAME);
    // SAFETY: local machine; a NUL-terminated source name.
    let h = unsafe { RegisterEventSourceW(core::ptr::null(), src.as_ptr()) };
    if h.is_null() {
        return;
    }
    let text = wide(&format!("vault-agent: {msg}"));
    let strings = [text.as_ptr()];
    // SAFETY: one NUL-terminated string, alive for the call; no raw data.
    unsafe {
        ReportEventW(
            h,
            EVENTLOG_ERROR_TYPE,
            0,
            1,
            core::ptr::null_mut(),
            1,
            0,
            strings.as_ptr(),
            core::ptr::null(),
        );
        DeregisterEventSource(h);
    }
}

/// Stop (if running), wait up to 30 s for it to stop, and remove the
/// service. Keys and state stay.
///
/// # Errors
/// I/O errors (not an administrator; not installed: `ERROR_SERVICE_DOES_NOT_EXIST`).
pub fn uninstall() -> io::Result<()> {
    let mgr = scm(SC_MANAGER_CONNECT)?;
    let name = wide(SERVICE_NAME);
    // SAFETY: a NUL-terminated name.
    let h = unsafe {
        OpenServiceW(
            mgr.0,
            name.as_ptr(),
            SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE,
        )
    };
    if h.is_null() {
        return Err(last());
    }
    let svc = Sc(h);
    let mut st = SERVICE_STATUS::default();
    // SAFETY: an open service handle; failure (not running) is fine.
    unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &raw mut st) };
    // Wait for the stop, so the caller can then delete what the service
    // held open (the keys, `uninstall --purge`).
    for _ in 0..60 {
        // SAFETY: an open service handle and a valid out pointer.
        if unsafe { QueryServiceStatus(svc.0, &raw mut st) } == 0
            || st.dwCurrentState == SERVICE_STOPPED
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    // SAFETY: as above.
    if unsafe { DeleteService(svc.0) } == 0 {
        Err(last())
    } else {
        Ok(())
    }
}

type Body = Box<dyn FnOnce() -> Result<(), String> + Send>;
type Stop = Box<dyn Fn() + Send + Sync>;

static BODY: Mutex<Option<Body>> = Mutex::new(None);
static ON_STOP: OnceLock<Stop> = OnceLock::new();
static STATUS: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());

fn report(state: SERVICE_STATUS_CURRENT_STATE, exit: u32) {
    let st = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: exit,
        dwServiceSpecificExitCode: u32::from(exit == ERROR_SERVICE_SPECIFIC_ERROR),
        dwCheckPoint: 0,
        dwWaitHint: if state == SERVICE_RUNNING || state == SERVICE_STOPPED {
            0
        } else {
            10_000
        },
    };
    let h = STATUS.load(Ordering::SeqCst);
    if !h.is_null() {
        // SAFETY: the handle RegisterServiceCtrlHandlerExW returned; `st`
        // lives for the call.
        unsafe { SetServiceStatus(h, &raw const st) };
    }
}

unsafe extern "system" fn handler(
    control: u32,
    _event: u32,
    _data: *mut c_void,
    _ctx: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report(SERVICE_STOP_PENDING, NO_ERROR);
            // Return to the SCM first: exiting inside the handler broke its
            // control call, and `Stop-Service` reported a failure (found on
            // the Windows host). The thread stops, reports STOPPED, and ends
            // the process once this call has had time to return.
            std::thread::spawn(|| {
                if let Some(stop) = ON_STOP.get() {
                    stop();
                }
                std::thread::sleep(core::time::Duration::from_millis(250));
                report(SERVICE_STOPPED, NO_ERROR);
                // The cache lives in locked memory the OS frees with us.
                std::process::exit(0);
            });
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    let name = wide(SERVICE_NAME);
    // SAFETY: a NUL-terminated name (ignored for an own-process service);
    // `handler` is a valid callback for the life of the process.
    let h =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(handler), core::ptr::null()) };
    if h.is_null() {
        return;
    }
    STATUS.store(h, Ordering::SeqCst);
    report(SERVICE_START_PENDING, NO_ERROR);
    let body = BODY.lock().map_or(None, |mut b| b.take());
    report(SERVICE_RUNNING, NO_ERROR);
    let rc = match body.map(|f| f()) {
        Some(Ok(())) => NO_ERROR,
        Some(Err(e)) => {
            log_error(&e);
            ERROR_SERVICE_SPECIFIC_ERROR
        }
        None => ERROR_SERVICE_SPECIFIC_ERROR,
    };
    report(SERVICE_STOPPED, rc);
}

/// Run as the service the SCM started: `body` serves until it returns or
/// the SCM asks to stop, which calls `on_stop` and ends the process.
///
/// # Errors
/// If this process wasn't started by the SCM.
pub fn dispatch(
    body: impl FnOnce() -> Result<(), String> + Send + 'static,
    on_stop: impl Fn() + Send + Sync + 'static,
) -> io::Result<()> {
    if let Ok(mut b) = BODY.lock() {
        *b = Some(Box::new(body));
    }
    let _ = ON_STOP.set(Box::new(on_stop));
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: core::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: a NULL-terminated table whose name outlives the call, which
    // blocks until the service stops.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        Err(last())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn options_come_before_the_command() {
        assert_eq!(
            super::command_line(r"C:\ov\vault-agent.exe", r#"-H "h:1" -d "C:\x""#),
            r#""C:\ov\vault-agent.exe" -H "h:1" -d "C:\x" service"#
        );
        assert_eq!(super::command_line("a.exe", ""), r#""a.exe" service"#);
    }
}
