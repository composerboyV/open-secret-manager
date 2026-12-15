// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
use std::sync::{Arc, Mutex, PoisonError};

use arboard::SetExtWindows;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Away, BiometricKind, BiometricOutcome};

type OnAway = Arc<dyn Fn(Away) + Send + Sync>;

/// Watches Windows session lock, console/remote disconnect, and suspend events
/// via a hidden top-level window registered with `WTSRegisterSessionNotification`.
pub(crate) fn watch(on_away: OnAway) -> bool {
    use core::ffi::c_void;
    use std::sync::mpsc;

    use windows_sys::Win32::{
        Foundation::{HWND, LPARAM, LRESULT, WPARAM},
        System::{
            LibraryLoader::GetModuleHandleW,
            RemoteDesktop::{WTSRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION},
        },
        UI::WindowsAndMessaging::{
            CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
            GetWindowLongPtrW, PostQuitMessage, RegisterClassW, SetWindowLongPtrW,
            TranslateMessage, GWLP_USERDATA, MSG, PBT_APMSUSPEND, WM_NCDESTROY, WM_POWERBROADCAST,
            WM_WTSSESSION_CHANGE, WNDCLASSW, WS_OVERLAPPED, WTS_CONSOLE_DISCONNECT,
            WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK,
        },
    };

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let user_data = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
        if user_data != 0 {
            match msg {
                WM_WTSSESSION_CHANGE => {
                    // SAFETY: `user_data` holds a live `Box<OnAway>` installed
                    // immediately after `CreateWindowExW` and freed on `WM_NCDESTROY`.
                    let callback = unsafe { &*(user_data as *const OnAway) };
                    match wparam as u32 {
                        WTS_SESSION_LOCK => callback(Away::ScreenLocked),
                        WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT => {
                            callback(Away::SwitchedOut);
                        }
                        _ => {}
                    }
                    return 0;
                }
                WM_POWERBROADCAST => {
                    if wparam as u32 == PBT_APMSUSPEND {
                        // SAFETY: as above.
                        let callback = unsafe { &*(user_data as *const OnAway) };
                        callback(Away::Sleep);
                    }
                    return 1;
                }
                WM_NCDESTROY => {
                    unsafe {
                        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                        drop(Box::from_raw(user_data as *mut OnAway));
                        PostQuitMessage(0);
                    }
                    return 0;
                }
                _ => {}
            }
        }
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    let (ready_tx, ready_rx) = mpsc::sync_channel::<bool>(1);
    let spawned = std::thread::Builder::new()
        .name("osm-session-win".into())
        .spawn(move || {
            let class_name: Vec<u16> = "OpenSecretManagerSessionWatcher\0".encode_utf16().collect();
            // SAFETY: NULL asks for the current process module handle.
            let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: instance,
                hIcon: std::ptr::null_mut(),
                hCursor: std::ptr::null_mut(),
                hbrBackground: std::ptr::null_mut(),
                lpszMenuName: std::ptr::null(),
                lpszClassName: class_name.as_ptr(),
            };
            // SAFETY: `wc` is fully initialized and `class_name` is NUL-terminated.
            let _ = unsafe { RegisterClassW(&wc) };
            // Top-level hidden `WS_OVERLAPPED` window (NOT `HWND_MESSAGE`) so
            // Windows delivers broadcast `WM_POWERBROADCAST` suspend messages.
            // SAFETY: valid class name, process instance, and null optional params.
            let hwnd = unsafe {
                CreateWindowExW(
                    0,
                    class_name.as_ptr(),
                    class_name.as_ptr(),
                    WS_OVERLAPPED,
                    0,
                    0,
                    0,
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    instance,
                    std::ptr::null::<c_void>(),
                )
            };
            if hwnd.is_null() {
                let _ = ready_tx.send(false);
                return;
            }
            let boxed = Box::into_raw(Box::new(on_away));
            // SAFETY: `hwnd` is a valid window owned by this thread; `boxed`
            // is reclaimed on `WM_NCDESTROY`.
            unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, boxed as isize) };
            // SAFETY: `hwnd` is a valid top-level window for this session.
            if unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) } == 0 {
                unsafe { DestroyWindow(hwnd) };
                let _ = ready_tx.send(false);
                return;
            }
            let _ = ready_tx.send(true);
            let mut msg: MSG = unsafe { std::mem::zeroed() };
            // SAFETY: standard Win32 message loop for the thread's window.
            while unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) } > 0 {
                unsafe {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        });
    if spawned.is_err() {
        return false;
    }
    ready_rx.recv().unwrap_or(false)
}

struct Served {
    key: [u8; 32],
    copies: isize,
    last: Option<(isize, [u8; 32])>,
}

static SERVED: Mutex<Option<Served>> = Mutex::new(None);

fn keyed_digest(key: &[u8; 32], text: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"osm-clipboard-v1");
    hasher.update(key);
    hasher.update(text.as_bytes());
    hasher.finalize().into()
}

/// Puts `text` on the Windows clipboard, excluded from clipboard monitoring,
/// local clipboard history, and Windows Cloud Clipboard.
pub(crate) fn copy_secret(text: &str) -> Option<isize> {
    let mut served = SERVED.lock().unwrap_or_else(PoisonError::into_inner);
    if served.is_none() {
        let mut key = [0_u8; 32];
        getrandom::fill(&mut key).ok()?;
        *served = Some(Served {
            key,
            copies: 0,
            last: None,
        });
    }
    let served = served.as_mut()?;
    let mut clipboard = arboard::Clipboard::new().ok()?;
    clipboard
        .set()
        .exclude_from_monitoring()
        .exclude_from_history()
        .exclude_from_cloud()
        .text(text.to_owned())
        .ok()?;
    served.copies += 1;
    let digest = keyed_digest(&served.key, text);
    served.last = Some((served.copies, digest));
    Some(served.copies)
}

/// Clears the Windows clipboard if it still holds the last secret put there by
/// [`copy_secret`], and, given `copy`, only if that secret was that copy.
pub(crate) fn clear(copy: Option<isize>) {
    let mut served = SERVED.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(served) = served.as_mut() else {
        return;
    };
    let Some((last, expected)) = served.last else {
        return;
    };
    if copy.is_some_and(|copy| copy != last) {
        return;
    }
    if let Ok(mut clipboard) = arboard::Clipboard::new() {
        match clipboard.get_text() {
            Ok(current) => {
                let current = Zeroizing::new(current);
                if keyed_digest(&served.key, &current) == expected {
                    let _ = clipboard.clear();
                }
            }
            Err(_) => {
                let _ = clipboard.clear();
            }
        }
    }
    served.last = None;
}

/// RAII guard for COM initialization on a dedicated worker thread so we never
/// alter the caller's apartment state.
struct ComGuard(bool);

impl ComGuard {
    fn init_mta() -> Option<Self> {
        use windows::Win32::{
            Foundation::RPC_E_CHANGED_MODE,
            System::Com::{CoInitializeEx, COINIT_MULTITHREADED},
        };
        // SAFETY: initializes COM in MTA mode on this freshly spawned worker thread.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr.is_ok() {
            Some(Self(true))
        } else if hr == RPC_E_CHANGED_MODE {
            Some(Self(false))
        } else {
            None
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: paired 1:1 with a successful `CoInitializeEx` on this thread.
            unsafe { windows::Win32::System::Com::CoUninitialize() };
        }
    }
}

/// Finds a visible top-level window belonging to this process so Windows Hello
/// attaches its prompt above our window instead of spawning behind it.
fn find_owner_window() -> Option<usize> {
    use windows::core::BOOL;
    use windows::Win32::{
        Foundation::{HWND, LPARAM},
        System::Threading::GetCurrentProcessId,
        UI::WindowsAndMessaging::{
            EnumWindows, GetForegroundWindow, GetWindowThreadProcessId, IsWindowVisible,
        },
    };

    // SAFETY: `GetCurrentProcessId` has no preconditions.
    let my_pid = unsafe { GetCurrentProcessId() };
    // SAFETY: `GetForegroundWindow` returns the current foreground HWND or null.
    let fg = unsafe { GetForegroundWindow() };
    if !fg.is_invalid() {
        let mut pid = 0u32;
        // SAFETY: `fg` is a valid window handle and `pid` is a valid out-pointer.
        unsafe { GetWindowThreadProcessId(fg, Some(&mut pid)) };
        // SAFETY: `fg` is a valid window handle.
        if pid == my_pid && unsafe { IsWindowVisible(fg) }.as_bool() {
            return Some(fg.0 as usize);
        }
    }

    struct Search {
        pid: u32,
        found: usize,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        // SAFETY: `lparam` points to the live `Search` on `find_owner_window`'s stack.
        let search = unsafe { &mut *(lparam.0 as *mut Search) };
        let mut pid = 0u32;
        // SAFETY: `hwnd` comes from `EnumWindows` and `pid` is a valid out-pointer.
        unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
        // SAFETY: `hwnd` comes from `EnumWindows`.
        if pid == search.pid && unsafe { IsWindowVisible(hwnd) }.as_bool() {
            search.found = hwnd.0 as usize;
            return BOOL(0);
        }
        BOOL(1)
    }

    let mut search = Search {
        pid: my_pid,
        found: 0,
    };
    // SAFETY: `search` lives for the entire synchronous `EnumWindows` call.
    let _ = unsafe { EnumWindows(Some(enum_proc), LPARAM(&mut search as *mut Search as isize)) };
    (search.found != 0).then_some(search.found)
}

/// Whether Windows Hello (`UserConsentVerifier`) is available for vault unlock.
pub(crate) fn biometric_unlock_kind() -> Option<BiometricKind> {
    can_check_owner().then_some(BiometricKind::WindowsHello)
}

fn map_hello_result(
    result: windows::Security::Credentials::UI::UserConsentVerificationResult,
) -> BiometricOutcome {
    use windows::Security::Credentials::UI::UserConsentVerificationResult;
    match result {
        UserConsentVerificationResult::Verified => {
            BiometricOutcome::Verified { domain_state: None }
        }
        UserConsentVerificationResult::Canceled => BiometricOutcome::Cancelled,
        UserConsentVerificationResult::RetriesExhausted => BiometricOutcome::LockedOut,
        UserConsentVerificationResult::DeviceNotPresent
        | UserConsentVerificationResult::NotConfiguredForUser
        | UserConsentVerificationResult::DisabledByPolicy => BiometricOutcome::Unavailable,
        _ => BiometricOutcome::Failed,
    }
}

/// Prompts Windows Hello (`UserConsentVerifier`) attached to our foreground
/// window when present and blocks on a dedicated MTA thread until finished.
pub(crate) fn verify_biometric(reason: &str) -> BiometricOutcome {
    use core::ffi::c_void;
    use windows::core::HSTRING;
    use windows::Security::Credentials::UI::{UserConsentVerificationResult, UserConsentVerifier};
    use windows::Win32::{Foundation::HWND, System::WinRT::IUserConsentVerifierInterop};
    use windows_future::IAsyncOperation;

    if reason.trim().is_empty() {
        return BiometricOutcome::Failed;
    }

    let reason = reason.to_owned();
    let owner_hwnd = find_owner_window();
    let Ok(handle) = std::thread::Builder::new()
        .name("osm-hello-unlock".into())
        .spawn(move || {
            let Some(_com) = ComGuard::init_mta() else {
                return BiometricOutcome::Failed;
            };
            let message = HSTRING::from(&reason);
            let started = owner_hwnd
                .and_then(|raw| {
                    let interop =
                        windows::core::factory::<UserConsentVerifier, IUserConsentVerifierInterop>(
                        )
                        .ok()?;
                    // SAFETY: `raw` is a visible top-level HWND owned by this
                    // process and `message` is a valid HSTRING.
                    unsafe {
                        interop.RequestVerificationForWindowAsync::<IAsyncOperation<
                            UserConsentVerificationResult,
                        >>(HWND(raw as *mut c_void), &message)
                    }
                    .ok()
                })
                .or_else(|| UserConsentVerifier::RequestVerificationAsync(&message).ok());
            match started.and_then(|op| op.get().ok()) {
                Some(result) => map_hello_result(result),
                None => BiometricOutcome::Failed,
            }
        })
    else {
        return BiometricOutcome::Failed;
    };
    handle.join().unwrap_or(BiometricOutcome::Failed)
}

/// Whether Windows Hello (`UserConsentVerifier`) is available for the current user.
pub(crate) fn can_check_owner() -> bool {
    use windows::Security::Credentials::UI::{
        UserConsentVerifier, UserConsentVerifierAvailability,
    };

    let Ok(handle) = std::thread::Builder::new()
        .name("osm-hello-avail".into())
        .spawn(|| {
            let Some(_com) = ComGuard::init_mta() else {
                return false;
            };
            UserConsentVerifier::CheckAvailabilityAsync()
                .and_then(|op| op.get())
                .is_ok_and(|avail| avail == UserConsentVerifierAvailability::Available)
        })
    else {
        return false;
    };
    handle.join().unwrap_or(false)
}

enum CancelState {
    Starting,
    Running(
        windows_future::IAsyncOperation<
            windows::Security::Credentials::UI::UserConsentVerificationResult,
        >,
    ),
    Cancelled,
    Finished,
}

/// Asks Windows Hello (`UserConsentVerifier`) to verify the owner with
/// `reason`; `done` is called once with whether verification passed. Returns a
/// cancellation closure that cancels the pending `IAsyncOperation` and fails
/// closed with `false` if the request ends before verification finishes.
pub(crate) fn check_owner(
    reason: &str,
    done: Box<dyn FnOnce(bool) + Send>,
) -> Box<dyn FnOnce() + Send> {
    use core::ffi::c_void;
    use windows::core::HSTRING;
    use windows::Security::Credentials::UI::{UserConsentVerificationResult, UserConsentVerifier};
    use windows::Win32::{Foundation::HWND, System::WinRT::IUserConsentVerifierInterop};
    use windows_future::IAsyncOperation;

    if reason.trim().is_empty() {
        done(false);
        return Box::new(|| {});
    }

    let reason = reason.to_owned();
    let owner_hwnd = find_owner_window();
    let done = Arc::new(Mutex::new(Some(done)));
    let cancel_state = Arc::new(Mutex::new(CancelState::Starting));

    let worker_done = done.clone();
    let worker_cancel = cancel_state.clone();
    let spawned = std::thread::Builder::new()
        .name("osm-hello-verify".into())
        .spawn(move || {
            let finish = |verified: bool| {
                if let Some(cb) = worker_done
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                {
                    cb(verified);
                }
            };

            let Some(_com) = ComGuard::init_mta() else {
                finish(false);
                return;
            };

            if matches!(
                *worker_cancel.lock().unwrap_or_else(PoisonError::into_inner),
                CancelState::Cancelled
            ) {
                finish(false);
                return;
            }

            let message = HSTRING::from(&reason);
            let started = owner_hwnd
                .and_then(|raw| {
                    let interop =
                        windows::core::factory::<UserConsentVerifier, IUserConsentVerifierInterop>(
                        )
                        .ok()?;
                    // SAFETY: `raw` is a visible top-level HWND owned by this process
                    // and `message` is a valid HSTRING.
                    unsafe {
                        interop.RequestVerificationForWindowAsync::<IAsyncOperation<
                            UserConsentVerificationResult,
                        >>(HWND(raw as *mut c_void), &message)
                    }
                    .ok()
                })
                .or_else(|| UserConsentVerifier::RequestVerificationAsync(&message).ok());

            let Some(op) = started else {
                *worker_cancel.lock().unwrap_or_else(PoisonError::into_inner) =
                    CancelState::Finished;
                finish(false);
                return;
            };

            {
                let mut state = worker_cancel.lock().unwrap_or_else(PoisonError::into_inner);
                if matches!(*state, CancelState::Cancelled) {
                    drop(state);
                    let _ = op.Cancel();
                    finish(false);
                    return;
                }
                *state = CancelState::Running(op.clone());
            }

            let result = op.get();
            let was_cancelled = {
                let mut state = worker_cancel.lock().unwrap_or_else(PoisonError::into_inner);
                let cancelled = matches!(*state, CancelState::Cancelled);
                if !cancelled {
                    *state = CancelState::Finished;
                }
                cancelled
            };

            let verified =
                !was_cancelled && matches!(result, Ok(UserConsentVerificationResult::Verified));
            finish(verified);
        });

    if spawned.is_err() {
        if let Some(cb) = done.lock().unwrap_or_else(PoisonError::into_inner).take() {
            cb(false);
        }
        return Box::new(|| {});
    }

    Box::new(move || {
        let op = {
            let mut state = cancel_state.lock().unwrap_or_else(PoisonError::into_inner);
            match std::mem::replace(&mut *state, CancelState::Cancelled) {
                CancelState::Running(op) => Some(op),
                CancelState::Finished => {
                    *state = CancelState::Finished;
                    None
                }
                CancelState::Starting | CancelState::Cancelled => None,
            }
        };
        if let Some(op) = op {
            let _ = op.Cancel();
        }
        if let Some(cb) = done.lock().unwrap_or_else(PoisonError::into_inner).take() {
            cb(false);
        }
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;

    use super::*;

    #[test]
    fn empty_reason_fails_closed_without_prompting() {
        for empty in ["", "   "] {
            let (tx, rx) = mpsc::sync_channel(1);
            let cancel = check_owner(empty, Box::new(move |ok| tx.send(ok).unwrap()));
            assert!(!rx.recv().unwrap());
            cancel();
        }
    }

    #[test]
    fn can_check_owner_answers_without_panicking() {
        let _available: bool = can_check_owner();
        let _kind: Option<BiometricKind> = biometric_unlock_kind();
    }

    #[test]
    fn hello_verification_results_map_to_expected_biometric_outcomes() {
        use windows::Security::Credentials::UI::UserConsentVerificationResult;
        assert_eq!(
            map_hello_result(UserConsentVerificationResult::Verified),
            BiometricOutcome::Verified { domain_state: None }
        );
        assert_eq!(
            map_hello_result(UserConsentVerificationResult::Canceled),
            BiometricOutcome::Cancelled
        );
        assert_eq!(
            map_hello_result(UserConsentVerificationResult::RetriesExhausted),
            BiometricOutcome::LockedOut
        );
        assert_eq!(
            map_hello_result(UserConsentVerificationResult::DeviceNotPresent),
            BiometricOutcome::Unavailable
        );
        assert_eq!(
            map_hello_result(UserConsentVerificationResult::NotConfiguredForUser),
            BiometricOutcome::Unavailable
        );
        assert_eq!(
            map_hello_result(UserConsentVerificationResult::DisabledByPolicy),
            BiometricOutcome::Unavailable
        );
        assert_eq!(
            map_hello_result(UserConsentVerificationResult::DeviceBusy),
            BiometricOutcome::Failed
        );
    }

    #[test]
    fn find_owner_window_does_not_panic_without_windows() {
        let _hwnd = find_owner_window();
    }

    #[test]
    fn immediate_cancel_fails_closed_once() {
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(AtomicBool::new(true));
        let calls_cb = calls.clone();
        let seen_cb = seen.clone();
        let cancel = check_owner(
            "test cancellation",
            Box::new(move |ok| {
                calls_cb.fetch_add(1, Ordering::SeqCst);
                seen_cb.store(ok, Ordering::SeqCst);
            }),
        );
        cancel();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(!seen.load(Ordering::SeqCst));
    }
}
