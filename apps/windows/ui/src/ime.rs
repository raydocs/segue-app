//! Microsoft Pinyin opens a new window in the mode its settings name as the
//! default (中 unless the user chose 英), as Notepad shows. NSH's fields get
//! a fresh input context that starts in 英, so the first field focused after
//! the window shows is put in the default mode once; the user's own toggles
//! after that are left alone.

use std::sync::atomic::{AtomicBool, Ordering};

static PENDING: AtomicBool = AtomicBool::new(true);

/// The window was shown: its next field focus takes the default mode.
pub fn window_shown() {
    PENDING.store(true, Ordering::Relaxed);
}

/// A field got the focus.
pub fn field_focused() {
    if PENDING.swap(false, Ordering::Relaxed) {
        #[cfg(windows)]
        {
            let done = nsh_core::prelude::run_on_main_thread(win::apply_default_mode);
            nsh_core::prelude::spawn(async move {
                let _ = done.await;
            });
        }
    }
}

#[cfg(windows)]
mod win {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
    use windows_sys::Win32::UI::Input::Ime::{
        IME_CMODE_NATIVE, ImmGetContext, ImmGetConversionStatus, ImmReleaseContext,
        ImmSetConversionStatus, ImmSetOpenStatus,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyboardLayout;
    use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

    /// Simplified Chinese (PRC).
    const ZH_CN: usize = 0x0804;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    /// `Default Mode`: 0 (or absent) is 中, 1 is 英.
    fn chinese_by_default() -> bool {
        let key = wide(r"Software\Microsoft\InputMethod\Settings\CHS");
        let name = wide("Default Mode");
        let mut value = 0u32;
        let mut size = std::mem::size_of::<u32>() as u32;
        // SAFETY: a DWORD read into a buffer of its size.
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                (&mut value as *mut u32).cast(),
                &mut size,
            )
        };
        status != 0 || value == 0
    }

    pub fn apply_default_mode() {
        // SAFETY: plain calls on this thread's foreground window; the
        // context is released after use.
        unsafe {
            if (GetKeyboardLayout(0) as usize) & 0xffff != ZH_CN || !chinese_by_default() {
                return;
            }
            let hwnd = GetForegroundWindow();
            if hwnd.is_null() {
                return;
            }
            let himc = ImmGetContext(hwnd);
            if himc.is_null() {
                return;
            }
            let (mut conversion, mut sentence) = (0u32, 0u32);
            if ImmGetConversionStatus(himc, &mut conversion, &mut sentence) != 0 {
                ImmSetOpenStatus(himc, 1);
                ImmSetConversionStatus(himc, conversion | IME_CMODE_NATIVE, sentence);
            }
            ImmReleaseContext(hwnd, himc);
        }
    }
}
