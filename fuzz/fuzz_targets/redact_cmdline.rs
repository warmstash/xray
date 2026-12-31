#![no_main]

use libfuzzer_sys::fuzz_target;
use xray_sampler::redactor::{
    extract_action_slug, extract_action_slug_and_ref, is_shell_run_wrapper,
    is_xray_action_cmdline, looks_like_secret_name, redact_cmdline_bytes,
};

fuzz_target!(|data: &[u8]| {
    if let Some(redacted) = redact_cmdline_bytes(data) {
        assert!(!redacted.contains("://"));
        assert!(!redacted.contains('\0'));
        assert!(!redacted.contains('\n'));
        assert!(!redacted.contains('\r'));
        assert!(redacted.bytes().all(|b| b >= 0x20 && b != 0x7f));
    }

    let _ = extract_action_slug(data);
    let _ = extract_action_slug_and_ref(data);
    let _ = is_xray_action_cmdline(data);
    let _ = is_shell_run_wrapper("bash", data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = looks_like_secret_name(s);
    }
});
