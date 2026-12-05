#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = vault_core::importers::import_bitwarden_json(text);
        let _ = vault_core::importers::import_keepass_csv(text);
        let _ = vault_core::importers::import_1password_csv(text);
        let _ = vault_core::parse_otpauth_uri(text);
    }
});
