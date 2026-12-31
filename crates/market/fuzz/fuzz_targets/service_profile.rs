#![no_main]

use libfuzzer_sys::fuzz_target;
use satbraid_market::service::ServiceProfile;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(profile) = ServiceProfile::from_description(text) {
            let encoded = profile.to_description().expect("parsed profile can be encoded");
            assert_eq!(ServiceProfile::from_description(&encoded).unwrap(), profile);
        }
    }
});
