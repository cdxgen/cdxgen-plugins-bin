#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| romi_fuzz::family(romi::uefi::volume::register, data));
