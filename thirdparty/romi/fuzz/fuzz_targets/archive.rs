#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| romi_fuzz::family(romi::linux::archive::register, data));
