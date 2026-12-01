fn main() {
    // Static imports (version.dll, iphlpapi.dll, ...) load from System32 only, never from the exe's
    // folder: people run the downloaded exe elevated from Downloads, where a planted DLL would run as admin.
    // Must be set at link time: these load before main runs. 0x800 = LOAD_LIBRARY_SEARCH_SYSTEM32.
    match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
        Ok("msvc") => println!("cargo:rustc-link-arg=/DEPENDENTLOADFLAG:0x800"),
        // GNU ld: main.rs defines the load config; -u keeps --gc-sections from dropping its data
        // (otherwise the header points at nothing and Windows refuses to start the exe).
        Ok("gnu") => println!("cargo:rustc-link-arg=-Wl,-u,_load_config_used"),
        _ => {}
    }
}
