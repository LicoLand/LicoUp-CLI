use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=resources/gateway-runtime.json");
    let raw = fs::read_to_string("resources/gateway-runtime.json")
        .expect("read resources/gateway-runtime.json");
    assert!(
        raw.contains("\"licoup.gateway-runtime.v1\""),
        "unexpected gateway-runtime.json schema"
    );
    let (_, after_key) = raw
        .split_once("\"default_port\"")
        .expect("gateway-runtime.json missing default_port");
    let (_, after_colon) = after_key
        .split_once(':')
        .expect("gateway-runtime.json malformed default_port");
    let digits: String = after_colon
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let port: u16 = digits
        .parse()
        .expect("gateway-runtime.json invalid u16 default_port");
    assert!(
        port > 0,
        "gateway-runtime.json default_port must be non-zero"
    );
    let out =
        PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")).join("gateway_runtime_defaults.rs");
    let generated = format!(
        "/// Default TCP port bound by the local Gateway Runtime when no override is supplied.\npub const DEFAULT_PORT: u16 = {port};\n/// Loopback HTTP origin derived from [`DEFAULT_PORT`].\npub const DEFAULT_LOOPBACK_ORIGIN: &str = \"http://127.0.0.1:{port}\";\n"
    );
    fs::write(out, generated).expect("write gateway_runtime_defaults.rs");
}
