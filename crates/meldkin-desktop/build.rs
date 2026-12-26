fn main() {
    println!("cargo:rerun-if-changed=assets/meldkin.ico");

    #[cfg(windows)]
    {
        if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
            let mut res = winresource::WindowsResource::new();
            res.set_icon("assets/meldkin.ico");
            if let Err(err) = res.compile() {
                panic!("failed to embed Windows icon resource: {err}");
            }
        }
    }
}
