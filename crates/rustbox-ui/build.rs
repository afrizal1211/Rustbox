fn main() {
    println!("cargo:rerun-if-changed=../../packaging/rustbox.ico");

    #[cfg(windows)]
    {
        let mut resource = winresource::WindowsResource::new();
        resource.set_icon("../../packaging/rustbox.ico");
        resource.set("ProductName", "RustBox");
        resource.set("FileDescription", "MikroTik Winbox-style client");
        resource.compile().expect("compile Windows resources");
    }
}
