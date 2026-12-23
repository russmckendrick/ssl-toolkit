//! Puts the icon into the Windows program

fn main() {
    let icon = "../../packaging/windows/app.rc";
    println!("cargo:rerun-if-changed={icon}");
    println!("cargo:rerun-if-changed=../../packaging/windows/AppIcon.ico");
    #[cfg(windows)]
    embed_resource::compile(icon, embed_resource::NONE)
        .manifest_optional()
        .expect("the icon could not be added");
}
