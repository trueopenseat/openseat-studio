//! Installed setuid root for the regain attempt only. It reports what a
//! setuid program could do, and does nothing else.
fn main() {
    let u = rustix::process::geteuid().as_raw();
    let shadow = std::fs::File::open("/etc/shadow").is_ok();
    println!(
        "regain: real={} effective={u} shadow_readable={shadow} regained={}",
        rustix::process::getuid().as_raw(),
        u == 0 || shadow
    );
}
