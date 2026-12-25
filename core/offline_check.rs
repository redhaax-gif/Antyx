//! Test-only observer. No packets are sent and no domain names are resolved.
use std::{env, fs, io, path::Path};

fn check() -> io::Result<()> {
    let host = env::args_os().nth(1).ok_or(io::ErrorKind::InvalidInput)?;
    let private = fs::read_link("/proc/self/ns/net")?;
    if private.as_os_str() == host {
        return Err(io::Error::other("espace réseau partagé"));
    }
    let devices = fs::read_to_string("/proc/net/dev")?;
    let mut names = devices.lines().skip(2).map(|row| row.split(':').next().unwrap_or("").trim());
    if names.next() != Some("lo") || names.next().is_some() {
        return Err(io::Error::other("interface réseau inattendue"));
    }
    for file in ["/etc/resolv.conf", "/run/systemd/resolve", "/run/dbus/system_bus_socket"] {
        if Path::new(file).try_exists()? {
            return Err(io::Error::other("configuration ou service de l’hôte exposé"));
        }
    }
    if env::var_os("ANTYX_HOST_CANARY").is_some() {
        return Err(io::Error::other("variable témoin héritée"));
    }
    Ok(())
}

fn main() -> io::Result<()> {
    check()?;
    println!("offline-ok");
    Ok(())
}
