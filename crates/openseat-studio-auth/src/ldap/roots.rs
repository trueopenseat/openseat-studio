//! Which certificates a directory may show: those of the authorities of a
//! file, or of the host.

use super::directory::bad_value;
use openseat_studio_types::error::{Error, ErrorCode, Result};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::{ClientConfig, RootCertStore};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Where systems keep all authorities in one file. The first one counts.
const FILES: [&str; 4] = [
    // Debian and Ubuntu
    "/etc/ssl/certs/ca-certificates.crt",
    // Fedora and Red Hat
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    // SUSE
    "/etc/ssl/ca-bundle.pem",
    // Alpine
    "/etc/ssl/cert.pem",
];
/// Where they keep them one by one.
const DIRECTORIES: [&str; 2] = ["/etc/ssl/certs", "/etc/pki/tls/certs"];

/// Trusts the authorities of this file and no others.
pub(super) fn of_file(file: &Path) -> Result<Arc<ClientConfig>> {
    const KEY: &str = "auth.ldap.ca_cert";
    let mut roots = RootCertStore::empty();
    let certificates = CertificateDer::pem_file_iter(file)
        .map_err(|_| bad_value(KEY, "names a file that cannot be read"))?;
    for certificate in certificates {
        let certificate = certificate.map_err(|_| bad_value(KEY, "names a file that is no PEM"))?;
        roots
            .add(certificate)
            .map_err(|_| bad_value(KEY, "names a file with a certificate that cannot be used"))?;
    }
    if roots.is_empty() {
        return Err(bad_value(KEY, "names a file without a PEM certificate"));
    }
    trust(roots)
}

/// Trusts the authorities of the host. The library would trust none of them
/// as soon as one cannot be read, and would not say so.
pub(super) fn of_host() -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    for file in files() {
        if let Err(why) = add(&mut roots, &file) {
            tracing::warn!(
                file = %file.display(),
                why,
                "an authority of the host does not count for the directory"
            );
        }
    }
    if roots.is_empty() {
        tracing::warn!("this host has no authorities, so no certificate of a directory is trusted");
    }
    trust(roots)
}

/// The files of the host, or those that the variables of OpenSSL name.
fn files() -> Vec<PathBuf> {
    let named = |name| std::env::var_os(name).filter(|value| !value.is_empty());
    let mut files: Vec<PathBuf> = named("SSL_CERT_FILE")
        .map(PathBuf::from)
        .into_iter()
        .collect();
    let mut directories: Vec<PathBuf> = named("SSL_CERT_DIR")
        .iter()
        .flat_map(std::env::split_paths)
        .collect();
    if files.is_empty() && directories.is_empty() {
        let usual = FILES.iter().map(PathBuf::from);
        files.extend(usual.filter(|file| file.is_file()).take(1));
        directories.extend(DIRECTORIES.map(PathBuf::from));
    }
    let entries = directories.iter().filter_map(|d| std::fs::read_dir(d).ok());
    let entries = entries.flatten().flatten().map(|entry| entry.path());
    files.extend(entries.filter(|path| path.is_file()));
    // Most names of such a directory lead to the same few files.
    for file in &mut files {
        if let Ok(real) = file.canonicalize() {
            *file = real;
        }
    }
    files.sort_unstable();
    files.dedup();
    files
}

/// Adds what is good in a file. The error is the first thing that is not.
fn add(roots: &mut RootCertStore, file: &Path) -> std::result::Result<(), String> {
    let mut result = Ok(());
    let certificates = CertificateDer::pem_file_iter(file).map_err(|error| error.to_string())?;
    for certificate in certificates {
        let added = certificate
            .map_err(|error| error.to_string())
            .and_then(|certificate| roots.add(certificate).map_err(|error| error.to_string()));
        result = result.and(added);
    }
    result
}

// Deprecated for its lack of post-quantum key exchange. The stack names this
// provider.
#[allow(deprecated)]
fn trust(roots: RootCertStore) -> Result<Arc<ClientConfig>> {
    let ring = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(ring)
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::of(ErrorCode::InternalUnexpected))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}
