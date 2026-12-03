//! The HTTPS trust every Casper client shares.
//!
//! A server's certificate is accepted when it chains to one of:
//! - the roots bundled in the binary (Mozilla's list, through `webpki-roots`);
//! - the system's certificate store (on Linux the bundle and folder the
//!   distribution keeps, e.g. `/etc/ssl/certs`), so a company or local CA
//!   the machine trusts is trusted here too;
//! - the files named by `SSL_CERT_FILE` and `SSL_CERT_DIR`, when set;
//! - `ca_bundle` in the configuration (a PEM file, set once at start with
//!   [`set_ca_bundle`]), and a custom provider's own `ca_bundle`
//!   ([`builder_with`]).
//!
//! Everything here adds trust. Certificate checks are never turned off:
//! there is no switch for that, and a bundle that cannot be read only means
//! its certificates are missing (the other roots still apply; `casper
//! doctor` says what went wrong).
//!
//! Use [`builder`] (or [`builder_with`]) wherever a `reqwest::Client` is
//! built, instead of `reqwest::Client::builder()`. A client built any other
//! way needs [`crypto_provider`] called first: reqwest is built without a
//! TLS provider of its own, so the post-quantum one is the only one there is.

#![forbid(unsafe_code)]

use rustls_pki_types::CertificateDer;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

/// The variables `SSL_CERT_FILE` / `SSL_CERT_DIR` (the conventional ones,
/// read by OpenSSL and most tools).
pub const ENV_CERT_FILE: &str = "SSL_CERT_FILE";
pub const ENV_CERT_DIR: &str = "SSL_CERT_DIR";

/// Certificates from one place, checked to be usable as roots.
#[derive(Clone, Default)]
struct Loaded {
    certs: Vec<CertificateDer<'static>>,
    /// What could not be read or used, in a few words each.
    problems: Vec<String>,
}

/// Where the roots came from, for `casper doctor`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Roots bundled in the binary.
    pub bundled: usize,
    /// Roots from the system's store.
    pub system: usize,
    /// `SSL_CERT_FILE` / `SSL_CERT_DIR` as set, and the roots read from them.
    pub env: Vec<(String, usize)>,
    /// The configured `ca_bundle` and the roots read from it.
    pub ca_bundle: Option<(PathBuf, usize)>,
    /// What could not be read (a missing bundle, a broken certificate).
    pub problems: Vec<String>,
}

impl Report {
    /// One line per source, for `casper doctor`.
    pub fn lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "bundled roots ({}) + system store ({} certificates)",
            self.bundled, self.system
        )];
        for (what, n) in &self.env {
            lines.push(format!("{what} ({n} certificates)"));
        }
        match &self.ca_bundle {
            Some((path, n)) => {
                lines.push(format!("ca_bundle {} ({n} certificates)", path.display()))
            }
            None => lines.push("ca_bundle: not set".into()),
        }
        lines
    }
}

/// The `ca_bundle` in force (set once at start from the configuration).
static CONFIGURED: RwLock<Option<PathBuf>> = RwLock::new(None);

/// Trust the certificates in the PEM file at `path` (besides the bundled
/// and system roots) in every client built from now on; `None` trusts no
/// extra file. Clients built before keep what they had.
pub fn set_ca_bundle(path: Option<PathBuf>) {
    *CONFIGURED.write().unwrap_or_else(|e| e.into_inner()) = path;
}

/// The configured `ca_bundle`, if any.
pub fn ca_bundle() -> Option<PathBuf> {
    CONFIGURED.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// The TLS implementation every client uses: AWS-LC, offering the
/// `X25519MLKEM768` post-quantum hybrid key exchange first (servers without
/// it fall back to X25519, P-256 or P-384). The first call installs it as
/// the process default, which reqwest and the websocket client both use.
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    if let Some(provider) = rustls::crypto::CryptoProvider::get_default() {
        return provider.clone();
    }
    // Losing a race to another thread installing the same provider is fine.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    rustls::crypto::CryptoProvider::get_default()
        .expect("a crypto provider was just installed")
        .clone()
}

/// The TLS key exchange groups offered, most preferred first (for
/// `casper doctor`).
pub fn key_exchange_groups() -> Vec<String> {
    crypto_provider()
        .kx_groups
        .iter()
        .map(|group| format!("{:?}", group.name()))
        .collect()
}

/// A client builder trusting the bundled roots, the system store,
/// `SSL_CERT_FILE` / `SSL_CERT_DIR` and the configured `ca_bundle`.
pub fn builder() -> reqwest::ClientBuilder {
    builder_with(None)
}

/// [`builder`], also trusting the PEM file at `extra` (a custom provider's
/// own `ca_bundle`).
pub fn builder_with(extra: Option<&Path>) -> reqwest::ClientBuilder {
    crypto_provider();
    // The bundled roots stay on (reqwest's default with webpki roots).
    let mut builder = reqwest::Client::builder();
    for der in added_roots(extra) {
        if let Ok(cert) = reqwest::Certificate::from_der(der.as_ref()) {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder
}

/// The same trust for a TLS connection made without reqwest (websockets):
/// the bundled roots and every root [`builder`] adds.
pub fn root_store() -> rustls::RootCertStore {
    crypto_provider();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // Each was checked to be a usable root when it was read.
    roots.add_parsable_certificates(added_roots(None));
    roots
}

/// The roots trusted besides the bundled ones: the system store, the
/// `SSL_CERT_*` files, the configured `ca_bundle` and `extra`.
fn added_roots(extra: Option<&Path>) -> Vec<CertificateDer<'static>> {
    let system = system();
    let env = system.env.iter().map(|(_, loaded)| loaded);
    let mut out: Vec<CertificateDer<'static>> = std::iter::once(&system.platform)
        .chain(env)
        .flat_map(|loaded| loaded.certs.iter().cloned())
        .collect();
    let configured = ca_bundle();
    for path in configured.iter().map(PathBuf::as_path).chain(extra) {
        let loaded = bundle(path);
        if !loaded.problems.is_empty() {
            warn_once(path, &loaded.problems);
        }
        out.extend(loaded.certs.iter().cloned());
    }
    out
}

/// A client from [`builder`] with reqwest's defaults otherwise.
pub fn client() -> reqwest::Client {
    builder().build().unwrap_or_default()
}

/// How many usable certificates the PEM file at `path` holds, or why it
/// cannot be used (for checking a `ca_bundle` before saving it).
pub fn check_bundle(path: &Path) -> Result<usize, String> {
    let loaded = load_file(path);
    match (loaded.certs.len(), loaded.problems.first()) {
        (0, Some(problem)) => Err(problem.clone()),
        (0, None) => Err(format!("{}: no certificates in it", path.display())),
        (n, _) => Ok(n),
    }
}

/// Where the roots come from right now.
pub fn report() -> Report {
    let system = system();
    let mut problems = system.platform.problems.clone();
    let env = system
        .env
        .iter()
        .map(|(what, loaded)| {
            problems.extend(loaded.problems.iter().cloned());
            (what.clone(), loaded.certs.len())
        })
        .collect();
    let ca_bundle = ca_bundle().map(|path| {
        let loaded = bundle(&path);
        problems.extend(loaded.problems.iter().cloned());
        (path, loaded.certs.len())
    });
    Report {
        bundled: webpki_count(),
        system: system.platform.certs.len(),
        env,
        ca_bundle,
        problems,
    }
}

/// How many roots are bundled in the binary (Mozilla's list, which
/// reqwest's webpki roots build in).
fn webpki_count() -> usize {
    webpki_roots::TLS_SERVER_ROOTS.len()
}

/// The system's store and the `SSL_CERT_*` files.
struct System {
    platform: Loaded,
    env: Vec<(String, Loaded)>,
}

/// The system store and the `SSL_CERT_*` files, read once per process.
fn system() -> &'static System {
    static SYSTEM: OnceLock<System> = OnceLock::new();
    SYSTEM.get_or_init(|| System {
        platform: platform_store(),
        env: env_sources(),
    })
}

/// Whether `SSL_CERT_FILE` or `SSL_CERT_DIR` is set.
fn env_set() -> bool {
    [ENV_CERT_FILE, ENV_CERT_DIR]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|v| !v.is_empty()))
}

/// The system's own store. With `SSL_CERT_*` set the platform crate reads
/// those instead, so on Linux the distribution's bundle is read here
/// directly (those files are added on top, see [`env_sources`]).
fn platform_store() -> Loaded {
    let mut out = Loaded::default();
    if !env_set() {
        // A distribution's folder holds the odd unreadable entry: not
        // worth a doctor line.
        out.absorb(rustls_native_certs::load_native_certs(), false);
        return out;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    if let Some(file) = DISTRIBUTION_BUNDLES
        .iter()
        .map(Path::new)
        .find(|p| p.is_file())
    {
        out.absorb(
            rustls_native_certs::load_certs_from_paths(Some(file), None),
            false,
        );
    }
    out
}

/// Where Linux distributions keep the system's bundle (the first one found
/// is read).
#[cfg(all(unix, not(target_os = "macos")))]
const DISTRIBUTION_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// `SSL_CERT_FILE` and each folder of `SSL_CERT_DIR`, as set.
fn env_sources() -> Vec<(String, Loaded)> {
    let mut out = Vec::new();
    if let Some(file) = std::env::var_os(ENV_CERT_FILE).filter(|v| !v.is_empty()) {
        let path = PathBuf::from(file);
        out.push((
            format!("{ENV_CERT_FILE} {}", path.display()),
            load_file(&path),
        ));
    }
    if let Some(dirs) = std::env::var_os(ENV_CERT_DIR).filter(|v| !v.is_empty()) {
        for dir in std::env::split_paths(&dirs) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let mut loaded = Loaded::default();
            loaded.absorb(
                rustls_native_certs::load_certs_from_paths(None, Some(&dir)),
                true,
            );
            out.push((format!("{ENV_CERT_DIR} {}", dir.display()), loaded));
        }
    }
    out
}

/// A `ca_bundle` file, read once per process and path.
fn bundle(path: &Path) -> Loaded {
    static BUNDLES: OnceLock<Mutex<HashMap<PathBuf, Arc<Loaded>>>> = OnceLock::new();
    let bundles = BUNDLES.get_or_init(Default::default);
    let mut bundles = bundles.lock().unwrap_or_else(|e| e.into_inner());
    bundles
        .entry(path.to_path_buf())
        .or_insert_with(|| Arc::new(load_file(path)))
        .as_ref()
        .clone()
}

/// The certificates of one PEM file.
fn load_file(path: &Path) -> Loaded {
    let mut out = Loaded::default();
    if !path.is_file() {
        out.problems.push(format!(
            "{}: {}",
            path.display(),
            if path.exists() {
                "not a file"
            } else {
                "no such file"
            }
        ));
        return out;
    }
    out.absorb(
        rustls_native_certs::load_certs_from_paths(Some(path), None),
        true,
    );
    if out.certs.is_empty() && out.problems.is_empty() {
        out.problems
            .push(format!("{}: no certificates in it", path.display()));
    }
    out
}

impl Loaded {
    /// Keep the certificates rustls accepts as roots (a client with one it
    /// refuses would not build); note the errors when `report` is set.
    fn absorb(&mut self, result: rustls_native_certs::CertificateResult, report: bool) {
        if report {
            self.problems
                .extend(result.errors.iter().map(|e| e.to_string()));
        }
        for der in result.certs {
            if usable(&der) {
                self.certs.push(der);
            } else if report {
                self.problems
                    .push("a certificate that cannot be a root was skipped".into());
            }
        }
    }
}

/// Whether rustls takes `der` as a trust anchor.
fn usable(der: &CertificateDer<'_>) -> bool {
    let mut store = rustls::RootCertStore::empty();
    store.add(der.clone().into_owned()).is_ok()
}

/// Say once per path that a bundle could not be read.
fn warn_once(path: &Path, problems: &[String]) {
    static WARNED: OnceLock<Mutex<std::collections::HashSet<PathBuf>>> = OnceLock::new();
    let warned = WARNED.get_or_init(Default::default);
    if warned
        .lock()
        .map(|mut w| w.insert(path.to_path_buf()))
        .unwrap_or(false)
    {
        tracing::warn!(
            "ca_bundle {}: {} (the bundled and system roots still apply)",
            path.display(),
            problems.join("; ")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_report_names_every_source() {
        let report = Report {
            bundled: 150,
            system: 140,
            env: vec![("SSL_CERT_FILE /x.pem".into(), 2)],
            ca_bundle: Some((PathBuf::from("/etc/corp.pem"), 1)),
            problems: vec![],
        };
        let lines = report.lines().join("\n");
        assert!(lines.contains("bundled roots (150)"), "{lines}");
        assert!(lines.contains("system store (140"), "{lines}");
        assert!(lines.contains("SSL_CERT_FILE /x.pem (2"), "{lines}");
        assert!(lines.contains("ca_bundle /etc/corp.pem (1"), "{lines}");
    }
}
