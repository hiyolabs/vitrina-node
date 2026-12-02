//! TLS-идентичность узла: самоподписанный сертификат создаётся при первом запуске и хранится в каталоге данных.
//! Клиенты запоминают его SHA-256 при сопряжении, поэтому перевыпуск сертификата требует повторного сопряжения.

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
#[cfg(any(feature = "server", test))]
use std::path::Path;
use std::sync::Arc;

#[cfg(any(feature = "server", test))]
const CERT: &str = "node-cert.der";
#[cfg(any(feature = "server", test))]
const KEY: &str = "node-key.der";

pub struct Identity {
    pub cert: CertificateDer<'static>,
    pub key: PrivatePkcs8KeyDer<'static>,
    pub fingerprint: String,
}

impl Identity {
    #[cfg(any(feature = "server", test))]
    pub fn generate() -> Result<Self, String> {
        let made = rcgen::generate_simple_self_signed(vec![vitrina_link::CERT_NAME.to_owned()])
            .map_err(|e| format!("сертификат: {e}"))?;
        let cert = made.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
        Ok(Self {
            fingerprint: vitrina_link::fingerprint(cert.as_ref()),
            cert,
            key,
        })
    }

    #[cfg(any(feature = "server", test))]
    pub fn load_or_create(dir: &Path) -> Result<Self, String> {
        if let (Ok(cert), Ok(key)) = (std::fs::read(dir.join(CERT)), std::fs::read(dir.join(KEY))) {
            let cert = CertificateDer::from(cert);
            return Ok(Self {
                fingerprint: vitrina_link::fingerprint(cert.as_ref()),
                cert,
                key: PrivatePkcs8KeyDer::from(key),
            });
        }
        let id = Self::generate()?;
        write_private(&dir.join(KEY), id.key.secret_pkcs8_der())
            .map_err(|e| format!("ключ узла: {e}"))?;
        std::fs::write(dir.join(CERT), id.cert.as_ref())
            .map_err(|e| format!("сертификат узла: {e}"))?;
        Ok(id)
    }

    pub fn server_config(&self) -> Result<Arc<rustls::ServerConfig>, String> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(
                vec![self.cert.clone()],
                PrivateKeyDer::Pkcs8(self.key.clone_key()),
            )
            .map_err(|e| format!("TLS: {e}"))?;
        Ok(Arc::new(config))
    }
}

#[cfg(any(feature = "server", test))]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_survives_restart() {
        let dir = std::env::temp_dir().join(format!("vitrina-node-cert-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let first = Identity::load_or_create(&dir).unwrap();
        let again = Identity::load_or_create(&dir).unwrap();
        assert_eq!(first.fingerprint, again.fingerprint);
        assert_eq!(first.fingerprint.len(), 64);
        assert!(again.server_config().is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(dir.join(KEY)).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
