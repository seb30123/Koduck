//! Vérification de la sortie d'une chaîne : quelle IP voit un site ?
//! La requête passe par la même chaîne que le silo, en HTTPS (le dernier saut ne peut pas
//! la falsifier sans certificat valide). Les IP déjà vues sont gardées sous forme de HMAC.

use super::socks::Target;
use super::open_tunnel;
use crate::types::RoutePlan;
use anyhow::{anyhow, bail, Context, Result};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;

/// Services interrogés, dans l'ordre. check.torproject.org répond aussi aux sorties Tor, que
/// beaucoup d'autres services refusent (constaté le 17/12/2026 : api.ipify.org et icanhazip.com
/// injoignables par Tor, « tried … at 3 different places. Giving up »).
const SERVICES: &[(&str, &str)] = &[("check.torproject.org", "/api/ip"), ("api.ipify.org", "/"), ("icanhazip.com", "/")];

/// Extrait l'IP d'une réponse texte (« 1.2.3.4 ») ou JSON (« {"IsTor":true,"IP":"1.2.3.4"} »).
fn parse_ip(body: &str) -> Option<String> {
    let t = body.trim();
    if t.parse::<std::net::IpAddr>().is_ok() {
        return Some(t.to_string());
    }
    let v: serde_json::Value = serde_json::from_str(t).ok()?;
    let ip = v.get("IP").or_else(|| v.get("ip"))?.as_str()?;
    ip.parse::<std::net::IpAddr>().ok().map(|_| ip.to_string())
}

#[allow(deprecated)] // ring sans post-quantique : suffisant pour lire une IP publique
fn tls_config() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("versions TLS")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// IP de sortie vue par un service public, à travers la chaîne.
pub fn exit_ip(plan: &RoutePlan, allow_direct: bool) -> Result<String> {
    let mut errors = Vec::new();
    // Deux tours sur les deux services : un circuit Tor neuf échoue parfois au premier essai.
    for round in 0..2 {
        for (host, path) in SERVICES {
            match fetch(plan, allow_direct, host, path) {
                Ok(body) => match parse_ip(&body) {
                    Some(ip) => return Ok(ip),
                    None => errors.push(format!("{host} : réponse inattendue")),
                },
                Err(e) => errors.push(format!("{host} : {e:#}")),
            }
        }
        if round == 0 {
            std::thread::sleep(std::time::Duration::from_secs(3));
        }
    }
    Err(anyhow!("{}", errors.join(" | ")))
}

fn fetch(plan: &RoutePlan, allow_direct: bool, host: &str, path: &str) -> Result<String> {
    let mut tcp = open_tunnel(plan, &Target::Domain(host.into(), 443), allow_direct)?;
    tcp.set_read_timeout(Some(super::CONNECT_TIMEOUT))?;
    let name = rustls::pki_types::ServerName::try_from(host.to_string())?;
    let mut conn = rustls::ClientConnection::new(tls_config(), name)?;
    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
    // En-têtes neutres : cette requête ne vient pas du moteur et ne doit pas l'imiter.
    write!(tls, "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8.11.1\r\nAccept: */*\r\nConnection: close\r\n\r\n")?;
    let mut resp = Vec::new();
    let _ = tls.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp);
    let (head, body) = text.split_once("\r\n\r\n").ok_or_else(|| anyhow!("réponse HTTP incomplète de {host}"))?;
    if !head.starts_with("HTTP/1.1 200") {
        bail!("{host} a répondu {}", head.lines().next().unwrap_or(""));
    }
    let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") { dechunk(body) } else { body.to_string() };
    Ok(body)
}

fn dechunk(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some((size, after)) = rest.split_once("\r\n") {
        let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
        if n == 0 || after.len() < n {
            break;
        }
        out.push_str(&after[..n]);
        rest = after[n..].trim_start_matches("\r\n");
    }
    out
}

/// Registre des sorties déjà utilisées (HMAC de l'IP → dernière utilisation, en secondes).
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ExitLedger {
    pub seen: BTreeMap<String, u64>,
}

impl ExitLedger {
    pub fn load(path: &Path) -> ExitLedger {
        std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        crate::paths::write_private(path, serde_json::to_string(self)?.as_bytes())
    }
    pub fn tag(key: &[u8], ip: &str) -> String {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("clé HMAC");
        m.update(ip.as_bytes());
        m.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }
    /// Vrai si l'IP a servi à un AUTRE silo dans la fenêtre donnée.
    pub fn reused(&self, key: &[u8], ip: &str, now: u64, hours: u32) -> bool {
        self.seen.get(&Self::tag(key, ip)).map(|t| now.saturating_sub(*t) < hours as u64 * 3600).unwrap_or(false)
    }
    pub fn record(&mut self, key: &[u8], ip: &str, now: u64) {
        self.seen.insert(Self::tag(key, ip), now);
        self.seen.retain(|_, t| now.saturating_sub(*t) < 7 * 24 * 3600);
    }
}

pub fn ledger_key(dir: &Path) -> Result<Vec<u8>> {
    crate::paths::secret(&dir.join("exits.key"), 32).context("clé du registre des sorties")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_window() {
        let mut l = ExitLedger::default();
        let k = b"k".to_vec();
        l.record(&k, "1.2.3.4", 1000);
        assert!(l.reused(&k, "1.2.3.4", 1000 + 3600, 24));
        assert!(!l.reused(&k, "1.2.3.4", 1000 + 25 * 3600, 24));
        assert!(!l.reused(&k, "5.6.7.8", 1000, 24));
        assert!(!l.seen.keys().any(|k| k.contains("1.2.3.4")));
    }

    #[test]
    fn parses_ip_answers() {
        assert_eq!(parse_ip("1.2.3.4\n").as_deref(), Some("1.2.3.4"));
        assert_eq!(parse_ip(r#"{"IsTor":true,"IP":"192.42.116.115"}"#).as_deref(), Some("192.42.116.115"));
        assert_eq!(parse_ip("<html>"), None);
    }

    #[test]
    fn dechunks() {
        assert_eq!(dechunk("7\r\n1.2.3.4\r\n0\r\n\r\n"), "1.2.3.4");
    }
}
