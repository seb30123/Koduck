//! SOCKS5 (RFC 1928, RFC 1929) et HTTP CONNECT, juste ce qu'il faut :
//! - côté serveur : lire la demande CONNECT du moteur (via silo-agent) ;
//! - côté client : enchaîner les sauts, chacun à travers le tunnel du précédent.

use anyhow::{anyhow, bail, Context, Result};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Destination demandée par le moteur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Domain(String, u16),
    Ip(IpAddr, u16),
}

impl Target {
    pub fn port(&self) -> u16 {
        match self {
            Target::Domain(_, p) | Target::Ip(_, p) => *p,
        }
    }
    pub fn host(&self) -> String {
        match self {
            Target::Domain(d, _) => d.clone(),
            Target::Ip(ip, _) => ip.to_string(),
        }
    }
    /// Adresse locale, privée ou spéciale : jamais joignable depuis un silo.
    pub fn is_forbidden(&self) -> bool {
        match self {
            Target::Ip(ip, _) => forbidden_ip(ip),
            Target::Domain(d, _) => {
                let d = d.trim_end_matches('.').to_ascii_lowercase();
                d == "localhost" || d.ends_with(".localhost") || d.ends_with(".local") || d.ends_with(".internal") || d.ends_with(".lan")
                    || d.parse::<IpAddr>().map(|ip| forbidden_ip(&ip)).unwrap_or(false)
            }
        }
    }
}

pub fn forbidden_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            v.is_loopback() || v.is_private() || v.is_link_local() || v.is_unspecified() || v.is_broadcast() || v.is_multicast()
                || v.octets()[0] == 100 && (v.octets()[1] & 0xc0) == 64 // 100.64/10
                || v.octets()[0] == 0
        }
        IpAddr::V6(v) => {
            v.is_loopback() || v.is_unspecified() || v.is_multicast()
                || (v.segments()[0] & 0xfe00) == 0xfc00 // ULA
                || (v.segments()[0] & 0xffc0) == 0xfe80 // lien local
                || v.to_ipv4_mapped().map(|m| forbidden_ip(&IpAddr::V4(m))).unwrap_or(false)
        }
    }
}

fn read_exact<S: Read>(s: &mut S, n: usize) -> Result<Vec<u8>> {
    let mut b = vec![0u8; n];
    s.read_exact(&mut b)?;
    Ok(b)
}

/// Côté serveur : négociation sans authentification, puis CONNECT. Ne répond pas encore
/// au client ; appeler `server_reply` après la tentative de connexion.
pub fn server_accept<S: Read + Write>(s: &mut S) -> Result<Target> {
    let head = read_exact(s, 2)?;
    if head[0] != 5 {
        bail!("pas du SOCKS5");
    }
    let methods = read_exact(s, head[1] as usize)?;
    if !methods.contains(&0) {
        s.write_all(&[5, 0xff])?;
        bail!("le client n'accepte pas « sans authentification »");
    }
    s.write_all(&[5, 0])?;
    let req = read_exact(s, 4)?;
    if req[0] != 5 {
        bail!("requête SOCKS5 invalide");
    }
    if req[1] != 1 {
        // Seul CONNECT est servi : pas de BIND, pas d'UDP ASSOCIATE (aucun UDP ne sort d'un silo).
        s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0])?;
        bail!("commande SOCKS {} refusée (CONNECT seulement)", req[1]);
    }
    let target = match req[3] {
        1 => {
            let a = read_exact(s, 4)?;
            let p = read_exact(s, 2)?;
            Target::Ip(IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3])), u16::from_be_bytes([p[0], p[1]]))
        }
        3 => {
            let l = read_exact(s, 1)?[0] as usize;
            let d = String::from_utf8(read_exact(s, l)?).map_err(|_| anyhow!("nom de domaine non UTF-8"))?;
            let p = read_exact(s, 2)?;
            Target::Domain(d, u16::from_be_bytes([p[0], p[1]]))
        }
        4 => {
            let a: [u8; 16] = read_exact(s, 16)?.try_into().unwrap();
            let p = read_exact(s, 2)?;
            Target::Ip(IpAddr::V6(Ipv6Addr::from(a)), u16::from_be_bytes([p[0], p[1]]))
        }
        t => bail!("type d'adresse SOCKS {t} inconnu"),
    };
    Ok(target)
}

/// Réponse au client : 0 = succès, 2 = interdit, 4 = injoignable, 5 = refusé.
pub fn server_reply<S: Write>(s: &mut S, code: u8) -> Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])?;
    Ok(())
}

fn encode_target(t: &Target) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    match t {
        Target::Ip(IpAddr::V4(a), p) => {
            v.push(1);
            v.extend_from_slice(&a.octets());
            v.extend_from_slice(&p.to_be_bytes());
        }
        Target::Ip(IpAddr::V6(a), p) => {
            v.push(4);
            v.extend_from_slice(&a.octets());
            v.extend_from_slice(&p.to_be_bytes());
        }
        Target::Domain(d, p) => {
            if d.len() > 255 {
                bail!("nom trop long");
            }
            v.push(3);
            v.push(d.len() as u8);
            v.extend_from_slice(d.as_bytes());
            v.extend_from_slice(&p.to_be_bytes());
        }
    }
    Ok(v)
}

/// Côté client : demande au proxy SOCKS5 (déjà joint par `s`) d'ouvrir `t`.
pub fn client_connect<S: Read + Write>(s: &mut S, t: &Target, auth: Option<(&str, &str)>) -> Result<()> {
    if auth.is_some() {
        s.write_all(&[5, 1, 2])?;
    } else {
        s.write_all(&[5, 1, 0])?;
    }
    let r = read_exact(s, 2)?;
    if r[0] != 5 {
        bail!("le saut ne parle pas SOCKS5");
    }
    match (r[1], auth) {
        (0, None) => {}
        (2, Some((u, p))) => {
            if u.len() > 255 || p.len() > 255 {
                bail!("identifiants SOCKS trop longs");
            }
            let mut m = vec![1, u.len() as u8];
            m.extend_from_slice(u.as_bytes());
            m.push(p.len() as u8);
            m.extend_from_slice(p.as_bytes());
            s.write_all(&m)?;
            let a = read_exact(s, 2)?;
            if a[1] != 0 {
                bail!("authentification SOCKS refusée par le saut");
            }
        }
        (0xff, _) => bail!("le saut refuse toutes les méthodes proposées"),
        (m, _) => bail!("méthode SOCKS {m} inattendue"),
    }
    let mut req = vec![5, 1, 0];
    req.extend(encode_target(t)?);
    s.write_all(&req)?;
    let h = read_exact(s, 4)?;
    if h[1] != 0 {
        bail!("le saut n'a pas pu joindre {}:{} (code SOCKS {})", t.host(), t.port(), h[1]);
    }
    let skip = match h[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => read_exact(s, 1)?[0] as usize + 2,
        _ => bail!("réponse SOCKS invalide"),
    };
    read_exact(s, skip)?;
    Ok(())
}

/// Côté client : HTTP CONNECT à travers `s`.
pub fn http_connect<S: Read + Write>(s: &mut S, t: &Target, auth: Option<(&str, &str)>) -> Result<()> {
    let host = match t {
        Target::Ip(IpAddr::V6(a), p) => format!("[{a}]:{p}"),
        _ => format!("{}:{}", t.host(), t.port()),
    };
    let mut req = format!("CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n");
    if let Some((u, p)) = auth {
        req.push_str(&format!("Proxy-Authorization: Basic {}\r\n", base64(format!("{u}:{p}").as_bytes())));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes())?;
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut byte).context("réponse CONNECT incomplète")?;
        buf.push(byte[0]);
        if buf.len() > 8192 {
            bail!("réponse CONNECT trop longue");
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let status = head.split_whitespace().nth(1).unwrap_or("");
    if status != "200" {
        bail!("le proxy HTTP a répondu {status} à CONNECT {host}");
    }
    Ok(())
}

pub fn base64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_targets() {
        for t in ["127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.1", "169.254.1.1", "100.64.0.1", "::1", "fd00::1", "fe80::1", "::ffff:192.168.0.1"] {
            assert!(Target::Ip(t.parse().unwrap(), 80).is_forbidden(), "{t}");
        }
        assert!(Target::Domain("localhost".into(), 80).is_forbidden());
        assert!(Target::Domain("printer.local".into(), 80).is_forbidden());
        assert!(!Target::Ip("1.1.1.1".parse().unwrap(), 443).is_forbidden());
        assert!(!Target::Domain("example.com".into(), 443).is_forbidden());
    }

    #[test]
    fn b64() {
        assert_eq!(base64(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64(b"a"), "YQ==");
    }
}
