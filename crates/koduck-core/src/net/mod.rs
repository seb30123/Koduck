//! Réseau : plan de route d'un silo, tunnels à travers la chaîne, relais par silo,
//! vérification de la sortie.
//!
//! Un silo n'a AUCUNE interface réseau (VM sans carte, bac à sable avec `--unshare-net`).
//! Son seul chemin vers l'extérieur est un flux SOCKS5 transporté par vsock (VM) ou par
//! socket Unix (ns) jusqu'au relais du silo, sur l'hôte, qui l'envoie dans la chaîne.
//! Pas de DNS dans le silo, pas d'UDP, pas de route directe sauf en profil standard.

pub mod exit;
pub mod relay;
pub mod socks;

use crate::config::{parse_kind, Config};
use crate::types::{Hop, HopKind, RoutePlan};
use anyhow::{anyhow, bail, Context, Result};
use rand::Rng;
use socks::Target;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Réponse d'un saut à CONNECT : Tor peut devoir construire un circuit (jusqu'à une minute
/// juste après son démarrage).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

/// Construit le plan de route d'un silo à partir de la chaîne demandée.
pub fn plan(cfg: &Config, chain: Option<&str>, silo_id: &str, session: Option<&str>, rng: &mut impl Rng) -> Result<RoutePlan> {
    let name = chain
        .map(|s| s.to_string())
        .or_else(|| cfg.network.default_chain.clone())
        .ok_or_else(|| anyhow!("aucune chaîne demandée et aucune chaîne par défaut"))?;
    let ch = cfg.network.chains.iter().find(|c| c.name == name).ok_or_else(|| anyhow!("chaîne inconnue : {name}"))?;
    let session: String = match session {
        Some(s) => s.to_string(),
        None => (0..12).map(|_| format!("{:x}", rng.gen_range(0..16u8))).collect(),
    };
    let mut hops = Vec::new();
    for op_name in &ch.hops {
        let op = cfg.network.operators.iter().find(|o| &o.name == op_name).unwrap();
        let kind = parse_kind(&op.kind)?;
        let (address, username, password) = match kind {
            HopKind::Tor => {
                // Isolation de flux Tor (IsolateSOCKSAuth, actif par défaut) : un couple
                // identifiant/mot de passe par silo = des circuits propres au silo.
                let addr = op.url.trim_start_matches("socks5h://").trim_start_matches("socks5://").to_string();
                (addr, Some(format!("koduck-{silo_id}")), Some(session.clone()))
            }
            // {session8} : 8 caractères (IPRoyal exige exactement 8 alphanumériques).
            HopKind::Socks5 | HopKind::Http => {
                let s8: String = session.chars().filter(|c| c.is_ascii_alphanumeric()).take(8).collect();
                parse_url(&op.url.replace("{session8}", &s8).replace("{session}", &session))?
            }
        };
        hops.push(Hop { operator: op.name.clone(), kind, address, username, password });
    }
    // Indépendance : chaque paire d'opérateurs doit être déclarée (dans un sens ou l'autre).
    let mut independent = true;
    for (i, a) in ch.hops.iter().enumerate() {
        for b in ch.hops.iter().skip(i + 1) {
            if a == b {
                independent = false;
                continue;
            }
            let oa = cfg.network.operators.iter().find(|o| &o.name == a).unwrap();
            let ob = cfg.network.operators.iter().find(|o| &o.name == b).unwrap();
            if !oa.independent_of.contains(b) && !ob.independent_of.contains(a) {
                independent = false;
            }
        }
    }
    let exit_type = ch
        .hops
        .last()
        .and_then(|n| cfg.network.operators.iter().find(|o| &o.name == n))
        .map(|o| o.exit_type.clone())
        .unwrap_or_else(|| "direct".into());
    Ok(RoutePlan { chain: name, hops, session, independent_operators: independent && ch.hops.len() >= 2, exit_type })
}

/// "socks5h://user:pass@hote:port" → ("hote:port", user, pass)
pub fn parse_url(url: &str) -> Result<(String, Option<String>, Option<String>)> {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let rest = rest.trim_end_matches('/');
    let (cred, addr) = match rest.rsplit_once('@') {
        Some((c, a)) => (Some(c), a),
        None => (None, rest),
    };
    if !addr.contains(':') {
        bail!("adresse sans port dans {url}");
    }
    let (u, p) = match cred {
        Some(c) => match c.split_once(':') {
            Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
            None => (Some(c.to_string()), Some(String::new())),
        },
        None => (None, None),
    };
    Ok((addr.to_string(), u, p))
}

fn hop_target(addr: &str) -> Result<Target> {
    let (h, p) = addr.rsplit_once(':').ok_or_else(|| anyhow!("adresse invalide {addr}"))?;
    let port: u16 = p.parse().context("port invalide")?;
    let h = h.trim_start_matches('[').trim_end_matches(']');
    Ok(match h.parse() {
        Ok(ip) => Target::Ip(ip, port),
        Err(_) => Target::Domain(h.to_string(), port),
    })
}

/// Ouvre un tunnel TCP vers `t` à travers toute la chaîne. Chaque saut est joint
/// à travers le tunnel du précédent : seul le premier saut voit l'IP de l'hôte.
pub fn open_tunnel(plan: &RoutePlan, t: &Target, allow_direct: bool) -> Result<TcpStream> {
    if plan.hops.is_empty() {
        if !allow_direct {
            bail!("connexion directe interdite par le profil");
        }
        let addr = (t.host().as_str(), t.port())
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| anyhow!("{} introuvable", t.host()))?;
        if socks::forbidden_ip(&addr.ip()) {
            bail!("destination locale refusée");
        }
        let s = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
        return Ok(s);
    }
    let first = &plan.hops[0];
    let addr = first
        .address
        .to_socket_addrs()
        .with_context(|| format!("premier saut {} injoignable", first.operator))?
        .next()
        .ok_or_else(|| anyhow!("premier saut {} sans adresse", first.operator))?;
    let mut s = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).with_context(|| format!("premier saut {} ({})", first.operator, first.address))?;
    s.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    s.set_write_timeout(Some(CONNECT_TIMEOUT))?;
    for (i, hop) in plan.hops.iter().enumerate() {
        let next = if i + 1 < plan.hops.len() { hop_target(&plan.hops[i + 1].address)? } else { t.clone() };
        let auth = match (&hop.username, &hop.password) {
            (Some(u), Some(p)) => Some((u.as_str(), p.as_str())),
            _ => None,
        };
        match hop.kind {
            HopKind::Tor | HopKind::Socks5 => socks::client_connect(&mut s, &next, auth),
            HopKind::Http => socks::http_connect(&mut s, &next, auth),
        }
        .with_context(|| format!("saut {} ({})", i + 1, hop.operator))?;
    }
    s.set_read_timeout(None)?;
    s.set_write_timeout(None)?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn plan_substitutes_session_and_isolates_tor() {
        let cfg = Config::parse(crate::config::EXAMPLE).unwrap();
        let p = plan(&cfg, Some("tor-residentiel"), "abc", None, &mut rand::thread_rng()).unwrap();
        assert_eq!(p.hops.len(), 2);
        assert_eq!(p.hops[0].username.as_deref(), Some("koduck-abc"));
        assert_eq!(p.hops[1].username.as_deref(), Some(format!("user-{}", p.session).as_str()));
        assert_eq!(p.hops[1].address, "gw.exemple.net:1080");
        assert!(p.independent_operators);
        assert_eq!(p.exit_type, "residential");
        let p2 = plan(&cfg, Some("tor-residentiel"), "abc", None, &mut rand::thread_rng()).unwrap();
        assert_ne!(p.session, p2.session);
    }

    #[test]
    fn session8_for_iproyal() {
        let mut cfg = Config::parse(crate::config::EXAMPLE).unwrap();
        cfg.network.operators[1].url = "socks5h://u:pw_country-fr_session-{session8}_lifetime-24h@geo.iproyal.com:32325".into();
        let p = plan(&cfg, Some("tor-residentiel"), "abc", None, &mut rand::thread_rng()).unwrap();
        let pw = p.hops[1].password.clone().unwrap();
        assert_eq!(pw, format!("pw_country-fr_session-{}_lifetime-24h", &p.session[..8]));
    }

    #[test]
    fn undeclared_independence() {
        let mut cfg = Config::parse(crate::config::EXAMPLE).unwrap();
        cfg.network.operators[1].independent_of.clear();
        let p = plan(&cfg, Some("tor-residentiel"), "x", None, &mut rand::thread_rng()).unwrap();
        assert!(!p.independent_operators);
    }

    #[test]
    fn url_parsing() {
        assert_eq!(parse_url("socks5h://u:p@h.net:1080").unwrap(), ("h.net:1080".into(), Some("u".into()), Some("p".into())));
        assert_eq!(parse_url("http://h:8080").unwrap(), ("h:8080".into(), None, None));
        assert!(parse_url("socks5://nohost").is_err());
    }
}
