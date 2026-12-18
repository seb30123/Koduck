//! Relais d'un silo, sur l'hôte. Il écoute sur un socket Unix (relié au vsock de la VM,
//! ou monté dans le bac à sable) et pousse chaque flux SOCKS5 du moteur dans la chaîne.
//! Fermer le relais (quarantaine) coupe immédiatement tout le réseau du silo.

use super::socks::{self, Target};
use super::open_tunnel;
use crate::types::RoutePlan;
use anyhow::Result;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Debug, Default)]
pub struct RelayStats {
    pub open: AtomicBool,
    pub flows: AtomicU64,
    pub refused_local: AtomicU64,
    pub failed: AtomicU64,
    pub last_error: Mutex<Option<String>>,
    /// Un flux vers une page de connexion d'un service connu a été vu (et bloqué si demandé).
    pub login_seen: AtomicBool,
}

/// Domaines dédiés à l'authentification de grands services : s'y connecter relie le silo
/// à une personne. Liste courte et vérifiable, pas une liste de blocage générale.
pub const LOGIN_DOMAINS: &[&str] = &[
    "accounts.google.com", "login.live.com", "login.microsoftonline.com", "appleid.apple.com", "idmsa.apple.com",
    "auth.services.adobe.com", "signin.aws.amazon.com", "www.amazon.fr/ap/signin", "login.yahoo.com", "auth.openai.com",
    "github.com/login", "accounts.firefox.com", "discord.com/login", "id.twitch.tv", "login.facebook.com",
];

pub fn is_login_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    LOGIN_DOMAINS.iter().filter(|d| !d.contains('/')).any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

pub struct Relay {
    pub path: PathBuf,
    pub stats: Arc<RelayStats>,
}

impl Relay {
    pub fn start(path: &Path, plan: RoutePlan, allow_direct: bool, block_logins: bool) -> Result<Relay> {
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        let stats = Arc::new(RelayStats::default());
        stats.open.store(true, Ordering::SeqCst);
        let st = stats.clone();
        let plan = Arc::new(plan);
        thread::spawn(move || {
            for conn in listener.incoming() {
                if !st.open.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(conn) = conn else { continue };
                let st = st.clone();
                let plan = plan.clone();
                thread::spawn(move || {
                    if let Err(e) = serve(conn, &plan, allow_direct, block_logins, &st) {
                        st.failed.fetch_add(1, Ordering::Relaxed);
                        *st.last_error.lock().unwrap() = Some(e.to_string());
                    }
                });
            }
        });
        Ok(Relay { path: path.to_path_buf(), stats })
    }

    /// Coupe le réseau du silo : plus aucun nouveau flux, socket supprimé.
    pub fn close(&self) {
        self.stats.open.store(false, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.path); // débloque accept()
        let _ = std::fs::remove_file(&self.path);
    }
}

fn serve(mut client: UnixStream, plan: &RoutePlan, allow_direct: bool, block_logins: bool, st: &RelayStats) -> Result<()> {
    let target: Target = socks::server_accept(&mut client)?;
    if !st.open.load(Ordering::SeqCst) {
        socks::server_reply(&mut client, 2)?;
        return Ok(());
    }
    if target.is_forbidden() {
        st.refused_local.fetch_add(1, Ordering::Relaxed);
        socks::server_reply(&mut client, 2)?;
        anyhow::bail!("destination locale refusée : {}", target.host());
    }
    if is_login_host(&target.host()) {
        st.login_seen.store(true, Ordering::SeqCst);
        if block_logins {
            socks::server_reply(&mut client, 2)?;
            return Ok(());
        }
    }
    let upstream = match open_tunnel(plan, &target, allow_direct) {
        Ok(s) => s,
        Err(e) => {
            socks::server_reply(&mut client, 5)?;
            return Err(e);
        }
    };
    socks::server_reply(&mut client, 0)?;
    st.flows.fetch_add(1, Ordering::Relaxed);
    splice(client, upstream);
    Ok(())
}

fn splice(a: UnixStream, b: std::net::TcpStream) {
    let (mut a2, mut b2) = match (a.try_clone(), b.try_clone()) {
        (Ok(x), Ok(y)) => (x, y),
        _ => return,
    };
    let t = thread::spawn(move || {
        copy(&mut a2, &mut b2);
        let _ = b2.shutdown(Shutdown::Write);
    });
    let (mut a, mut b) = (a, b);
    copy(&mut b, &mut a);
    let _ = a.shutdown(Shutdown::Write);
    let _ = t.join();
}

fn copy(r: &mut impl Read, w: &mut impl Write) {
    let mut buf = [0u8; 16384];
    loop {
        match r.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if w.write_all(&buf[..n]).is_err() {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// Faux proxy SOCKS5 (sans authentification) qui relaie vers une vraie adresse locale.
    fn fake_socks() -> (String, Arc<Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        thread::spawn(move || {
            for c in l.incoming() {
                let mut c = c.unwrap();
                let seen = s2.clone();
                thread::spawn(move || {
                    let t = socks::server_accept(&mut c).unwrap();
                    seen.lock().unwrap().push(t.host());
                    // la « destination » est notre serveur d'écho local
                    let up = std::net::TcpStream::connect((t.host().as_str(), t.port())).unwrap();
                    socks::server_reply(&mut c, 0).unwrap();
                    let (mut a, mut b) = (c.try_clone().unwrap(), up.try_clone().unwrap());
                    thread::spawn(move || copy(&mut a, &mut b));
                    let (mut up, mut c) = (up, c);
                    copy(&mut up, &mut c);
                });
            }
        });
        (addr, seen)
    }

    #[test]
    fn login_hosts() {
        assert!(is_login_host("accounts.google.com"));
        assert!(is_login_host("x.login.live.com."));
        assert!(!is_login_host("google.com"));
        assert!(!is_login_host("notaccounts.google.com.evil"));
    }

    #[test]
    fn relay_refuses_local_destinations_and_quarantine_cuts() {
        let dir = std::env::temp_dir().join(format!("koduck-relay-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("r.sock");
        let plan = RoutePlan { chain: "t".into(), hops: vec![], session: "s".into(), independent_operators: false, exit_type: "direct".into() };
        let r = Relay::start(&path, plan, true, true).unwrap();
        let mut c = UnixStream::connect(&path).unwrap();
        socks::client_connect(&mut c, &Target::Ip("127.0.0.1".parse().unwrap(), 22), None).unwrap_err();
        r.close();
        assert!(UnixStream::connect(&path).is_err());
    }

    #[test]
    fn chained_hops_carry_traffic() {
        // Deux faux proxys enchaînés ; la destination finale est publique en apparence
        // (example.invalid), mais le second proxy la remplace par l'écho local.
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        thread::spawn(move || {
            for c in echo.incoming() {
                let mut c = c.unwrap();
                thread::spawn(move || {
                    let mut b = [0u8; 4];
                    c.read_exact(&mut b).unwrap();
                    c.write_all(&b).unwrap();
                });
            }
        });
        let (p1, seen1) = fake_socks();
        let (p2, seen2) = fake_socks();
        let plan = RoutePlan {
            chain: "c".into(),
            hops: vec![
                crate::types::Hop { operator: "a".into(), kind: crate::types::HopKind::Socks5, address: p1.clone(), username: None, password: None },
                crate::types::Hop { operator: "b".into(), kind: crate::types::HopKind::Socks5, address: p2.clone(), username: None, password: None },
            ],
            session: "s".into(),
            independent_operators: true,
            exit_type: "residential".into(),
        };
        let mut s = open_tunnel(&plan, &Target::Ip("127.0.0.1".parse().unwrap(), echo_port), false).unwrap();
        s.write_all(b"ping").unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"ping");
        // Le premier saut n'a vu que le second saut, jamais la destination.
        assert_eq!(seen1.lock().unwrap().as_slice(), &["127.0.0.1".to_string()]);
        assert_eq!(seen2.lock().unwrap().len(), 1);
        let _ = p2;
    }
}
