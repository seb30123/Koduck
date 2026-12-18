//! koduck : CLI et démon de Koduck 3.
//!
//!   koduck init                        écrit la configuration d'exemple
//!   koduck doctor                      bilan de l'hôte, sans créer de silo
//!   koduck policy [--profile P]        politique compilée d'un profil
//!   koduck engines                     catalogue des moteurs
//!   koduck daemon                      démon (API sur socket Unix 0600) ; démarré tout seul au besoin
//!   koduck silo new [--chain C] [--country CC] [--engine E] [--pin NOM]
//!   koduck silo list | risk <id> | close <id> | pins
//!   koduck view <id>                   ouvre l'affichage d'un silo (TigerVNC)
//!   koduck net check [--chain C]       diagnostic de la chaîne réseau, saut par saut
//!   koduck audit [--days N]            journal d'audit (vérifie la chaîne)

use anyhow::{anyhow, bail, Context, Result};
use koduck_core::config::{Config, EXAMPLE};
use koduck_core::isolation::DisplayEndpoint;
use koduck_core::silo::{Manager, NewSilo, Refusal, SiloView};
use koduck_core::types::Profile;
use koduck_core::{engines, paths, policy, risk};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;

fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn config_path(args: &[String]) -> PathBuf {
    opt(args, "--config").map(PathBuf::from).unwrap_or_else(|| paths::config_dir().join("koduck.toml"))
}

fn load_config(args: &[String]) -> Result<Config> {
    let p = config_path(args);
    if !p.exists() {
        bail!("pas de configuration ({}). Lancer d'abord : koduck init", p.display());
    }
    Config::load(&p)
}

fn agent_path() -> PathBuf {
    std::env::var_os("KODUCK_AGENT").map(PathBuf::from).unwrap_or_else(|| {
        std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join("silo-agent"))).unwrap_or_else(|| PathBuf::from("/usr/lib/koduck/silo-agent"))
    })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(|s| s.as_str()) {
        Some("init") => init(&args),
        Some("doctor") => doctor(&args),
        Some("policy") => show_policy(&args),
        Some("engines") => {
            for e in engines::catalog() {
                println!("{:<10} {}{}  {}", e.id.name(), e.major, if e.experimental { " (expérimental)" } else { "" }, e.notes);
            }
            Ok(())
        }
        Some("daemon") if args.get(1).map(String::as_str) == Some("stop") => {
            let r = match UnixStream::connect(paths::api_socket()) {
                Ok(s) => stop_daemon(&s).map(|_| println!("Démon arrêté (ses silos ont été détruits).")),
                Err(_) => {
                    println!("Aucun démon en marche.");
                    Ok(())
                }
            };
            reap_orphans_verbose();
            r
        }
        Some("daemon") => daemon(&args),
        Some("silo") => silo_cmd(&args[1..]),
        Some("view") => view(&args[1..]),
        Some("net") => net_check(&args),
        Some("audit") => audit(&args),
        Some("--version") | Some("version") => {
            println!("koduck {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => {
            eprintln!("{}", include_str!("usage.txt"));
            std::process::exit(2);
        }
    };
    if let Err(e) = r {
        if let Some(refusal) = e.downcast_ref::<Refusal>() {
            eprintln!("{refusal}");
        } else {
            eprintln!("erreur : {e:#}");
        }
        std::process::exit(1);
    }
}

fn init(args: &[String]) -> Result<()> {
    let p = config_path(args);
    if p.exists() {
        bail!("{} existe déjà : rien n'est écrasé", p.display());
    }
    let mut text = EXAMPLE.to_string();
    let kvm = std::path::Path::new("/dev/kvm").exists();
    if !kvm {
        // Sans KVM, le profil maximal ne peut pas démarrer : on écrit un profil fort sur
        // bac à sable, avec Tor seul, plutôt qu'une configuration qui refuserait tout.
        text = text
            .replace("profile = \"maximal\"              # standard | fort | maximal",
                "# /dev/kvm absent à l'initialisation : profil fort sur bac à sable (ns).\n# Le profil maximal exige une micro-VM ; activez VT-x/AMD-V puis passez backend = \"vm\".\nprofile = \"fort\"                 # standard | fort | maximal")
            .replace("backend = \"vm\"                   # vm | ns ; maximal exige vm", "backend = \"ns\"                   # vm | ns ; maximal exige vm")
            ;
    }
    if let Some(cc) = find_camoucat() {
        text = text.replace(
            "# camoucat_path = \"/home/moi/.cache/camoucat/browsers/official/159.0-beta.48/camoucat-bin\"",
            &format!("camoucat_path = \"{}\"   # trouvé à l'initialisation", cc.display()),
        );
    }
    paths::write_private(&p, text.as_bytes())?;
    println!("Configuration écrite : {}", p.display());
    if !kvm {
        println!("/dev/kvm absent : profil « fort » sur bac à sable bubblewrap, chaîne Tor (127.0.0.1:9050).");
        println!("Sous VMware : VM éteinte, Paramètres > Processeurs > « Virtualize Intel VT-x/EPT or AMD-V/RVI ».");
    }
    if find_camoucat().is_none() {
        println!("Camoucat introuvable dans ~/.cache/camoucat : renseigner engines.camoucat_path.");
    }
    println!("Ensuite : koduck doctor");
    Ok(())
}

/// Camoucat installé par Koduck 2.x ou par `camoucat fetch` : ~/.cache/camoucat/browsers/*/*/camoucat-bin (camoufox-bin pour les anciennes).
fn find_camoucat() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let base = home.join(".cache/camoucat/browsers");
    let mut found = Vec::new();
    for repo in std::fs::read_dir(&base).ok()?.flatten() {
        for ver in std::fs::read_dir(repo.path()).into_iter().flatten().flatten() {
            let bin = ["camoucat-bin", "camoufox-bin"].iter().map(|n| ver.path().join(n)).find(|b| b.exists()).unwrap_or_else(|| ver.path().join("camoucat-bin"));
            if bin.is_file() {
                found.push(bin);
            }
        }
    }
    found.sort();
    found.pop()
}

fn doctor(args: &[String]) -> Result<()> {
    let cfg = load_config(args)?;
    let p = policy::effective(&cfg)?;
    println!("Profil {} (règles {}), isolation {}", p.profile.name(), policy::RULES_VERSION, cfg.isolation.backend);
    let m = Manager::new(cfg, agent_path())?;
    let (facts, findings) = m.doctor();
    println!("\nFaits mesurés :");
    for f in facts.values() {
        println!("  {:<24} {}{}", f.key, f.value, if f.declared { "  (déclaré)" } else { "" });
    }
    let r = risk::score(&findings);
    println!("\n{}", r.table());
    let blocking = policy::blocking(&findings);
    if blocking.is_empty() {
        println!("Aucun obstacle côté hôte. Le réseau et l'identité sont vérifiés à chaque création de silo.");
        Ok(())
    } else {
        bail!("{} obstacle(s) bloquant(s) : un silo {} serait refusé", blocking.len(), p.profile.name())
    }
}

/// Diagnostic réseau sans silo : chaque saut, puis l'IP de sortie vue par un service public.
fn net_check(args: &[String]) -> Result<()> {
    let cfg = load_config(args)?;
    let p = policy::effective(&cfg)?;
    let chain = opt(args, "--chain");
    let plan = koduck_core::net::plan(&cfg, chain.as_deref(), "diagnostic", None, &mut rand::thread_rng())?;
    println!("Chaîne {} : {} saut(s)", plan.chain, plan.hops.len());
    for (i, h) in plan.hops.iter().enumerate() {
        if i == 0 {
            // Seul le premier saut est joint depuis cette machine (les suivants le sont à travers lui).
            let reach = std::net::ToSocketAddrs::to_socket_addrs(&h.address.as_str())
                .ok()
                .and_then(|mut a| a.next())
                .map(|a| std::net::TcpStream::connect_timeout(&a, std::time::Duration::from_secs(5)).is_ok())
                .unwrap_or(false);
            println!("  saut 1 {} ({:?}, {}) : {}", h.operator, h.kind, h.address, if reach { "joignable" } else { "INJOIGNABLE depuis cette machine" });
        } else {
            println!("  saut {} {} ({:?}, {}) : joint à travers le saut précédent", i + 1, h.operator, h.kind, h.address);
        }
    }
    let t = std::time::Instant::now();
    match koduck_core::net::exit::exit_ip(&plan, p.allow_direct) {
        Ok(ip) => {
            println!("Sortie vérifiée en {:.1} s : {ip}", t.elapsed().as_secs_f64());
            Ok(())
        }
        Err(e) => bail!("sortie non vérifiée après {:.1} s : {e:#}", t.elapsed().as_secs_f64()),
    }
}

fn show_policy(args: &[String]) -> Result<()> {
    let prof = match opt(args, "--profile") {
        Some(p) => Profile::parse(&p).ok_or_else(|| anyhow!("profil inconnu"))?,
        None => Profile::Maximal,
    };
    println!("{}", serde_json::to_string_pretty(&policy::to_value(&policy::compiled(prof)))?);
    Ok(())
}

// ---------------- Démon ----------------

fn peer_uid(s: &UnixStream) -> Option<u32> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut libc::c_void, &mut len) };
    (r == 0).then_some(cred.uid)
}

fn daemon(args: &[String]) -> Result<()> {
    let cfg = load_config(args)?;
    let m = Arc::new(Manager::new(cfg, agent_path())?);
    let sock = paths::api_socket();
    paths::private_dir(sock.parent().unwrap())?;
    if UnixStream::connect(&sock).is_ok() {
        bail!("un démon koduck tourne déjà ({})", sock.display());
    }
    let _ = std::fs::remove_file(&sock);
    // Aucun silo n'existe encore : toute VM de silo encore en marche est orpheline.
    reap_orphans_verbose();
    let l = UnixListener::bind(&sock)?;
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600))?;
    let me = unsafe { libc::getuid() };
    println!("koduck {} : démon prêt ({}), profil {}", env!("CARGO_PKG_VERSION"), sock.display(), m.policy.profile.name());
    {
        let m = m.clone();
        let sock = sock.clone();
        std::thread::spawn(move || {
            // Arrêt propre sur SIGINT/SIGTERM : tous les silos sont détruits.
            unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, libc::SIGINT);
                libc::sigaddset(&mut set, libc::SIGTERM);
                let mut sig = 0;
                libc::sigwait(&set, &mut sig);
            }
            eprintln!("arrêt : destruction des silos");
            m.close_all();
            let _ = std::fs::remove_file(&sock);
            std::process::exit(0);
        });
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGINT);
            libc::sigaddset(&mut set, libc::SIGTERM);
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        }
    }
    for conn in l.incoming() {
        let Ok(conn) = conn else { continue };
        if peer_uid(&conn) != Some(me) {
            continue; // seul le même utilisateur parle au démon
        }
        let m = m.clone();
        std::thread::spawn(move || {
            let mut w = match conn.try_clone() {
                Ok(w) => w,
                Err(_) => return,
            };
            let mut line = String::new();
            if BufReader::new(conn).read_line(&mut line).is_err() {
                return;
            }
            let resp = match serde_json::from_str::<Value>(&line) {
                Ok(req) => handle(&m, &req),
                Err(e) => json!({ "error": format!("requête illisible : {e}") }),
            };
            let _ = writeln!(w, "{resp}");
        });
    }
    Ok(())
}

fn handle(m: &Arc<Manager>, req: &Value) -> Value {
    let op = req.get("op").and_then(|v| v.as_str()).unwrap_or("");
    let id = req.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let r: Result<Value> = (|| match op {
        "new" => {
            let n: NewSilo = serde_json::from_value(req.get("silo").cloned().unwrap_or(json!({})))?;
            Ok(serde_json::to_value(m.create(n)?)?)
        }
        "list" => Ok(serde_json::to_value(m.list())?),
        "get" => m.get(id).map(|v| serde_json::to_value(v).unwrap()).ok_or_else(|| anyhow!("silo inconnu : {id}")),
        "close" => m.close(id),
        "pins" => Ok(serde_json::to_value(m.pins())?),
        "version" => Ok(json!({ "version": env!("CARGO_PKG_VERSION"), "silos": m.list().len() })),
        "policy" => Ok(policy::to_value(&m.policy)),
        _ => bail!("opération inconnue : {op}"),
    })();
    match r {
        Ok(v) => json!({ "ok": v }),
        Err(e) => match e.downcast_ref::<Refusal>() {
            Some(rf) => json!({ "refusal": rf.to_string() }),
            None => json!({ "error": format!("{e:#}") }),
        },
    }
}

/// Démarre le démon en arrière-plan s'il ne tourne pas (journal : ~/.local/state/koduck/daemon.log).
fn peer_pid(s: &UnixStream) -> Option<i32> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut libc::c_void, &mut len) };
    (r == 0 && cred.pid > 0).then_some(cred.pid)
}

/// Version et nombre de silos du démon en marche (un démon 3.0.8 ou plus ancien ne connaît pas « version »).
fn daemon_version(s: &mut UnixStream) -> (Option<String>, Option<usize>) {
    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let ask = |s: &mut UnixStream, req: Value| -> Option<Value> {
        writeln!(s, "{req}").ok()?;
        let mut line = String::new();
        BufReader::new(s.try_clone().ok()?).read_line(&mut line).ok()?;
        serde_json::from_str(&line).ok()
    };
    let v = ask(s, json!({ "op": "version" })).and_then(|v| v.get("ok").cloned());
    let version = v.as_ref().and_then(|v| v.get("version")).and_then(|v| v.as_str()).map(String::from);
    let silos = match v.as_ref().and_then(|v| v.get("silos")).and_then(|v| v.as_u64()) {
        Some(n) => Some(n as usize),
        None => UnixStream::connect(paths::api_socket())
            .ok()
            .and_then(|mut c| ask(&mut c, json!({ "op": "list" })))
            .and_then(|v| v.get("ok").and_then(|l| l.as_array()).map(|a| a.len())),
    };
    (version, silos)
}

/// Arrête le démon en marche (SIGTERM : il détruit ses silos), puis attend la fin.
/// Arrête les VM de silos qu'aucun démon ne gère plus (démon tué, ancienne version).
fn reap_orphans_verbose() {
    let pids = koduck_core::isolation::vm::reap_orphans(&paths::runtime_dir().join("silos"), &[]);
    if !pids.is_empty() {
        println!("{} VM orpheline(s) arrêtée(s) (pid {:?}).", pids.len(), pids);
    }
}

fn stop_daemon(s: &UnixStream) -> Result<()> {
    let pid = peer_pid(s).ok_or_else(|| anyhow!("pid du démon introuvable"))?;
    unsafe { libc::kill(pid, libc::SIGTERM) };
    for _ in 0..100 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        if unsafe { libc::kill(pid, 0) } != 0 {
            return Ok(());
        }
    }
    bail!("le démon (pid {pid}) ne s'arrête pas")
}

fn ensure_daemon() -> Result<UnixStream> {
    let sock = paths::api_socket();
    if let Ok(mut s) = UnixStream::connect(&sock) {
        let (version, silos) = daemon_version(&mut s);
        if version.as_deref() == Some(env!("CARGO_PKG_VERSION")) {
            return UnixStream::connect(&sock).context("démon");
        }
        let shown = version.unwrap_or_else(|| "ancienne".into());
        match silos {
            Some(0) => {
                eprintln!("Démon koduck en version {shown} : remplacé par la {}.", env!("CARGO_PKG_VERSION"));
                stop_daemon(&s)?;
                let _ = std::fs::remove_file(&sock);
            }
            n => {
                // Silos ouverts : on ne les détruit pas. L'ancien démon reste en service (même protocole)
                // jusqu'à ce qu'ils soient fermés ; la commande passe quand même.
                eprintln!(
                    "Note : le démon en marche est en version {shown} ({} silo(s) ouvert(s)) ; il sera remplacé par la {} quand ils seront fermés (ou : koduck daemon stop).",
                    n.map(|n| n.to_string()).unwrap_or_else(|| "?".into()),
                    env!("CARGO_PKG_VERSION")
                );
                return UnixStream::connect(&sock).context("démon");
            }
        }
    }
    let log_path = paths::state_dir().join("daemon.log");
    paths::private_dir(&paths::state_dir())?;
    let log = std::fs::OpenOptions::new().create(true).append(true).open(&log_path)?;
    let exe = std::env::current_exe()?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("daemon").stdin(std::process::Stdio::null()).stdout(log.try_clone()?).stderr(log);
    if let Some(c) = std::env::var_os("KODUCK_CONFIG") {
        cmd.arg("--config").arg(c);
    }
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut child = cmd.spawn().context("démarrage du démon")?;
    eprintln!("Démon démarré en arrière-plan (journal : {}).", log_path.display());
    for _ in 0..100 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        if let Ok(s) = UnixStream::connect(&sock) {
            return Ok(s);
        }
        if let Ok(Some(st)) = child.try_wait() {
            let tail = std::fs::read_to_string(&log_path).unwrap_or_default();
            let last: Vec<&str> = tail.lines().rev().take(5).collect();
            bail!("le démon s'est arrêté ({st}) :\n{}", last.into_iter().rev().collect::<Vec<_>>().join("\n"));
        }
    }
    bail!("le démon ne répond pas (voir {})", log_path.display())
}

fn call(req: Value) -> Result<Value> {
    let mut s = ensure_daemon()?;
    writeln!(s, "{req}")?;
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line)?;
    let v: Value = serde_json::from_str(&line)?;
    if let Some(r) = v.get("refusal").and_then(|x| x.as_str()) {
        eprintln!("{r}");
        std::process::exit(1);
    }
    if let Some(e) = v.get("error") {
        bail!("{}", e.as_str().unwrap_or(""));
    }
    Ok(v.get("ok").cloned().unwrap_or(Value::Null))
}

fn print_view(v: &SiloView) {
    println!(
        "Silo {} · {} · {} {} · {} · chaîne {}{}{}",
        v.id,
        format!("{:?}", v.state).to_lowercase(),
        v.engine.name(),
        v.os_claim,
        v.screen,
        v.chain,
        v.exit_ip.as_ref().map(|i| format!(" · sortie {i}")).unwrap_or_default(),
        v.pinned.as_ref().map(|p| format!(" · épinglé « {p} »")).unwrap_or_default()
    );
    print!("{}", v.risk.banner());
}

fn silo_cmd(args: &[String]) -> Result<()> {
    match args.first().map(|s| s.as_str()) {
        Some("new") => {
            let n = NewSilo { chain: opt(args, "--chain"), country: opt(args, "--country"), engine: opt(args, "--engine"), pin: opt(args, "--pin") };
            let v: SiloView = serde_json::from_value(call(json!({ "op": "new", "silo": n }))?).map_err(|e| anyhow!("{e}"))?;
            print_view(&v);
            println!("\nAffichage : koduck view {}", v.id);
            Ok(())
        }
        Some("test") => {
            // Essai complet : démarrage, navigateur lancé, sonde comparée à l'identité, puis destruction.
            let n = NewSilo { chain: opt(args, "--chain"), country: opt(args, "--country"), engine: opt(args, "--engine"), pin: None };
            println!("Essai d'un silo jetable (démarrage, navigateur, sonde)…");
            let v: SiloView = serde_json::from_value(call(json!({ "op": "new", "silo": n }))?).map_err(|e| anyhow!("{e}"))?;
            println!("Silo {} démarré, navigateur lancé ; attente de la sonde (60 s au plus)…", v.id);
            let mut last = v;
            for _ in 0..60 {
                if last.state != koduck_core::types::SiloState::Verification {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
                last = serde_json::from_value(call(json!({ "op": "get", "id": last.id }))?)?;
            }
            print_view(&last);
            let _ = call(json!({ "op": "close", "id": last.id }));
            match last.state {
                koduck_core::types::SiloState::Navigation => {
                    println!("\nESSAI RÉUSSI : le navigateur tourne dans le silo et la sonde est conforme. Silo détruit.");
                    Ok(())
                }
                koduck_core::types::SiloState::Verification => bail!("le navigateur a démarré mais sa page de sonde n'a rien renvoyé en 60 s (silo détruit)"),
                s => bail!("essai en échec : état {s:?} (silo détruit)"),
            }
        }
        Some("list") => {
            let list: Vec<SiloView> = serde_json::from_value(call(json!({ "op": "list" }))?)?;
            if list.is_empty() {
                println!("Aucun silo ouvert.");
            }
            for v in list {
                print_view(&v);
                println!();
            }
            Ok(())
        }
        Some("risk") => {
            let id = args.get(1).ok_or_else(|| anyhow!("koduck silo risk <id>"))?;
            let v: SiloView = serde_json::from_value(call(json!({ "op": "get", "id": id }))?)?;
            print_view(&v);
            println!();
            print!("{}", v.risk.table());
            Ok(())
        }
        Some("close") => {
            let id = args.get(1).ok_or_else(|| anyhow!("koduck silo close <id>"))?;
            let r = call(json!({ "op": "close", "id": id }))?;
            println!("Silo {id} détruit : {r}");
            Ok(())
        }
        Some("logs") => {
            let id = args.get(1).ok_or_else(|| anyhow!("koduck silo logs <id>"))?;
            let mut dir = paths::runtime_dir().join("silos").join(id);
            if !dir.exists() {
                dir = paths::state_dir().join("echecs").join(id);
            }
            if !dir.exists() {
                bail!("aucun journal pour le silo {id}");
            }
            for f in ["vmm.log", "serial.log", "silo.log"] {
                let p = dir.join(f);
                if let Ok(t) = std::fs::read_to_string(&p) {
                    let lines: Vec<&str> = t.lines().collect();
                    println!("==== {} ({} lignes, 60 dernières)", p.display(), lines.len());
                    for l in lines.iter().skip(lines.len().saturating_sub(60)) {
                        println!("{l}");
                    }
                }
            }
            let d = paths::state_dir().join("daemon.log");
            if let Ok(t) = std::fs::read_to_string(&d) {
                let lines: Vec<&str> = t.lines().collect();
                println!("==== {} (20 dernières)", d.display());
                for l in lines.iter().skip(lines.len().saturating_sub(20)) {
                    println!("{l}");
                }
            }
            Ok(())
        }
        Some("pins") => {
            let r = call(json!({ "op": "pins" }))?;
            for p in r.as_array().cloned().unwrap_or_default() {
                println!("{}  {} {}  chaîne {}", p["name"].as_str().unwrap_or(""), p["identity"]["engine"].as_str().unwrap_or(""), p["identity"]["os_claim"].as_str().unwrap_or(""), p["chain"].as_str().unwrap_or(""));
            }
            Ok(())
        }
        _ => bail!("koduck silo new | test | list | risk <id> | logs <id> | close <id> | pins"),
    }
}

/// Affichage : TigerVNC sait se connecter à un socket Unix. En VM, on fabrique d'abord
/// un socket local qui ouvre le port vsock 5900 de la VM à chaque connexion.
fn view(args: &[String]) -> Result<()> {
    let id = args.first().ok_or_else(|| anyhow!("koduck view <id>"))?;
    let v: SiloView = serde_json::from_value(call(json!({ "op": "get", "id": id }))?)?;
    let target = match v.display {
        Some(DisplayEndpoint::Unix(p)) => p,
        Some(DisplayEndpoint::Vsock(hybrid, port)) => {
            let bridge = paths::runtime_dir().join(format!("view-{id}.sock"));
            let _ = std::fs::remove_file(&bridge);
            let l = UnixListener::bind(&bridge)?;
            std::fs::set_permissions(&bridge, std::fs::Permissions::from_mode(0o600))?;
            std::thread::spawn(move || {
                for c in l.incoming().flatten() {
                    let hybrid = hybrid.clone();
                    std::thread::spawn(move || {
                        let Ok(mut up) = UnixStream::connect(&hybrid) else { return };
                        if writeln!(up, "CONNECT {port}").is_err() {
                            return;
                        }
                        let mut ok = Vec::new();
                        let mut b = [0u8; 1];
                        while up.read_exact(&mut b).is_ok() && b[0] != b'\n' {
                            ok.push(b[0]);
                        }
                        if !ok.starts_with(b"OK") {
                            eprintln!("L'affichage du silo ne répond pas : l'agent n'écoute pas dans la VM (voir : koduck silo logs <id>).");
                            return;
                        }
                        let (mut a, mut u) = (c.try_clone().unwrap(), up.try_clone().unwrap());
                        std::thread::spawn(move || {
                            let _ = std::io::copy(&mut a, &mut u);
                        });
                        let (mut up, mut c) = (up, c);
                        let _ = std::io::copy(&mut up, &mut c);
                    });
                }
            });
            bridge
        }
        None => bail!("ce silo n'a pas d'affichage"),
    };
    println!("Affichage du silo {id} : {}", target.display());
    // La taille d'écran fait partie de l'identité : jamais de redimensionnement demandé au silo.
    let st = std::process::Command::new("vncviewer").arg("-RemoteResize=0").arg(&target).status();
    match st {
        Ok(_) => Ok(()),
        Err(_) => bail!("vncviewer (TigerVNC) introuvable : sudo apt install tigervnc-viewer, puis : vncviewer {}", target.display()),
    }
}

fn audit(args: &[String]) -> Result<()> {
    let days: u64 = opt(args, "--days").and_then(|d| d.parse().ok()).unwrap_or(7);
    let j = koduck_core::audit::Journal::open(&paths::state_dir())?;
    let (n, _) = j.verify()?;
    println!("Journal intègre : {n} entrées, chaîne vérifiée.");
    let since = paths::now().saturating_sub(days * 86400);
    for e in j.read(since)? {
        println!("#{:<5} {} {:<14} {:<10} {}", e.seq, e.at, e.kind, e.silo.unwrap_or_default(), e.data);
    }
    Ok(())
}
