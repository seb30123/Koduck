//! silo-agent : tourne DANS le silo (VM ou bac à sable). Il :
//! 1. reçoit sa configuration de l'hôte (canal de contrôle) ;
//! 2. en VM : chiffre et monte le disque de travail, avec une clé qui n'existe qu'en mémoire ;
//! 3. rend l'identité vraie : écran virtuel (Xvfb) à la taille voulue, fuseau, langue, clavier ;
//! 4. sert le point SOCKS 127.0.0.1:1080, relié au relais de l'hôte (seule sortie du silo) ;
//! 5. sert la page de sonde 127.0.0.1:8899 et renvoie la mesure à l'hôte ;
//! 6. publie l'affichage (VNC) vers l'hôte, puis lance le moteur sans automatisation.
//!
//! Aucune dépendance réseau : le silo n'a que sa boucle locale.

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

const PORT_CONTROL: u32 = 1025;
const PORT_SOCKS: u32 = 1080;
const PORT_VNC: u32 = 5900;
const HOST_CID: u32 = 2;
const PROBE_HTML: &str = include_str!("probe.html");
const PROBE_ORIGIN: &str = "http://127.0.0.1:8899";

#[derive(Debug, Clone, Deserialize)]
struct EngineLaunch {
    program: String,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    files: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
struct AgentConfig {
    silo_id: String,
    launch: EngineLaunch,
    screen_width: u32,
    screen_height: u32,
    color_depth: u32,
    timezone: String,
    keyboard: String,
    #[allow(dead_code)] // la langue vue par les sites est dans CAMOU_CONFIG
    locale: String,
    #[serde(default)]
    work_key: Option<String>,
}

#[derive(Clone)]
enum Transport {
    Unix(PathBuf),
    Vsock,
}

trait Duplex: Read + Write + Send {
    fn split(&self) -> Result<Box<dyn Duplex>>;
    fn shutdown_write(&self);
}

impl Duplex for UnixStream {
    fn split(&self) -> Result<Box<dyn Duplex>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn shutdown_write(&self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
}
impl Duplex for TcpStream {
    fn split(&self) -> Result<Box<dyn Duplex>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn shutdown_write(&self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
}
impl Duplex for vsock::VsockStream {
    fn split(&self) -> Result<Box<dyn Duplex>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn shutdown_write(&self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
}

impl Transport {
    fn connect(&self, port: u32) -> Result<Box<dyn Duplex>> {
        match self {
            Transport::Unix(dir) => {
                let name = match port {
                    PORT_CONTROL => "control.sock",
                    PORT_SOCKS => "socks.sock",
                    _ => bail!("port {port} sans socket"),
                };
                Ok(Box::new(UnixStream::connect(dir.join(name)).with_context(|| format!("connexion à {name}"))?))
            }
            Transport::Vsock => Ok(Box::new(vsock::VsockStream::connect(&vsock::VsockAddr::new(HOST_CID, port)).context("connexion vsock")?)),
        }
    }
}

fn splice(a: Box<dyn Duplex>, b: Box<dyn Duplex>) {
    let (Ok(mut a2), Ok(mut b2)) = (a.split(), b.split()) else { return };
    let t = thread::spawn(move || {
        let _ = std::io::copy(&mut a2, &mut b2);
        b2.shutdown_write();
    });
    let (mut a, mut b) = (a, b);
    let _ = std::io::copy(&mut b, &mut a);
    a.shutdown_write();
    let _ = t.join();
}

/// Point SOCKS local : chaque connexion du moteur devient un flux vers le relais de l'hôte.
/// L'agent ne lit pas le protocole : le relais fait le tri (destinations locales refusées).
fn serve_socks(t: Transport) -> Result<()> {
    let l = TcpListener::bind("127.0.0.1:1080")?;
    thread::spawn(move || {
        for c in l.incoming().flatten() {
            let t = t.clone();
            thread::spawn(move || {
                if let Ok(up) = t.connect(PORT_SOCKS) {
                    splice(Box::new(c), up);
                }
            });
        }
    });
    Ok(())
}

/// Page de sonde et réception du rapport (même origine, boucle locale, hors proxy).
fn serve_probe(report_tx: std::sync::mpsc::Sender<String>) -> Result<()> {
    let l = TcpListener::bind("127.0.0.1:8899")?;
    thread::spawn(move || {
        // En-tête Accept-Language réellement envoyé par le moteur (comparé à navigator.languages).
        let mut accept_language: Option<String> = None;
        for mut c in l.incoming().flatten() {
            let tx = report_tx.clone();
            let _ = (|| -> Result<()> {
                c.set_read_timeout(Some(Duration::from_secs(10)))?;
                let mut r = BufReader::new(c.try_clone()?);
                let mut first = String::new();
                r.read_line(&mut first)?;
                let mut len = 0usize;
                let mut origin = None;
                loop {
                    let mut h = String::new();
                    r.read_line(&mut h)?;
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                    let low = h.to_ascii_lowercase();
                    if let Some(v) = low.strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap_or(0);
                    } else if let Some(v) = low.strip_prefix("origin:") {
                        origin = Some(v.trim().to_string());
                    } else if low.starts_with("accept-language:") {
                        accept_language = Some(h["accept-language:".len()..].trim().to_string());
                    }
                }
                // Seule la page de sonde elle-même peut déposer un rapport : un site visité
                // dans le silo ne peut pas fabriquer une « sonde conforme » (un fetch d'une autre origine
                // porte toujours son Origin).
                if first.starts_with("POST /report") && origin.as_deref().is_some_and(|o| o != PROBE_ORIGIN) {
                    eprintln!("silo-agent : rapport de sonde refusé (origine {origin:?})");
                    c.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
                } else if first.starts_with("POST /report") {
                    let mut body = vec![0u8; len.min(65536)];
                    r.read_exact(&mut body)?;
                    eprintln!("silo-agent : rapport de sonde reçu");
                    let mut v: serde_json::Value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                    if let (Some(o), Some(al)) = (v.as_object_mut(), &accept_language) {
                        o.insert("accept_language".into(), serde_json::json!(al));
                    }
                    let _ = tx.send(v.to_string());
                    c.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")?;
                } else if first.starts_with("GET / ") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        PROBE_HTML.len(),
                        PROBE_HTML
                    );
                    c.write_all(resp.as_bytes())?;
                } else {
                    c.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
                }
                Ok(())
            })();
        }
    });
    Ok(())
}

/// Affichage : en ns, x11vnc écrit directement dans le dossier partagé ; en VM, on relaie
/// les connexions vsock entrantes (port 5900) vers le socket VNC local.
fn serve_display(t: &Transport, local_vnc: PathBuf) -> Result<()> {
    if let Transport::Vsock = t {
        let l = vsock::VsockListener::bind(&vsock::VsockAddr::new(libc::VMADDR_CID_ANY, PORT_VNC))?;
        thread::spawn(move || {
            for c in l.incoming().flatten() {
                let p = local_vnc.clone();
                thread::spawn(move || {
                    if let Ok(v) = UnixStream::connect(&p) {
                        splice(Box::new(c), Box::new(v));
                    }
                });
            }
        });
    }
    Ok(())
}

fn run(cmd: &str, args: &[&str]) -> Result<()> {
    let st = Command::new(cmd).args(args).status().with_context(|| format!("{cmd} introuvable"))?;
    if !st.success() {
        bail!("{cmd} a échoué ({st})");
    }
    Ok(())
}

/// En VM, silo épinglé seulement (root dans l'invité) : disque de travail chiffré, monté sur /home/silo.
fn setup_vm_work_disk(key_hex: &str) -> Result<()> {
    let key: Vec<u8> = (0..key_hex.len()).step_by(2).map(|i| u8::from_str_radix(&key_hex[i..i + 2], 16)).collect::<Result<_, _>>()?;
    let mut c = Command::new("cryptsetup")
        .args(["open", "--type", "plain", "--cipher", "aes-xts-plain64", "--key-size", "256", "--key-file", "-", "/dev/vdb", "work"])
        .stdin(Stdio::piped())
        .spawn()
        .context("cryptsetup")?;
    c.stdin.take().unwrap().write_all(&key)?;
    if !c.wait()?.success() {
        bail!("ouverture du disque chiffré");
    }
    // Disque neuf (éphémère) ou épinglé déjà formaté : on ne formate que s'il est vide.
    if Command::new("blkid").arg("/dev/mapper/work").stdout(Stdio::null()).status().map(|s| !s.success()).unwrap_or(true) {
        run("mkfs.ext4", &["-q", "-F", "/dev/mapper/work"])?;
    }
    std::fs::create_dir_all("/home/silo")?;
    run("mount", &["-o", "nodev,nosuid", "/dev/mapper/work", "/home/silo"])?;
    run("chown", &["silo:silo", "/home/silo"])?;
    Ok(())
}

fn spawn_logged(cmd: &str, args: &[String], env: &BTreeMap<String, String>, user: Option<&str>) -> Result<Child> {
    let mut c = match user {
        Some(u) => {
            // Chemin absolu : l'environnement du moteur (PATH=/usr/bin:/bin) sert aussi à chercher
            // le programme, et runuser est dans /usr/sbin.
            let runuser = ["/usr/sbin/runuser", "/sbin/runuser", "/usr/bin/runuser"].into_iter().find(|p| std::path::Path::new(p).exists()).unwrap_or("runuser");
            let mut c = Command::new(runuser);
            c.args(["-u", u, "--", cmd]).args(args);
            c
        }
        None => {
            let mut c = Command::new(cmd);
            c.args(args);
            c
        }
    };
    c.env_clear().envs(env).stdin(Stdio::null());
    c.spawn().with_context(|| format!("lancement de {cmd}{}", user.map(|u| format!(" (via runuser -u {u})")).unwrap_or_default()))
}

/// FONTCONFIG_FILE pour le système annoncé, comme camoucore (utils.generateFontconfig) :
/// fonts.conf du paquet pour cet OS, dont la ligne `<dir prefix="cwd">fonts</dir>` est remplacée
/// par les seuls dossiers de polices que cet OS lit (fonts/groups.json, readBy).
fn font_config(program: &std::path::Path, os: &str, rundir: &std::path::Path) -> Result<Option<String>> {
    let base = program.parent().ok_or_else(|| anyhow!("dossier du moteur"))?;
    let src = base.join("fontconfig").join(os).join("fonts.conf");
    if !base.join("fontconfig").exists() {
        return Ok(None); // moteur sans fontconfig propre (Camouwolf)
    }
    if !src.exists() {
        bail!("{} absent", src.display());
    }
    let fonts = base.join("fonts");
    let key = match os {
        "windows" => "win",
        "macos" => "mac",
        _ => "lin",
    };
    let mut dirs: Vec<String> = Vec::new();
    if let Ok(t) = std::fs::read_to_string(fonts.join("groups.json")) {
        let v: serde_json::Value = serde_json::from_str(&t).context("fonts/groups.json")?;
        if let Some(a) = v.get("readBy").and_then(|r| r.get(key)).and_then(|a| a.as_array()) {
            dirs = a.iter().filter_map(|g| g.as_str()).map(|g| fonts.join(g)).filter(|d| d.is_dir()).map(|d| d.display().to_string()).collect();
        }
    }
    if dirs.is_empty() {
        bail!("aucun dossier de polices pour {os} dans {}", fonts.display());
    }
    let conf = std::fs::read_to_string(&src)?;
    let marker = "<dir prefix=\"cwd\">fonts</dir>";
    if !conf.contains(marker) {
        bail!("{} : ligne {marker} introuvable", src.display());
    }
    let conf = conf.replace(marker, &dirs.iter().map(|d| format!("<dir>{d}</dir>")).collect::<Vec<_>>().join("\n\t"));
    let out = rundir.join("fonts.conf");
    std::fs::write(&out, conf)?;
    std::fs::set_permissions(&out, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
    Ok(Some(out.display().to_string()))
}

/// Le moteur est attendu à son chemin ; une image construite avant la 3.0.14 peut l'avoir rangé
/// un dossier plus bas (archive à dossier unique). Erreur claire s'il n'est pas exécutable.
fn locate_engine(program: &str) -> Result<String> {
    use std::os::unix::fs::PermissionsExt;
    let p = std::path::Path::new(program);
    let mut found = p.exists().then(|| p.to_path_buf());
    // Noms connus des binaires Camou (camoucat-bin depuis Camoucat, camoufox-bin avant).
    if found.is_none() {
        if let Some(dir) = p.parent() {
            found = ["camoucat-bin", "camoufox-bin", "camouwolf"].iter().map(|n| dir.join(n)).find(|c| c.exists());
        }
    }
    if found.is_none() {
        if let (Some(dir), Some(name)) = (p.parent(), p.file_name()) {
            if let Ok(rd) = std::fs::read_dir(dir) {
                found = rd.flatten().map(|e| e.path().join(name)).find(|c| c.exists());
            }
        }
    }
    let Some(f) = found else {
        let listing = p.parent().and_then(|d| std::fs::read_dir(d).ok()).map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).take(12).collect::<Vec<_>>().join(", ")).unwrap_or_else(|| "dossier absent".into());
        bail!("moteur absent de l'image : {program} (contenu du dossier : {listing})");
    };
    let mode = std::fs::metadata(&f)?.permissions().mode();
    if mode & 0o111 == 0 {
        bail!("moteur présent mais non exécutable : {} (droits {:o}) ; lancer scripts/patch-image.sh", f.display(), mode & 0o7777);
    }
    if f != p {
        eprintln!("silo-agent : moteur trouvé à {}", f.display());
    }
    Ok(f.display().to_string())
}

fn spawn_engine(cmd: &str, args: &[String], env: &BTreeMap<String, String>, user: Option<&str>, log: &std::path::Path) -> Result<Child> {
    let f = std::fs::File::create(log).context("journal du moteur")?;
    let mut c = match user {
        Some(u) => {
            let runuser = ["/usr/sbin/runuser", "/sbin/runuser", "/usr/bin/runuser"].into_iter().find(|p| std::path::Path::new(p).exists()).unwrap_or("runuser");
            let mut c = Command::new(runuser);
            c.args(["-u", u, "--", cmd]).args(args);
            c
        }
        None => {
            let mut c = Command::new(cmd);
            c.args(args);
            c
        }
    };
    c.env_clear().envs(env).stdin(Stdio::null()).stdout(f.try_clone()?).stderr(f);
    c.spawn().with_context(|| format!("lancement de {cmd}"))
}

fn wait_for(path: &std::path::Path, secs: u64) -> bool {
    for _ in 0..secs * 10 {
        if path.exists() {
            return true;
        }
        thread::sleep(Duration::from_millis(100));
    }
    false
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let transport = match args.iter().position(|a| a == "--transport").and_then(|i| args.get(i + 1)) {
        Some(t) if t.starts_with("unix:") => Transport::Unix(PathBuf::from(&t[5..])),
        Some(t) if t == "vsock" => Transport::Vsock,
        _ => bail!("usage : silo-agent --transport unix:<dossier> | vsock"),
    };
    let in_vm = matches!(transport, Transport::Vsock);

    // 1. Configuration.
    let mut ctrl = None;
    for _ in 0..100 {
        match transport.connect(PORT_CONTROL) {
            Ok(c) => {
                ctrl = Some(c);
                break;
            }
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
    let mut ctrl = ctrl.ok_or_else(|| anyhow!("canal de contrôle injoignable"))?;
    ctrl.write_all(b"{\"hello\":1}\n")?;
    let mut line = String::new();
    BufReader::new(ctrl.split()?).read_line(&mut line)?;
    let cfg: AgentConfig = serde_json::from_str(&line).context("configuration reçue illisible")?;
    eprintln!("silo-agent : configuration reçue pour le silo {}", cfg.silo_id);
    // Toute erreur part vers l'hôte (refus ISO-BOOT avec la cause) et sur la console de la VM.
    let r = run_silo(&transport, &mut ctrl, &cfg);
    if let Err(e) = &r {
        eprintln!("silo-agent : ÉCHEC : {e:#}");
        let _ = writeln!(ctrl, "{}", serde_json::json!({ "error": format!("{e:#}") }));
    }
    if in_vm {
        let _ = Command::new("systemctl").arg("poweroff").status();
    }
    r
}

/// Racine en lecture seule : l'agent monte lui-même ce qui doit être inscriptible, en mémoire.
fn prepare_vm_fs() -> Result<()> {
    run("mount", &["-t", "tmpfs", "-o", "nodev,nosuid,mode=1777,size=25%", "tmpfs", "/tmp"]).context("/tmp en mémoire")?;
    run("mount", &["-t", "tmpfs", "-o", "nodev,nosuid,mode=0755,size=1M", "tmpfs", "/home"]).context("/home en mémoire")?;
    std::fs::create_dir_all("/home/silo").context("création de /home/silo")?;
    for d in ["/tmp/.X11-unix", "/tmp/.ICE-unix"] {
        std::fs::create_dir_all(d)?;
        std::fs::set_permissions(d, std::os::unix::fs::PermissionsExt::from_mode(0o1777))?;
    }
    Ok(())
}

fn run_silo(transport: &Transport, ctrl: &mut Box<dyn Duplex>, cfg: &AgentConfig) -> Result<()> {
    // --guest-test : comportement de l'invité (montages en mémoire, compte silo) sur transport unix,
    // pour essayer l'image dans un conteneur en lecture seule (tests de Koduck uniquement).
    let in_vm = matches!(transport, Transport::Vsock) || std::env::args().any(|a| a == "--guest-test");

    // 2. Disque de travail (VM).
    let user = if in_vm {
        prepare_vm_fs()?;
        match &cfg.work_key {
            Some(k) => setup_vm_work_disk(k).context("disque chiffré du silo épinglé")?,
            // Éphémère : tout en mémoire, rien d'inscriptible ne survit à la VM.
            None => run("mount", &["-t", "tmpfs", "-o", "nodev,nosuid,size=40%,mode=0700,uid=1000,gid=1000", "tmpfs", "/home/silo"]).context("dossier du silo en mémoire")?,
        }
        Some("silo")
    } else {
        None
    };

    // 3. Écran virtuel à la taille de l'identité, clavier de l'identité.
    let rundir = match transport {
        Transport::Unix(d) => d.clone(),
        Transport::Vsock => PathBuf::from("/run/koduck"),
    };
    std::fs::create_dir_all(&rundir)?;
    if in_vm {
        let _ = Command::new("chown").args(["silo:silo", &rundir.display().to_string()]).status();
    }
    let mut base_env: BTreeMap<String, String> = BTreeMap::new();
    base_env.insert("PATH".into(), "/usr/bin:/bin".into());
    base_env.insert("HOME".into(), "/home/silo".into());
    base_env.insert("TZ".into(), cfg.timezone.clone());
    base_env.insert("LANG".into(), "C.UTF-8".into());
    base_env.insert("DISPLAY".into(), ":1".into());
    let mut xvfb = spawn_logged(
        "Xvfb",
        &[":1".into(), "-screen".into(), "0".into(), format!("{}x{}x{}", cfg.screen_width, cfg.screen_height, cfg.color_depth.max(24)), "-nolisten".into(), "tcp".into(), "-noreset".into()],
        &base_env,
        user,
    )?;
    if !wait_for(std::path::Path::new("/tmp/.X11-unix/X1"), 10) {
        let _ = xvfb.kill();
        bail!("Xvfb n'a pas démarré (écran {}x{})", cfg.screen_width, cfg.screen_height);
    }
    let layout = cfg.keyboard.split('(').next().unwrap_or("us").to_string();
    let _ = Command::new("setxkbmap").args(["-display", ":1", &layout]).env_clear().envs(&base_env).status();

    // 4 et 5. Réseau du silo et sonde.
    serve_socks(transport.clone())?;
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    serve_probe(tx)?;

    // 6. Affichage.
    let vnc_sock = rundir.join("vnc.sock");
    let _x11vnc = spawn_logged(
        "x11vnc",
        // -rfbport 0 : aucun port TCP (rien que le socket Unix, invisible des pages).
        // Pas de -localhost : x11vnc refuse alors tout client du socket Unix après la version RFB.
        &["-display".into(), ":1".into(), "-unixsock".into(), vnc_sock.display().to_string(), "-rfbport".into(), "0".into(), "-forever".into(), "-shared".into(), "-nopw".into(), "-quiet".into()],
        &base_env,
        user,
    );
    serve_display(transport, vnc_sock)?;

    // Moteur.
    for (path, content) in &cfg.launch.files {
        let p = PathBuf::from(path);
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(&p, content)?;
        if in_vm {
            let _ = Command::new("chown").args(["-R", "silo:silo", "/home/silo"]).status();
        }
    }
    let mut env = base_env.clone();
    env.extend(cfg.launch.env.clone());
    let font_os = env.remove("KODUCK_FONT_OS");
    let program = locate_engine(&cfg.launch.program)?;
    // Polices : uniquement celles du système annoncé, livrées avec le moteur (jamais celles de l'image).
    if let Some(os) = font_os {
        if let Some(conf) = font_config(std::path::Path::new(&program), &os, &rundir)? {
            env.insert("FONTCONFIG_FILE".into(), conf);
        }
    }
    // Sortie du moteur dans un fichier en mémoire : en cas d'échec, sa fin part dans le refus.
    let engine_log = rundir.join("moteur.log");
    let mut engine = spawn_engine(&program, &cfg.launch.args, &env, user, &engine_log)?;
    // Le moteur ne doit pas mourir aussitôt : sinon, c'est un échec de démarrage.
    thread::sleep(Duration::from_millis(3000));
    if let Some(st) = engine.try_wait()? {
        let _ = xvfb.kill();
        let out = std::fs::read_to_string(&engine_log).unwrap_or_default();
        let lines: Vec<&str> = out.lines().filter(|l| !l.trim().is_empty()).collect();
        let tail = lines[lines.len().saturating_sub(12)..].join("\n");
        eprintln!("silo-agent : sortie du moteur :\n{out}");
        if out.contains("No usable sandbox") {
            bail!("Chromium refuse de démarrer sans son bac à sable : le noyau invité n'autorise pas les espaces de noms utilisateur (CONFIG_USER_NS). Koduck ne le lance jamais sans (--no-sandbox). Sortie :\n{tail}");
        }
        bail!("le moteur {} s'est arrêté au démarrage ({st}). Sa sortie :\n{tail}", cfg.launch.program);
    }
    writeln!(ctrl, "{}", serde_json::json!({ "ready": 1 }))?;
    eprintln!("silo-agent : silo prêt");

    // Rapport de sonde → hôte (un seul suffit ; les suivants sont ignorés par l'hôte s'ils sont identiques).
    let mut ctrl2 = ctrl.split()?;
    thread::spawn(move || {
        for body in rx {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                let _ = writeln!(ctrl2, "{}", serde_json::json!({ "probe": v }));
            }
        }
    });

    let st = engine.wait()?;
    let _ = writeln!(ctrl, "{}", serde_json::json!({ "exit": st.code(), "silo": cfg.silo_id }));
    let _ = xvfb.kill();
    Ok(())
}
