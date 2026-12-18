//! Gestionnaire de silos : la seule pièce qui connaît les quatre modules.
//! Ordre imposé à la création : bilan d'hôte → route → moteur → identité → bilan complet →
//! démarrage → sonde → navigation. Tout refus est motivé et journalisé ; aucun repli.

use crate::audit::Journal;
use crate::config::Config;
use crate::engines::{self, EngineLaunch};
use crate::identity::{self, Constraints, Dataset};
use crate::isolation::{ns::NsBackend, vm::VmBackend, AgentConfig, DisplayEndpoint, IsolationBackend, SandboxHandle, SandboxSpec};
use crate::net::{self, exit, relay::Relay};
use crate::policy::{self, Policy};
use crate::risk::{self, RiskReport};
use crate::types::*;
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NewSilo {
    pub chain: Option<String>,
    pub country: Option<String>,
    pub engine: Option<String>,
    /// Nom d'épinglage : le silo garde son identité, sa route et son dossier.
    pub pin: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pinned {
    pub name: String,
    pub identity: Identity,
    pub chain: String,
    pub session: String,
    pub created: u64,
}

pub struct Silo {
    pub id: String,
    pub state: SiloState,
    pub identity: Identity,
    pub plan: RoutePlan,
    pub relay: Relay,
    pub handle: Option<SandboxHandle>,
    pub facts: Facts,
    pub findings: Vec<Finding>,
    pub exit_ip: Option<String>,
    pub probe: Option<ProbeReport>,
    pub pinned: Option<String>,
    pub created: u64,
    pub launch: EngineLaunch,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiloView {
    pub id: String,
    pub state: SiloState,
    pub engine: EngineId,
    pub os_claim: String,
    pub screen: String,
    pub country: String,
    pub chain: String,
    pub exit_ip: Option<String>,
    pub pinned: Option<String>,
    pub created: u64,
    pub risk: RiskReport,
    pub display: Option<DisplayEndpoint>,
    pub flows: u64,
}

pub struct Manager {
    pub cfg: Config,
    pub policy: Policy,
    pub dataset: Dataset,
    pub journal: Journal,
    pub backend: Box<dyn IsolationBackend>,
    pub silos: Mutex<BTreeMap<String, Arc<Mutex<Silo>>>>,
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
    rr_counts: Mutex<BTreeMap<EngineId, usize>>,
}

/// Démarrage d'un silo, vu par le canal de contrôle.
#[derive(Default)]
struct Boot {
    hello: bool,
    ready: bool,
    error: Option<String>,
}

/// Résultat d'un refus : la liste des constats bloquants, lisible telle quelle.
#[derive(Debug)]
pub struct Refusal(pub Vec<Finding>);

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for x in &self.0 {
            writeln!(f, "REFUS  {}  {}", x.rule, x.fact)?;
            writeln!(f, "       {}", x.consequence)?;
            if let Some(r) = &x.remedy {
                writeln!(f, "       Que faire : {r}")?;
            }
        }
        write!(f, "       Aucun silo n'a été créé.")
    }
}
impl std::error::Error for Refusal {}

fn mem_free_mb() -> Option<f64> {
    let t = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = t.lines().find(|l| l.starts_with("MemAvailable:"))?;
    let kb: f64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb / 1024.0)
}

fn host_cores() -> u32 {
    std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(2)
}

fn new_id() -> String {
    let b: [u8; 4] = rand::random();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Manager {
    pub fn new(cfg: Config, agent: PathBuf) -> Result<Manager> {
        let policy = policy::effective(&cfg)?;
        let dataset = Dataset::embedded()?;
        let state_dir = crate::paths::state_dir();
        let runtime_dir = crate::paths::runtime_dir();
        crate::paths::private_dir(&state_dir)?;
        crate::paths::private_dir(&runtime_dir)?;
        let journal = Journal::open(&state_dir)?;
        let backend: Box<dyn IsolationBackend> = match cfg.backend()? {
            IsolationLevel::Ns => Box::new(NsBackend::detect(agent)),
            IsolationLevel::Vm => {
                let v = &cfg.isolation.vm;
                Box::new(VmBackend {
                    cloud_hypervisor: v.cloud_hypervisor.clone().filter(|p| p.exists()).or_else(|| crate::isolation::which("cloud-hypervisor")),
                    kernel: v.kernel.clone(),
                    images: [(v.image_firefox.clone(), v.image_firefox_sha256.clone()), (v.image_chromium.clone(), v.image_chromium_sha256.clone())]
                        .into_iter()
                        .filter_map(|(p, h)| p.map(|p| (p, h)))
                        .collect(),
                    kernel_sha256: v.kernel_sha256.clone(),
                    work_disk_mb: 2048,
                })
            }
        };
        journal.append("demarrage", None, json!({ "version": env!("CARGO_PKG_VERSION"), "profil": policy.profile.name(), "regles": policy::RULES_VERSION }))?;
        Ok(Manager { cfg, policy, dataset, journal, backend, silos: Mutex::new(BTreeMap::new()), state_dir, runtime_dir, rr_counts: Mutex::new(BTreeMap::new()) })
    }

    /// Moteurs réellement disponibles pour ce backend.
    pub fn available_engines(&self) -> Vec<EngineId> {
        let mut out = Vec::new();
        for e in [EngineId::Camoucat, EngineId::Camouwolf] {
            if policy::engine_is_experimental(e) && !self.policy.allow_experimental_engines {
                continue;
            }
            let ok = match self.backend.level() {
                IsolationLevel::Ns => self.engine_host_path(e).map(|p| p.exists()).unwrap_or(false),
                IsolationLevel::Vm => self.image_for(e).map(|p| p.exists()).unwrap_or(false),
            };
            if ok {
                out.push(e);
            }
        }
        out
    }

    fn engine_host_path(&self, e: EngineId) -> Option<PathBuf> {
        match e {
            EngineId::Camoucat => self.cfg.engines.camoucat_path.clone(),
            EngineId::Camouwolf => self.cfg.engines.camouwolf_path.clone(),
        }
    }

    fn image_for(&self, e: EngineId) -> Option<PathBuf> {
        match e {
            EngineId::Camoucat => self.cfg.isolation.vm.image_firefox.clone(),
            EngineId::Camouwolf => self.cfg.isolation.vm.image_chromium.clone(),
        }
    }

    /// Faits de l'hôte, sans créer de silo (`koduck doctor`).
    pub fn host_facts(&self) -> Facts {
        let mut f = Facts::new();
        fact(&mut f, "host.root", unsafe { libc::geteuid() } == 0);
        if let Some(m) = mem_free_mb() {
            fact(&mut f, "host.mem_free_mb", m.round());
        }
        fact(&mut f, "isolation.level", self.backend.level().name());
        for x in self.backend.facts() {
            f.insert(x.key.clone(), x);
        }
        let engines = self.available_engines();
        fact(&mut f, "engines.available", engines.iter().map(|e| e.name()).collect::<Vec<_>>());
        fact(&mut f, "engines.monoculture", engines.len() < 2);
        f
    }

    fn refuse(&self, silo: Option<&str>, findings: Vec<Finding>) -> anyhow::Error {
        let blocking: Vec<Finding> = findings.into_iter().filter(|f| f.blocking).collect();
        let _ = self.journal.append("refus", silo, json!({ "regles": blocking.iter().map(|f| &f.rule).collect::<Vec<_>>() }));
        anyhow::Error::new(Refusal(blocking))
    }

    pub fn doctor(&self) -> (Facts, Vec<Finding>) {
        let f = self.host_facts();
        let out = policy::evaluate(&self.policy, &f).into_iter().filter(|x| x.rule.starts_with("HOST") || x.rule.starts_with("ISO") || x.rule.starts_with("ENG") || x.rule == "EMP-MONO").collect();
        (f, out)
    }

    pub fn create(self: &Arc<Self>, req: NewSilo) -> Result<SiloView> {
        let id = new_id();
        let mut rng = rand::thread_rng();
        let p = &self.policy;

        // Épinglé : identité et route figées, relues sur disque.
        let pinned: Option<Pinned> = match &req.pin {
            Some(name) => self.load_pin(name)?,
            None => None,
        };

        // 1. Bilan d'hôte.
        let mut facts = self.host_facts();
        let pre = policy::evaluate(p, &facts);
        let host_block: Vec<Finding> = pre.into_iter().filter(|f| f.blocking && (f.rule.starts_with("HOST") || f.rule.starts_with("ISO") || f.rule.starts_with("ENG"))).collect();
        if !host_block.is_empty() {
            return Err(self.refuse(Some(&id), host_block));
        }

        // 2. Route.
        let chain = pinned.as_ref().map(|x| x.chain.clone()).or(req.chain.clone());
        let plan = net::plan(&self.cfg, chain.as_deref(), &id, pinned.as_ref().map(|x| x.session.as_str()), &mut rng)?;
        fact(&mut facts, "route.direct", plan.is_direct());
        fact(&mut facts, "route.operators", plan.operator_count());
        if plan.independent_operators {
            declared(&mut facts, "route.independent", true);
        }
        declared(&mut facts, "route.exit_type", plan.exit_type.clone());

        // 3. Moteur.
        let available = self.available_engines();
        let engine = if let Some(pin) = &pinned {
            pin.identity.engine
        } else if let Some(e) = &req.engine {
            let e = EngineId::parse(e).ok_or_else(|| anyhow!("moteur inconnu : {e}"))?;
            if policy::engine_is_experimental(e) && !p.allow_experimental_engines {
                bail!("refus : {} est expérimental, interdit par le profil {}", e.name(), p.profile.name());
            }
            e
        } else {
            let counts = self.rr_counts.lock().unwrap().clone();
            engines::pick(&available, &self.cfg.engines.selection, self.cfg.fixed_engine()?, &counts, &mut rng)
                .ok_or_else(|| anyhow!("aucun moteur disponible pour le backend {} (voir koduck doctor)", self.backend.level().name()))?
        };
        if !available.contains(&engine) {
            bail!("moteur {} non disponible ici (binaire ou image absent)", engine.name());
        }
        fact(&mut facts, "engine.id", engine.name());

        // 4. Sortie : vérifiée AVANT de tirer l'identité (elle conditionne la langue et le fuseau).
        let mut exit_ip = None;
        if p.require_exit_check || !plan.is_direct() {
            match exit::exit_ip(&plan, p.allow_direct) {
                Ok(ip) => {
                    let key = exit::ledger_key(&self.state_dir)?;
                    let ledger = exit::ExitLedger::load(&self.state_dir.join("exits.json"));
                    let open_same = self.silos.lock().unwrap().values().any(|s| s.lock().unwrap().exit_ip.as_deref() == Some(ip.as_str()));
                    // Un épinglé retrouve volontairement sa propre IP collante : seul le registre l'exempte.
                    let reused = open_same || (p.exit_reuse_hours > 0 && pinned.is_none() && ledger.reused(&key, &ip, crate::paths::now(), p.exit_reuse_hours));
                    fact(&mut facts, "exit.verified", true);
                    fact(&mut facts, "exit.reused", reused);
                    exit_ip = Some(ip);
                }
                Err(e) => {
                    fact(&mut facts, "exit.verified", false);
                    fact(&mut facts, "exit.error", e.to_string());
                }
            }
        }
        let net_block: Vec<Finding> = policy::evaluate(p, &facts).into_iter().filter(|f| f.blocking).collect();
        if !net_block.is_empty() {
            return Err(self.refuse(Some(&id), net_block));
        }

        // 5. Identité, conditionnée par le moteur et le pays.
        let identity = match &pinned {
            Some(pin) => pin.identity.clone(),
            None => {
                let taken = self
                    .silos
                    .lock()
                    .unwrap()
                    .values()
                    .map(|s| {
                        let s = s.lock().unwrap();
                        (s.identity.screen.width, s.identity.screen.height, s.identity.gpu_renderer.clone())
                    })
                    .collect();
                let c = Constraints {
                    engine,
                    engine_major: engines::info(engine).major,
                    os_claim: self.cfg.identity.os_claim.clone(),
                    country: req.country.clone().unwrap_or_else(|| self.cfg.identity.country.clone()),
                    rare_threshold: p.rare_threshold,
                    max_cores: host_cores(),
                    taken,
                };
                identity::draw(&self.dataset, &c, &mut rng)?
            }
        };
        let incoherent = identity::check(&identity);
        if !incoherent.is_empty() {
            bail!("identité incohérente, tirage rejeté : {}", incoherent.join(" ; "));
        }
        fact(&mut facts, "identity.os_claim", identity.os_claim.clone());
        fact(&mut facts, "identity.guest_os", "Linux");
        fact(&mut facts, "identity.software_gl", true);
        fact(&mut facts, "identity.frequency", identity.frequency);
        fact(&mut facts, "usage.audio", false);
        fact(&mut facts, "probe.pending", true);
        if req.pin.is_some() {
            // Le dossier (ns) ou la clé du disque (vm) d'un épinglé est sur le disque de l'hôte.
            fact(&mut facts, "pin.plaintext", true);
        }
        if engine == EngineId::Camouwolf {
            fact(&mut facts, "engine.brand", "Chromium");
        }
        let findings = policy::evaluate(p, &facts);
        if findings.iter().any(|f| f.blocking) {
            return Err(self.refuse(Some(&id), findings));
        }

        // 6. Préparation du silo.
        let program = match self.backend.level() {
            IsolationLevel::Ns => self.engine_host_path(engine).unwrap().display().to_string(),
            IsolationLevel::Vm => engines::info(engine).guest_program.to_string(),
        };
        let launch = engines::render(&identity, &program);
        let home = match &req.pin {
            Some(name) => {
                let d = self.state_dir.join("pinned").join(name).join("home");
                crate::paths::private_dir(&d)?;
                Some(d)
            }
            None => None,
        };
        let spec = SandboxSpec {
            silo_id: id.clone(),
            dir: self.runtime_dir.join("silos").join(&id),
            // Mémoire demandée dans la configuration, jamais sous le plancher du profil.
            memory_mb: self.cfg.isolation.memory_mb.max(p.min_memory_mb),
            vcpus: identity.cores.min(host_cores()),
            image: self.image_for(engine),
            engine_dir: self.engine_host_path(engine).and_then(|p| p.parent().map(|d| d.to_path_buf())),
            persistent_home: home,
        };
        let mut handle = self.backend.create(spec)?;
        let relay = Relay::start(&handle.socks_socket, plan.clone(), p.allow_direct, p.block_known_logins)?;
        let work_key = match (&req.pin, self.backend.level()) {
            (Some(name), IsolationLevel::Vm) => {
                let k = crate::paths::secret(&self.state_dir.join("pinned").join(name).join("disk.key"), 32)?;
                Some(k.iter().map(|b| format!("{b:02x}")).collect())
            }
            _ => None,
        };
        let agent_cfg = AgentConfig {
            silo_id: id.clone(),
            transport: match self.backend.level() {
                IsolationLevel::Ns => "unix:/run/silo".into(),
                IsolationLevel::Vm => "vsock".into(),
            },
            launch: launch.clone(),
            screen_width: engines::display_size(&identity).0,
            screen_height: engines::display_size(&identity).1,
            color_depth: identity.screen.color_depth,
            timezone: identity.timezone.clone(),
            keyboard: identity.keyboard.clone(),
            locale: identity.locale.clone(),
            audio: false,
            work_key,
        };

        let silo = Arc::new(Mutex::new(Silo {
            id: id.clone(),
            state: SiloState::Demarrage,
            identity: identity.clone(),
            plan: plan.clone(),
            relay,
            handle: None,
            facts,
            findings,
            exit_ip: exit_ip.clone(),
            probe: None,
            pinned: req.pin.clone(),
            created: crate::paths::now(),
            launch,
        }));
        let boot = Arc::new(Mutex::new(Boot::default()));
        self.serve_control(&handle.control_socket, agent_cfg, silo.clone(), boot.clone())?;
        if let Err(e) = self.backend.start(&mut handle) {
            silo.lock().unwrap().state = SiloState::Ferme;
            silo.lock().unwrap().relay.close();
            let _ = self.backend.destroy(handle);
            return Err(e.context("démarrage du silo"));
        }
        // Pas de silo annoncé tant que l'agent n'a pas pris sa configuration : sinon, refus.
        if let Err(why) = self.wait_boot(&mut handle, &boot) {
            let logs = self.keep_failure_logs(&id, &handle.spec.dir);
            silo.lock().unwrap().state = SiloState::Ferme;
            silo.lock().unwrap().relay.close();
            let _ = self.backend.destroy(handle);
            let f = Finding {
                rule: "ISO-BOOT".into(),
                axis: Axis::Isolation,
                grade: Grade::E,
                blocking: true,
                fact: why,
                consequence: "le silo n'a pas démarré : rien ne serait isolé ni vérifié".into(),
                remedy: Some(format!("koduck silo logs {id} (journaux gardés dans {})", logs.display())),
            };
            return Err(self.refuse(Some(&id), vec![f]));
        }
        silo.lock().unwrap().handle = Some(handle);
        silo.lock().unwrap().state = SiloState::Verification;
        self.silos.lock().unwrap().insert(id.clone(), silo.clone());
        *self.rr_counts.lock().unwrap().entry(engine).or_default() += 1;

        if let Some(ip) = &exit_ip {
            let key = exit::ledger_key(&self.state_dir)?;
            let path = self.state_dir.join("exits.json");
            let mut l = exit::ExitLedger::load(&path);
            l.record(&key, ip, crate::paths::now());
            l.save(&path)?;
        }
        if let Some(name) = &req.pin {
            if pinned.is_none() {
                self.save_pin(&Pinned { name: name.clone(), identity: identity.clone(), chain: plan.chain.clone(), session: plan.session.clone(), created: crate::paths::now() })?;
            }
        }
        self.journal.append(
            "silo_cree",
            Some(&id),
            json!({
                "moteur": engine.name(), "os": identity.os_claim, "ecran": format!("{}x{}", identity.screen.width, identity.screen.height),
                "pays": identity.country, "chaine": plan.chain, "operateurs": plan.operator_count(), "isolation": self.backend.level().name(),
                "epingle": req.pin, "jeu": identity.dataset,
            }),
        )?;
        self.spawn_watch(silo.clone());
        let view = self.view(&silo.lock().unwrap());
        Ok(view)
    }

    /// Attend que l'agent du silo demande sa configuration. VM : jusqu'à 120 s (KVM imbriqué est lent).
    fn wait_boot(&self, h: &mut SandboxHandle, boot: &Mutex<Boot>) -> std::result::Result<(), String> {
        let limit = match self.backend.level() {
            IsolationLevel::Vm => 120,
            IsolationLevel::Ns => 30,
        };
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_secs(limit) {
            {
                let b = boot.lock().unwrap();
                if let Some(e) = &b.error {
                    return Err(format!("l'agent du silo a échoué : {e}"));
                }
                if b.ready {
                    return Ok(());
                }
            }
            if let Some(c) = h.child.as_mut() {
                if let Ok(Some(st)) = c.try_wait() {
                    let tail = std::fs::read_to_string(h.spec.dir.join("vmm.log")).unwrap_or_default();
                    let last: Vec<&str> = tail.lines().filter(|l| !l.trim().is_empty()).collect();
                    let last = last.iter().skip(last.len().saturating_sub(4)).cloned().collect::<Vec<_>>().join(" | ");
                    return Err(format!("le processus du silo s'est arrêté ({st}){}", if last.is_empty() { String::new() } else { format!(" : {last}") }));
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let b = boot.lock().unwrap();
        Err(if b.hello {
            format!("l'agent du silo a reçu sa configuration mais n'est pas prêt après {limit} s")
        } else {
            format!("l'agent du silo ne s'est pas annoncé en {limit} s")
        })
    }

    /// Copie les journaux d'un silo qui n'a pas démarré (le dossier du silo est détruit ensuite).
    fn keep_failure_logs(&self, id: &str, dir: &Path) -> PathBuf {
        let d = self.state_dir.join("echecs").join(id);
        if crate::paths::private_dir(&d).is_ok() {
            for f in ["vmm.log", "serial.log"] {
                let _ = std::fs::copy(dir.join(f), d.join(f));
            }
        }
        d
    }

    /// Canal de contrôle : envoie sa configuration à l'agent, reçoit le rapport de sonde.
    fn serve_control(self: &Arc<Self>, path: &Path, cfg: AgentConfig, silo: Arc<Mutex<Silo>>, boot: Arc<Mutex<Boot>>) -> Result<()> {
        let _ = std::fs::remove_file(path);
        let l = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        let me = self.clone();
        std::thread::spawn(move || {
            for conn in l.incoming() {
                let Ok(conn) = conn else { continue };
                let mut w = match conn.try_clone() {
                    Ok(w) => w,
                    Err(_) => continue,
                };
                let r = BufReader::new(conn);
                for line in r.lines() {
                    let Ok(line) = line else { break };
                    let Ok(msg) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
                    if msg.get("hello").is_some() {
                        let _ = writeln!(w, "{}", serde_json::to_string(&cfg).unwrap());
                        boot.lock().unwrap().hello = true;
                    } else if msg.get("ready").is_some() {
                        boot.lock().unwrap().ready = true;
                    } else if let Some(p) = msg.get("probe") {
                        if let Ok(report) = serde_json::from_value::<ProbeReport>(p.clone()) {
                            me.on_probe(&silo, report);
                        }
                    } else if let Some(e) = msg.get("error") {
                        boot.lock().unwrap().error = Some(e.as_str().map(String::from).unwrap_or_else(|| e.to_string()));
                        let id = silo.lock().unwrap().id.clone();
                        let _ = me.journal.append("agent_erreur", Some(&id), json!({ "erreur": e }));
                    }
                }
                if silo.lock().unwrap().state == SiloState::Ferme {
                    break;
                }
            }
        });
        Ok(())
    }

    /// Compare ce que la sonde a mesuré à l'identité voulue.
    pub fn compare_probe(id: &Identity, exit_ip: Option<&str>, r: &ProbeReport) -> Vec<String> {
        let mut bad = Vec::new();
        let ua = identity::user_agent(id);
        if r.user_agent.as_deref() != Some(ua.as_str()) {
            bad.push(format!("userAgent {:?}", r.user_agent));
        }
        if r.platform.as_deref() != Some(id.platform.as_str()) {
            bad.push(format!("platform {:?}", r.platform));
        }
        if r.timezone.as_deref() != Some(id.timezone.as_str()) {
            bad.push(format!("fuseau {:?}", r.timezone));
        }
        if r.screen_width != Some(id.screen.width) || r.screen_height != Some(id.screen.height) {
            bad.push(format!("écran {:?}x{:?}", r.screen_width, r.screen_height));
        }
        if r.hardware_concurrency != Some(id.cores) {
            bad.push(format!("cœurs {:?}", r.hardware_concurrency));
        }
        // Camoucat reçoit la liste entière (locale:all) ; Camouwolf, pour l'instant, la langue principale.
        let langs_ok = if id.engine == EngineId::Camoucat { r.languages == id.languages } else { r.languages.first() == id.languages.first() };
        if !langs_ok {
            bad.push(format!("langues {:?}", r.languages));
        }
        if let Some(al) = &r.accept_language {
            // « fr-FR,fr;q=0.8,en-US;q=0.5 » : même ordre que navigator.languages.
            let header: Vec<&str> = al.split(',').map(|x| x.split(';').next().unwrap_or("").trim()).filter(|x| !x.is_empty()).collect();
            let seen: Vec<&str> = r.languages.iter().map(String::as_str).collect();
            if header != seen {
                bad.push(format!("Accept-Language {al:?} différent de navigator.languages"));
            }
        }
        if let (Some(seen), Some(want)) = (&r.webgl_renderer, &id.gpu_renderer) {
            if seen != want {
                bad.push(format!("WebGL {seen:?}"));
            }
        }
        if let Some(d) = r.color_depth {
            if d != id.screen.color_depth {
                bad.push(format!("profondeur de couleur {d}"));
            }
        }
        if let Some(d) = r.device_pixel_ratio {
            if (d - id.device_pixel_ratio).abs() > 0.01 {
                bad.push(format!("devicePixelRatio {d}"));
            }
        }
        if let Some(fonts) = &r.fonts {
            // Polices propres à un système : celles de l'OS annoncé doivent être là, les autres non.
            let (must, never): (&[&str], &[&str]) = match id.os_claim.as_str() {
                "Windows" => (&["Segoe UI", "Calibri"], &["Helvetica Neue", "Menlo", "Cantarell", "Ubuntu"]),
                "macOS" => (&["Helvetica Neue", "Menlo"], &["Segoe UI", "Calibri", "Cantarell", "Ubuntu"]),
                _ => (&[], &["Segoe UI", "Calibri", "Helvetica Neue", "Menlo"]),
            };
            for f in must {
                if fonts.get(*f) == Some(&false) {
                    bad.push(format!("police {f} absente pour {}", id.os_claim));
                }
            }
            for f in never {
                if fonts.get(*f) == Some(&true) {
                    bad.push(format!("police {f} visible pour {}", id.os_claim));
                }
            }
        }
        if let (Some(seen), Some(exit)) = (&r.ip_seen, exit_ip) {
            if seen != exit {
                bad.push("IP vue par la page différente de la sortie vérifiée".into());
            }
        }
        bad
    }

    fn on_probe(&self, silo: &Arc<Mutex<Silo>>, mut report: ProbeReport) {
        let mut s = silo.lock().unwrap();
        // Deux envois : la mesure locale tout de suite, puis la même avec l'IP vue. Une mesure
        // sans IP ne doit pas effacer une IP déjà reçue.
        if report.ip_seen.is_none() {
            if let Some(prev) = &s.probe {
                report.ip_seen = prev.ip_seen.clone();
            }
        }
        let bad = Self::compare_probe(&s.identity, s.exit_ip.as_deref(), &report);
        s.facts.remove("probe.pending");
        fact(&mut s.facts, "probe.match", bad.is_empty());
        if !bad.is_empty() {
            fact(&mut s.facts, "probe.mismatch", bad.join(", "));
        }
        fact(&mut s.facts, "probe.webdriver", report.webdriver.unwrap_or(false));
        s.probe = Some(report);
        s.findings = policy::evaluate(&self.policy, &s.facts);
        let blocking = s.findings.iter().any(|f| f.blocking);
        let id = s.id.clone();
        let _ = self.journal.append("sonde", Some(&id), json!({ "conforme": bad.is_empty(), "ecarts": bad }));
        if blocking {
            s.state = SiloState::Quarantaine;
            s.relay.close();
            let _ = self.journal.append("quarantaine", Some(&id), json!({ "cause": "sonde" }));
        } else if s.state == SiloState::Verification {
            s.state = SiloState::Navigation;
        }
    }

    /// Réévaluation périodique : la chaîne répond-elle, l'IP a-t-elle changé, une page de
    /// connexion a-t-elle été visitée ?
    fn spawn_watch(self: &Arc<Self>, silo: Arc<Mutex<Silo>>) {
        let me = self.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(me.policy.recheck_secs));
            let (plan, old_ip, state, id) = {
                let s = silo.lock().unwrap();
                (s.plan.clone(), s.exit_ip.clone(), s.state, s.id.clone())
            };
            if matches!(state, SiloState::Ferme | SiloState::Quarantaine) {
                return;
            }
            let now_ip = exit::exit_ip(&plan, me.policy.allow_direct);
            let mut s = silo.lock().unwrap();
            if s.state == SiloState::Ferme {
                return;
            }
            match now_ip {
                Ok(ip) => {
                    fact(&mut s.facts, "exit.verified", true);
                    if old_ip.as_deref() != Some(ip.as_str()) {
                        let _ = me.journal.append("sortie_changee", Some(&id), json!({}));
                        s.exit_ip = Some(ip);
                    }
                }
                Err(_) => fact(&mut s.facts, "exit.verified", false),
            }
            if s.relay.stats.login_seen.load(Ordering::SeqCst) {
                fact(&mut s.facts, "usage.login_seen", true);
            }
            s.findings = policy::evaluate(&me.policy, &s.facts);
            let worst = s.findings.iter().map(|f| f.grade).max().unwrap_or(Grade::A);
            if me.policy.profile == Profile::Maximal && (worst == Grade::E || s.findings.iter().any(|f| f.blocking)) {
                s.state = SiloState::Quarantaine;
                s.relay.close();
                let _ = me.journal.append("quarantaine", Some(&id), json!({ "cause": "reevaluation" }));
                return;
            }
        });
    }

    pub fn view(&self, s: &Silo) -> SiloView {
        let mut findings = s.findings.clone();
        if s.facts.get("engine.brand").is_some() {
            findings.push(Finding {
                rule: "EMP-BRAND".into(),
                axis: Axis::Empreinte,
                grade: Grade::C,
                blocking: false,
                fact: "Camouwolf annonce la marque Chromium, pas Google Chrome".into(),
                consequence: "Peu de vrais utilisateurs de bureau ont la marque Chromium seule : la foule est petite".into(),
                remedy: None,
            });
        }
        SiloView {
            id: s.id.clone(),
            state: s.state,
            engine: s.identity.engine,
            os_claim: s.identity.os_claim.clone(),
            screen: format!("{}x{}", s.identity.screen.width, s.identity.screen.height),
            country: s.identity.country.clone(),
            chain: s.plan.chain.clone(),
            exit_ip: s.exit_ip.clone(),
            pinned: s.pinned.clone(),
            created: s.created,
            risk: risk::score(&findings),
            display: s.handle.as_ref().map(|h| h.display.clone()),
            flows: s.relay.stats.flows.load(Ordering::Relaxed),
        }
    }

    pub fn list(&self) -> Vec<SiloView> {
        self.silos.lock().unwrap().values().map(|s| self.view(&s.lock().unwrap())).collect()
    }

    pub fn get(&self, id: &str) -> Option<SiloView> {
        self.silos.lock().unwrap().get(id).map(|s| self.view(&s.lock().unwrap()))
    }

    pub fn close(&self, id: &str) -> Result<serde_json::Value> {
        let silo = self.silos.lock().unwrap().remove(id).ok_or_else(|| anyhow!("silo inconnu : {id}"))?;
        let mut s = silo.lock().unwrap();
        s.state = SiloState::Ferme;
        s.relay.close();
        let report = match s.handle.take() {
            Some(h) => serde_json::to_value(self.backend.destroy(h)?)?,
            None => json!({}),
        };
        if let Some(c) = self.rr_counts.lock().unwrap().get_mut(&s.identity.engine) {
            *c = c.saturating_sub(1);
        }
        self.journal.append("silo_detruit", Some(id), report.clone())?;
        Ok(report)
    }

    pub fn close_all(&self) {
        let ids: Vec<String> = self.silos.lock().unwrap().keys().cloned().collect();
        for id in ids {
            let _ = self.close(&id);
        }
    }

    fn pin_path(&self, name: &str) -> Result<PathBuf> {
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            bail!("nom d'épinglage invalide (lettres, chiffres, - et _)");
        }
        Ok(self.state_dir.join("pinned").join(name).join("pin.json"))
    }

    fn load_pin(&self, name: &str) -> Result<Option<Pinned>> {
        let p = self.pin_path(name)?;
        match std::fs::read_to_string(&p) {
            Ok(t) => Ok(Some(serde_json::from_str(&t)?)),
            Err(_) => Ok(None),
        }
    }

    fn save_pin(&self, pin: &Pinned) -> Result<()> {
        let p = self.pin_path(&pin.name)?;
        crate::paths::write_private(&p, serde_json::to_string_pretty(pin)?.as_bytes())
    }

    pub fn pins(&self) -> Vec<Pinned> {
        let dir = self.state_dir.join("pinned");
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                if let Ok(t) = std::fs::read_to_string(e.path().join("pin.json")) {
                    if let Ok(p) = serde_json::from_str(&t) {
                        out.push(p);
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{draw, Constraints};
    use rand::SeedableRng;

    #[test]
    fn probe_comparison() {
        let ds = Dataset::embedded().unwrap();
        let id = draw(
            &ds,
            &Constraints { engine: EngineId::Camoucat, engine_major: 159, os_claim: "auto".into(), country: "FR".into(), rare_threshold: 0.005, max_cores: 16, taken: vec![] },
            &mut rand::rngs::StdRng::seed_from_u64(9),
        )
        .unwrap();
        let good = ProbeReport {
            user_agent: Some(identity::user_agent(&id)),
            platform: Some(id.platform.clone()),
            languages: id.languages.clone(),
            timezone: Some(id.timezone.clone()),
            screen_width: Some(id.screen.width),
            screen_height: Some(id.screen.height),
            hardware_concurrency: Some(id.cores),
            webdriver: Some(false),
            webgl_renderer: id.gpu_renderer.clone(),
            ip_seen: Some("1.2.3.4".into()),
            color_depth: Some(id.screen.color_depth),
            device_pixel_ratio: Some(id.device_pixel_ratio),
            phase: Some("ip".into()),
            fonts: None,
            accept_language: Some(id.languages.iter().enumerate().map(|(i, l)| if i == 0 { l.clone() } else { format!("{l};q=0.{}", 9 - i) }).collect::<Vec<_>>().join(",")),
        };
        assert!(Manager::compare_probe(&id, Some("1.2.3.4"), &good).is_empty());
        let mut bad = good.clone();
        bad.timezone = Some("UTC".into());
        bad.ip_seen = Some("9.9.9.9".into());
        assert_eq!(Manager::compare_probe(&id, Some("1.2.3.4"), &bad).len(), 2);
        let mut gl = good.clone();
        gl.webgl_renderer = Some("llvmpipe (LLVM 19.1.7, 256 bits)".into());
        gl.device_pixel_ratio = Some(id.device_pixel_ratio + 1.0);
        let out = Manager::compare_probe(&id, Some("1.2.3.4"), &gl);
        assert_eq!(out.len(), if id.gpu_renderer.is_some() { 2 } else { 1 }, "{out:?}");
        // Première mesure (sans IP) : pas d'écart d'IP.
        let mut local = good.clone();
        local.ip_seen = None;
        assert!(Manager::compare_probe(&id, Some("1.2.3.4"), &local).is_empty());
        let mut al = good.clone();
        al.accept_language = Some("en-US,en;q=0.5".into());
        assert_eq!(Manager::compare_probe(&id, Some("1.2.3.4"), &al).len(), 1);
    }
}
