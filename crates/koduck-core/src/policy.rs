//! Politique compilée et bilan de conformité.
//!
//! Les seuils de chaque profil sont des constantes de ce fichier : la configuration
//! utilisateur peut les durcir, jamais les affaiblir. Chaque règle a un identifiant
//! stable (affiché à l'utilisateur et écrit au journal) et un test qui la déclenche.

use crate::config::Config;
use crate::types::*;
use anyhow::{bail, Result};
use serde::Serialize;
use serde_json::Value;

/// Version des règles : change dès qu'un seuil ou une note change.
pub const RULES_VERSION: &str = "2026.12-1";

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Policy {
    pub profile: Profile,
    pub min_isolation: IsolationLevel,
    pub allow_direct: bool,
    pub min_operators: usize,
    pub require_independent: bool,
    pub allow_experimental_engines: bool,
    pub rare_threshold: f64,
    pub allow_audio: bool,
    pub clipboard_explicit: bool,
    pub block_known_logins: bool,
    pub exit_reuse_hours: u32,
    pub min_memory_mb: u32,
    pub recheck_secs: u64,
    pub require_image_hashes: bool,
    pub require_probe_match: bool,
    pub require_exit_check: bool,
}

/// Politique compilée d'un profil.
pub const fn compiled(profile: Profile) -> Policy {
    match profile {
        Profile::Maximal => Policy {
            profile,
            min_isolation: IsolationLevel::Vm,
            allow_direct: false,
            min_operators: 2,
            require_independent: true,
            allow_experimental_engines: false,
            rare_threshold: 0.005,
            allow_audio: false,
            clipboard_explicit: true,
            block_known_logins: true,
            exit_reuse_hours: 24,
            min_memory_mb: 768,
            recheck_secs: 60,
            require_image_hashes: true,
            require_probe_match: true,
            require_exit_check: true,
        },
        Profile::Fort => Policy {
            profile,
            min_isolation: IsolationLevel::Ns,
            allow_direct: false,
            min_operators: 1,
            require_independent: false,
            allow_experimental_engines: true,
            rare_threshold: 0.002,
            allow_audio: false,
            clipboard_explicit: true,
            block_known_logins: true,
            exit_reuse_hours: 6,
            min_memory_mb: 512,
            recheck_secs: 120,
            require_image_hashes: false,
            require_probe_match: true,
            require_exit_check: true,
        },
        Profile::Standard => Policy {
            profile,
            min_isolation: IsolationLevel::Ns,
            allow_direct: true,
            min_operators: 0,
            require_independent: false,
            allow_experimental_engines: true,
            rare_threshold: 0.0,
            allow_audio: true,
            clipboard_explicit: false,
            block_known_logins: false,
            exit_reuse_hours: 0,
            min_memory_mb: 384,
            recheck_secs: 300,
            require_image_hashes: false,
            require_probe_match: false,
            require_exit_check: false,
        },
    }
}

/// Politique effective : la politique compilée, durcie par la configuration.
/// Toute valeur plus faible est un refus qui nomme la règle.
pub fn effective(cfg: &Config) -> Result<Policy> {
    let profile = cfg.profile()?;
    let mut p = compiled(profile);
    let tag = match profile {
        Profile::Maximal => "MAX",
        Profile::Fort => "FORT",
        Profile::Standard => "STD",
    };

    let backend = cfg.backend()?;
    if backend < p.min_isolation {
        bail!(
            "refus : isolation.backend = {} est interdit par la règle {tag}-ISO-01 (le profil {} exige {})",
            backend.name(),
            profile.name(),
            p.min_isolation.name()
        );
    }
    p.min_isolation = p.min_isolation.max(backend);

    if cfg.isolation.memory_mb < p.min_memory_mb {
        bail!(
            "refus : isolation.memory_mb = {} est sous le plancher {} de la règle {tag}-ISO-02",
            cfg.isolation.memory_mb,
            p.min_memory_mb
        );
    }
    p.min_memory_mb = cfg.isolation.memory_mb;

    if let Some(t) = cfg.identity.rare_threshold {
        if t < p.rare_threshold {
            bail!("refus : identity.rare_threshold = {t} est sous le seuil {} de la règle {tag}-EMP-01", p.rare_threshold);
        }
        p.rare_threshold = t;
    }

    if let Some(a) = cfg.usage.audio {
        if a && !p.allow_audio {
            bail!("refus : usage.audio = true est interdit par la règle {tag}-USE-01");
        }
        p.allow_audio = p.allow_audio && a;
    }
    if let Some(c) = &cfg.usage.clipboard {
        if c == "shared" && p.clipboard_explicit {
            bail!("refus : usage.clipboard = shared est interdit par la règle {tag}-USE-02");
        }
        p.clipboard_explicit = p.clipboard_explicit || c == "explicit";
    }
    if let Some(b) = cfg.usage.block_known_logins {
        if !b && p.block_known_logins {
            bail!("refus : usage.block_known_logins = false est interdit par la règle {tag}-USE-03");
        }
        p.block_known_logins = p.block_known_logins || b;
    }

    if let Some(e) = cfg.fixed_engine()? {
        if engine_is_experimental(e) && !p.allow_experimental_engines {
            bail!(
                "refus : engines.fixed = {} est un moteur expérimental, interdit par la règle {tag}-ENG-01",
                e.name()
            );
        }
    }

    // Chaîne par défaut : vérifiée ici pour échouer tôt, et de nouveau à chaque silo.
    if let Some(name) = &cfg.network.default_chain {
        if let Some(ch) = cfg.network.chains.iter().find(|c| &c.name == name) {
            if ch.hops.is_empty() && !p.allow_direct {
                bail!("refus : la chaîne {name} est directe, interdite par la règle {tag}-NET-01");
            }
        } else {
            bail!("network.default_chain = {name} ne correspond à aucune chaîne");
        }
    } else if !p.allow_direct {
        bail!("refus : aucune chaîne réseau définie ; le profil {} interdit la connexion directe ({tag}-NET-01)", profile.name());
    }
    Ok(p)
}

/// Camouwolf : 7 commits, « attendez-vous à des manques » (constaté le 17/12/2026).
pub fn engine_is_experimental(e: EngineId) -> bool {
    matches!(e, EngineId::Camouwolf)
}

fn b(facts: &Facts, k: &str) -> Option<bool> {
    facts.get(k).and_then(|f| f.value.as_bool())
}
fn n(facts: &Facts, k: &str) -> Option<f64> {
    facts.get(k).and_then(|f| f.value.as_f64())
}
fn s<'a>(facts: &'a Facts, k: &str) -> Option<&'a str> {
    facts.get(k).and_then(|f| f.value.as_str())
}

struct Ctx<'a> {
    f: &'a Facts,
    out: Vec<Finding>,
}

impl Ctx<'_> {
    #[allow(clippy::too_many_arguments)]
    fn push(&mut self, rule: &str, axis: Axis, grade: Grade, blocking: bool, fact: String, consequence: &str, remedy: Option<&str>) {
        self.out.push(Finding {
            rule: rule.into(),
            axis,
            grade,
            blocking,
            fact,
            consequence: consequence.into(),
            remedy: remedy.map(|r| r.into()),
        });
    }
}

/// Évalue toutes les règles sur les faits connus. Un fait absent n'est jamais supposé bon :
/// pour une règle bloquante, il compte comme un échec.
pub fn evaluate(p: &Policy, facts: &Facts) -> Vec<Finding> {
    let mut c = Ctx { f: facts, out: Vec::new() };
    let max = p.profile == Profile::Maximal;

    // ---------- Hôte ----------
    if b(c.f, "host.root") == Some(true) {
        c.push("HOST-ROOT", Axis::Hote, Grade::D, p.profile >= Profile::Fort, "koduck tourne en root".into(),
            "Un défaut de koduck donnerait la machine entière", Some("Lancer koduck sous un compte ordinaire ou dédié"));
    }
    if let Some(free) = n(c.f, "host.mem_free_mb") {
        let need = (p.min_memory_mb as f64) * 1.3;
        if free < need {
            c.push("HOST-MEM", Axis::Hote, Grade::C, true, format!("mémoire disponible {free:.0} Mo < {need:.0} Mo nécessaires"),
                "Le silo serait tué par manque de mémoire, ou la machine figerait", Some("Fermer un silo ou d'autres applications"));
        }
    }
    if b(c.f, "pin.plaintext") == Some(true) {
        c.push("HOST-PIN-PLAIN", Axis::Hote, Grade::C, false, "profil épinglé stocké en clair (dossier 0700)".into(),
            "Une saisie du disque révèle l'historique de ce silo", Some("Chiffrer le dossier personnel (LUKS) ; chiffrement propre prévu en 3.x"));
    }

    // ---------- Isolation ----------
    let level = s(c.f, "isolation.level").and_then(IsolationLevel::parse);
    match level {
        None => c.push("ISO-UNKNOWN", Axis::Isolation, Grade::E, true, "niveau d'isolation inconnu".into(),
            "Impossible de garantir le cloisonnement", None),
        Some(l) if l < p.min_isolation => c.push("ISO-LEVEL", Axis::Isolation, Grade::E, true,
            format!("isolation {} < {} exigé", l.name(), p.min_isolation.name()),
            "Le profil exige une isolation plus forte", Some("Installer KVM et Cloud Hypervisor, ou changer de profil")),
        Some(IsolationLevel::Ns) => c.push("ISO-NS", Axis::Isolation, Grade::B, false, "bac à sable bubblewrap, sans interface réseau".into(),
            "Le noyau de l'hôte est partagé : un exploit noyau traverse le silo", None),
        Some(IsolationLevel::Vm) => {}
    }
    if level == Some(IsolationLevel::Vm) {
        if b(c.f, "host.kvm") != Some(true) {
            c.push("ISO-KVM", Axis::Isolation, Grade::E, true, "/dev/kvm absent ou inaccessible".into(),
                "Pas de micro-VM possible", Some("Activer la virtualisation (BIOS) et ajouter l'utilisateur au groupe kvm"));
        }
        if b(c.f, "host.cloud_hypervisor") != Some(true) {
            c.push("ISO-VMM", Axis::Isolation, Grade::E, true, "cloud-hypervisor introuvable".into(),
                "Pas de micro-VM possible", Some("Installer cloud-hypervisor et renseigner isolation.vm.cloud_hypervisor"));
        }
        if b(c.f, "vm.kernel_present") == Some(false) {
            c.push("ISO-KERNEL", Axis::Isolation, Grade::E, true, "noyau invité introuvable".into(),
                "Pas de micro-VM possible", Some("Construire l'image (guest/build.sh) et renseigner isolation.vm.kernel"));
        }
        match b(c.f, "vm.images_verified") {
            Some(true) => {}
            Some(false) => c.push("ISO-IMG", Axis::Isolation, Grade::E, true, "image invitée ou noyau : empreinte SHA-256 différente de l'attendue".into(),
                "L'image a pu être modifiée", Some("Reconstruire l'image (guest/build.sh) et mettre à jour l'empreinte")),
            None => c.push("ISO-IMG-UNPINNED", Axis::Isolation, Grade::C, p.require_image_hashes, "empreintes des images non déclarées".into(),
                "Rien ne prouve que l'image lancée est celle qui a été construite", Some("Renseigner isolation.vm.*_sha256")),
        }
    }
    if level == Some(IsolationLevel::Ns) && b(c.f, "host.bwrap") != Some(true) {
        c.push("ISO-BWRAP", Axis::Isolation, Grade::E, true, "bubblewrap (bwrap) introuvable".into(),
            "Pas de bac à sable possible", Some("sudo apt install bubblewrap"));
    }

    // ---------- Réseau ----------
    let direct = b(c.f, "route.direct").unwrap_or(true);
    if direct {
        c.push("NET-DIRECT", Axis::Reseau, Grade::E, !p.allow_direct, "connexion directe : le site voit l'IP réelle".into(),
            "Tous les silos partagent votre IP", Some("Utiliser une chaîne avec Tor ou un proxy"));
    } else {
        let ops = n(c.f, "route.operators").unwrap_or(0.0) as usize;
        if ops < p.min_operators {
            c.push("NET-OPS", Axis::Reseau, Grade::D, true, format!("{ops} opérateur(s) dans la chaîne, {} exigé(s)", p.min_operators),
                "Un seul opérateur voit à la fois votre IP et vos destinations", Some("Ajouter un second saut indépendant (ex. Tor puis proxy)"));
        } else if ops == 1 {
            c.push("NET-ONE-OP", Axis::Reseau, Grade::B, false, "un seul opérateur entre vous et le site".into(),
                "Cet opérateur peut relier votre IP à vos destinations", None);
        }
        if p.require_independent && ops >= 2 && b(c.f, "route.independent") != Some(true) {
            c.push("NET-INDEP", Axis::Reseau, Grade::C, true, "indépendance des opérateurs non déclarée".into(),
                "Deux sauts du même opérateur valent un seul saut", Some("Déclarer independent_of si c'est vrai"));
        }
        match s(c.f, "route.exit_type") {
            Some("datacenter") => c.push("NET-EXIT-DC", Axis::Reseau, Grade::C, false, "sortie déclarée hébergeur".into(),
                "Beaucoup de sites traitent ces IP comme suspectes", None),
            Some("tor") => c.push("NET-EXIT-TOR", Axis::Reseau, Grade::B, false, "sortie Tor".into(),
                "Anonyme mais souvent bloquée ou soumise à des captchas", None),
            Some("unknown") | None => c.push("NET-EXIT-UNK", Axis::Reseau, Grade::B, false, "type de sortie non déclaré".into(),
                "Le type d'IP de sortie n'est pas connu", Some("Renseigner exit_type pour le dernier opérateur")),
            _ => {}
        }
        match b(c.f, "exit.verified") {
            Some(true) => {}
            Some(false) => c.push("NET-EXIT-FAIL", Axis::Reseau, Grade::E, p.require_exit_check,
                match s(c.f, "exit.error") {
                    Some(e) => format!("la sortie n'a pas pu être vérifiée par la chaîne ({e})"),
                    None => "la sortie n'a pas pu être vérifiée par la chaîne".into(),
                },
                "La chaîne est peut-être coupée ou mal configurée", Some("Diagnostic saut par saut : koduck net check")),
            None => c.push("NET-EXIT-UNCHECKED", Axis::Reseau, Grade::C, p.require_exit_check, "sortie non vérifiée".into(),
                "L'IP vue par les sites n'est pas connue", None),
        }
        if b(c.f, "exit.reused") == Some(true) {
            c.push("NET-EXIT-REUSE", Axis::Reseau, Grade::D, p.exit_reuse_hours > 0,
                format!("IP de sortie déjà utilisée par un autre silo dans les {} h", p.exit_reuse_hours.max(24)),
                "Deux silos partagent une IP : un site peut les relier", Some("Utiliser {session} dans l'identifiant du proxy"));
        }
    }

    // ---------- Empreinte ----------
    if let Some(e) = s(c.f, "engine.id").and_then(EngineId::parse) {
        if engine_is_experimental(e) {
            c.push("EMP-ENG-EXP", Axis::Empreinte, Grade::C, !p.allow_experimental_engines, format!("moteur {} expérimental", e.name()),
                "Masquage incomplet possible, peu de recul", Some("Utiliser camoucat pour ce silo"));
        }
    }
    if c.f.get("engines.available").and_then(|f| f.value.as_array()).map(|a| a.is_empty()).unwrap_or(false) {
        c.push("ENG-NONE", Axis::Empreinte, Grade::E, true, "aucun moteur disponible (binaire ou image absent)".into(),
            "Aucun silo ne peut démarrer", Some("Renseigner engines.camoucat_path (ns) ou isolation.vm.image_firefox (vm)"));
    } else if b(c.f, "engines.monoculture") == Some(true) {
        c.push("EMP-MONO", Axis::Empreinte, Grade::B, false, "un seul moteur disponible pour tous les silos".into(),
            "Les silos partagent les particularités d'un même moteur", Some("Installer le second moteur"));
    }
    if let (Some(claim), Some(guest)) = (s(c.f, "identity.os_claim"), s(c.f, "identity.guest_os")) {
        if !claim.eq_ignore_ascii_case(guest) {
            c.push("EMP-OS-01", Axis::Empreinte, Grade::B, false, format!("{claim} annoncé, système réel {guest}"),
                "Des tests fins (polices, maths, ordre des API) peuvent voir l'écart", None);
        }
    }
    if b(c.f, "identity.software_gl") == Some(true) {
        c.push("EMP-GPU-02", Axis::Empreinte, Grade::B, false, "rendu WebGL logiciel (pas de GPU dans le silo)".into(),
            "Un anti-fraude peut en conclure « machine virtuelle »", None);
    }
    if let Some(fq) = n(c.f, "identity.frequency") {
        if fq < p.rare_threshold {
            c.push("EMP-RARE", Axis::Empreinte, Grade::D, true, format!("combinaison rare ({:.3} % de sa foule)", fq * 100.0),
                "Être rare, c'est être reconnaissable", None);
        }
    }
    if b(c.f, "identity.duplicate") == Some(true) {
        c.push("EMP-DUP", Axis::Empreinte, Grade::D, true, "même écran + GPU qu'un autre silo ouvert".into(),
            "Deux silos se ressemblent assez pour être reliés", None);
    }
    match b(c.f, "probe.match") {
        Some(true) => {}
        Some(false) => {
            let what = s(c.f, "probe.mismatch").unwrap_or("?").to_string();
            c.push("EMP-PROBE", Axis::Empreinte, Grade::D, p.require_probe_match, format!("la sonde mesure autre chose que l'identité voulue : {what}"),
                "Le silo ne ressemble pas à ce qu'il annonce", None);
        }
        None => {
            if c.f.contains_key("probe.pending") {
                c.push("EMP-PROBE-WAIT", Axis::Empreinte, Grade::C, false, "sonde interne pas encore reçue".into(),
                    "L'empreinte réelle n'est pas encore vérifiée",
                    Some("Laisser la page « Vérification du silo » s'afficher 2 secondes, puis relancer koduck silo risk"));
            }
        }
    }
    if b(c.f, "probe.webdriver") == Some(true) {
        c.push("EMP-WEBDRIVER", Axis::Empreinte, Grade::E, true, "navigator.webdriver = true".into(),
            "Le silo s'annonce comme automatisé", None);
    }

    // ---------- Usage ----------
    if b(c.f, "usage.audio") == Some(true) && !p.allow_audio {
        c.push("USE-AUDIO", Axis::Usage, Grade::C, true, "audio actif".into(), "Le profil interdit l'audio", None);
    }
    if b(c.f, "usage.login_seen") == Some(true) {
        c.push("USE-LOGIN", Axis::Usage, Grade::D, false, "page de connexion d'un service connu visitée".into(),
            "Un compte nominatif relie ce silo à vous", None);
    }

    let _ = max;
    c.out
}

/// Ce que le score ne mesure pas : affiché en permanence, même avec A partout.
pub const NOT_PROTECTED: &[&str] = &[
    "les horaires d'ouverture et d'activité des silos",
    "votre comportement (frappe, souris, style d'écriture)",
    "vos comptes : se connecter relie le silo à vous",
    "un adversaire qui observe tout le réseau, ou un hôte compromis",
];

pub fn blocking(findings: &[Finding]) -> Vec<&Finding> {
    findings.iter().filter(|f| f.blocking).collect()
}

pub fn to_value(p: &Policy) -> Value {
    serde_json::to_value(p).unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn base_cfg() -> Config {
        Config::parse(crate::config::EXAMPLE).unwrap()
    }

    #[test]
    fn maximal_refuses_ns() {
        let mut c = base_cfg();
        c.isolation.backend = "ns".into();
        let e = effective(&c).unwrap_err().to_string();
        assert!(e.contains("MAX-ISO-01"), "{e}");
    }

    #[test]
    fn maximal_refuses_low_memory() {
        let mut c = base_cfg();
        c.isolation.memory_mb = 512;
        assert!(effective(&c).unwrap_err().to_string().contains("MAX-ISO-02"));
    }

    #[test]
    fn maximal_refuses_lower_rarity() {
        let mut c = base_cfg();
        c.identity.rare_threshold = Some(0.001);
        assert!(effective(&c).unwrap_err().to_string().contains("MAX-EMP-01"));
    }

    #[test]
    fn maximal_refuses_audio_clipboard_logins() {
        let mut c = base_cfg();
        c.usage.audio = Some(true);
        assert!(effective(&c).unwrap_err().to_string().contains("MAX-USE-01"));
        let mut c = base_cfg();
        c.usage.clipboard = Some("shared".into());
        assert!(effective(&c).unwrap_err().to_string().contains("MAX-USE-02"));
        let mut c = base_cfg();
        c.usage.block_known_logins = Some(false);
        assert!(effective(&c).unwrap_err().to_string().contains("MAX-USE-03"));
    }

    #[test]
    fn maximal_refuses_experimental_engine() {
        let mut c = base_cfg();
        c.engines.selection = "fixed".into();
        c.engines.fixed = Some("camouwolf".into());
        assert!(effective(&c).unwrap_err().to_string().contains("MAX-ENG-01"));
    }

    #[test]
    fn maximal_refuses_direct_chain() {
        let mut c = base_cfg();
        c.network.chains.push(crate::config::ChainCfg { name: "d".into(), hops: vec![] });
        c.network.default_chain = Some("d".into());
        assert!(effective(&c).unwrap_err().to_string().contains("MAX-NET-01"));
    }

    #[test]
    fn config_can_tighten() {
        let mut c = base_cfg();
        c.isolation.memory_mb = 2048;
        c.identity.rare_threshold = Some(0.01);
        let p = effective(&c).unwrap();
        assert_eq!(p.min_memory_mb, 2048);
        assert_eq!(p.rare_threshold, 0.01);
    }

    fn good_facts() -> Facts {
        let mut f = Facts::new();
        fact(&mut f, "host.root", false);
        fact(&mut f, "host.mem_free_mb", 8000);
        fact(&mut f, "isolation.level", "vm");
        fact(&mut f, "host.kvm", true);
        fact(&mut f, "host.cloud_hypervisor", true);
        fact(&mut f, "vm.images_verified", true);
        fact(&mut f, "route.direct", false);
        fact(&mut f, "route.operators", 2);
        declared(&mut f, "route.independent", true);
        declared(&mut f, "route.exit_type", "residential");
        fact(&mut f, "exit.verified", true);
        fact(&mut f, "engine.id", "camoucat");
        fact(&mut f, "identity.frequency", 0.02);
        f
    }

    #[test]
    fn good_maximal_has_no_blocking() {
        let p = compiled(Profile::Maximal);
        let out = evaluate(&p, &good_facts());
        assert!(blocking(&out).is_empty(), "{out:?}");
    }

    #[test]
    fn each_blocking_rule_fires() {
        let p = compiled(Profile::Maximal);
        let cases: Vec<(&str, Box<dyn Fn(&mut Facts)>)> = vec![
            ("HOST-ROOT", Box::new(|f| fact(f, "host.root", true))),
            ("HOST-MEM", Box::new(|f| fact(f, "host.mem_free_mb", 100))),
            ("ISO-LEVEL", Box::new(|f| fact(f, "isolation.level", "ns"))),
            ("ISO-KVM", Box::new(|f| fact(f, "host.kvm", false))),
            ("ISO-VMM", Box::new(|f| fact(f, "host.cloud_hypervisor", false))),
            ("ISO-IMG", Box::new(|f| fact(f, "vm.images_verified", false))),
            ("ISO-IMG-UNPINNED", Box::new(|f| { f.remove("vm.images_verified"); })),
            ("ISO-KERNEL", Box::new(|f| fact(f, "vm.kernel_present", false))),
            ("ENG-NONE", Box::new(|f| fact(f, "engines.available", serde_json::json!([])))),
            ("NET-DIRECT", Box::new(|f| fact(f, "route.direct", true))),
            ("NET-OPS", Box::new(|f| fact(f, "route.operators", 1))),
            ("NET-INDEP", Box::new(|f| { f.remove("route.independent"); })),
            ("NET-EXIT-FAIL", Box::new(|f| fact(f, "exit.verified", false))),
            ("NET-EXIT-UNCHECKED", Box::new(|f| { f.remove("exit.verified"); })),
            ("NET-EXIT-REUSE", Box::new(|f| fact(f, "exit.reused", true))),
            ("EMP-ENG-EXP", Box::new(|f| fact(f, "engine.id", "camouwolf"))),
            ("EMP-RARE", Box::new(|f| fact(f, "identity.frequency", 0.0001))),
            ("EMP-DUP", Box::new(|f| fact(f, "identity.duplicate", true))),
            ("EMP-PROBE", Box::new(|f| fact(f, "probe.match", false))),
            ("EMP-WEBDRIVER", Box::new(|f| fact(f, "probe.webdriver", true))),
            ("USE-AUDIO", Box::new(|f| fact(f, "usage.audio", true))),
        ];
        for (rule, mutate) in cases {
            let mut f = good_facts();
            mutate(&mut f);
            let out = evaluate(&p, &f);
            assert!(out.iter().any(|x| x.rule == rule && x.blocking), "{rule} n'a pas bloqué : {out:?}");
        }
    }

    #[test]
    fn standard_allows_direct() {
        let p = compiled(Profile::Standard);
        let mut f = good_facts();
        fact(&mut f, "route.direct", true);
        fact(&mut f, "isolation.level", "ns");
        fact(&mut f, "host.bwrap", true);
        let out = evaluate(&p, &f);
        assert!(blocking(&out).is_empty(), "{out:?}");
        assert!(out.iter().any(|x| x.rule == "NET-DIRECT" && x.grade == Grade::E));
    }
}
