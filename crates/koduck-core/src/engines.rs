//! Pilotes de moteur : traduisent une identité en lancement concret (programme, arguments,
//! environnement, fichiers). Ils ne choisissent rien.
//!
//! Les deux moteurs de la famille Camou lisent l'identité dans les variables
//! d'environnement CAMOU_CONFIG_1..N (JSON découpé), jamais dans argv
//! (vérifié dans camoucore 0.8.3, camouwolf/src/switches.js et camoucat/src/utils.js).
//! Aucun pilote n'active d'automatisation (pas de Juggler, pas de CDP, pas de Playwright).

use crate::identity::user_agent;
use crate::types::{EngineId, Identity};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// Adresse du point SOCKS local servi par silo-agent dans le silo.
pub const SILO_SOCKS: &str = "127.0.0.1:1080";
/// Page de sonde servie par silo-agent dans le silo (hors proxy : boucle locale).
pub const PROBE_URL: &str = "http://127.0.0.1:8899/";
/// Dossier personnel du silo, dans le bac à sable comme dans la VM.
pub const SILO_HOME: &str = "/home/silo";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EngineLaunch {
    pub engine: EngineId,
    pub program: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    /// Fichiers à écrire avant le lancement (chemin dans le silo → contenu).
    pub files: BTreeMap<String, String>,
}

/// Entrée du catalogue.
#[derive(Debug, Clone, Serialize)]
pub struct EngineInfo {
    pub id: EngineId,
    pub major: u32,
    pub experimental: bool,
    /// Chemin du binaire dans l'image invitée.
    pub guest_program: &'static str,
    pub guest_image: &'static str,
    pub notes: &'static str,
}

/// Catalogue figé avec la version 3.0.0. Une mise à jour de moteur = une nouvelle image
/// et une nouvelle entrée, jamais un remplacement silencieux.
pub fn catalog() -> Vec<EngineInfo> {
    vec![
        EngineInfo {
            id: EngineId::Camoucat,
            major: 159,
            experimental: false,
            guest_program: "/opt/camoucat/camoucat-bin",
            guest_image: "guest-firefox",
            notes: "Camoucat v159.0-beta.48 (Firefox 159), configuration CAMOU_CONFIG/CAMOU_PREFS",
        },
        EngineInfo {
            id: EngineId::Camouwolf,
            major: 158,
            experimental: true,
            guest_program: "/opt/camouwolf/camouwolf",
            guest_image: "guest-chromium",
            notes: "Camouwolf v158.0.8127.36-alpha.2 (Chromium 158), Linux x86_64 seulement, annonce la marque Chromium et non Google Chrome",
        },
    ]
}

pub fn info(id: EngineId) -> EngineInfo {
    catalog().into_iter().find(|e| e.id == id).expect("moteur au catalogue")
}

/// Poids de tirage. Hors maximal, la famille Chromium domine le bureau (environ deux tiers) ;
/// le poids reste modéré tant que Camouwolf est expérimental.
pub fn pick(available: &[EngineId], selection: &str, fixed: Option<EngineId>, open_counts: &BTreeMap<EngineId, usize>, rng: &mut impl Rng) -> Option<EngineId> {
    if available.is_empty() {
        return None;
    }
    match selection {
        "fixed" => fixed.filter(|f| available.contains(f)),
        "round-robin" => available.iter().copied().min_by_key(|e| (open_counts.get(e).copied().unwrap_or(0), *e)),
        _ => {
            let w = |e: &EngineId| match e {
                EngineId::Camoucat => 0.6,
                EngineId::Camouwolf => 0.4,
            };
            let total: f64 = available.iter().map(w).sum();
            let mut x = rng.gen_range(0.0..total);
            for e in available {
                x -= w(e);
                if x <= 0.0 {
                    return Some(*e);
                }
            }
            available.last().copied()
        }
    }
}

fn chunk_env(prefix: &str, data: &str, env: &mut BTreeMap<String, String>) {
    let chars: Vec<char> = data.chars().collect();
    for (i, c) in chars.chunks(32000).enumerate() {
        env.insert(format!("{prefix}_{}", i + 1), c.iter().collect());
    }
}

fn common_config(id: &Identity) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("navigator.userAgent".into(), json!(user_agent(id)));
    m.insert("navigator.platform".into(), json!(id.platform));
    m.insert("navigator.hardwareConcurrency".into(), json!(id.cores));
    m.insert("navigator.maxTouchPoints".into(), json!(0));
    m.insert("navigator.languages".into(), json!(id.languages));
    m.insert("screen.width".into(), json!(id.screen.width));
    m.insert("screen.height".into(), json!(id.screen.height));
    m.insert("screen.availWidth".into(), json!(id.screen.avail_width));
    m.insert("screen.availHeight".into(), json!(id.screen.avail_height));
    m.insert("screen.colorDepth".into(), json!(id.screen.color_depth));
    m.insert("screen.pixelDepth".into(), json!(id.screen.color_depth));
    m.insert("window.devicePixelRatio".into(), json!(id.device_pixel_ratio));
    // Fenêtre agrandie à l'espace disponible, comme sur un poste réel : Xvfb n'a pas de
    // gestionnaire de fenêtres, Camoucat dimensionne la fenêtre d'après ces clés.
    // 86 px de barres (onglets + adresse), mesurés par camoucore (BROWSER_CHROME_HEIGHT).
    m.insert("window.outerWidth".into(), json!(id.screen.avail_width));
    m.insert("window.outerHeight".into(), json!(id.screen.avail_height));
    m.insert("window.innerWidth".into(), json!(id.screen.avail_width));
    m.insert("window.innerHeight".into(), json!(id.screen.avail_height.saturating_sub(86)));
    m.insert("window.screenX".into(), json!(0));
    m.insert("window.screenY".into(), json!(0));
    m.insert("timezone".into(), json!(id.timezone));
    if let Some(v) = &id.gpu_vendor {
        m.insert("webGl:vendor".into(), json!(v));
    }
    if let Some(r) = &id.gpu_renderer {
        m.insert("webGl:renderer".into(), json!(r));
    }
    m
}

/// Préférences Firefox : proxy du silo, DNS distant, aucun trafic de fond.
fn firefox_prefs() -> String {
    let (host, port) = SILO_SOCKS.split_once(':').unwrap();
    let prefs: &[(&str, Value)] = &[
        ("network.proxy.type", json!(1)),
        ("network.proxy.socks", json!(host)),
        ("network.proxy.socks_port", json!(port.parse::<u16>().unwrap())),
        ("network.proxy.socks_version", json!(5)),
        ("network.proxy.socks_remote_dns", json!(true)),
        ("network.proxy.no_proxies_on", json!("")),
        ("network.proxy.allow_hijacking_localhost", json!(false)),
        ("network.trr.mode", json!(5)),
        ("network.dns.disablePrefetch", json!(true)),
        ("network.prefetch-next", json!(false)),
        ("network.predictor.enabled", json!(false)),
        ("network.http.speculative-parallel-limit", json!(0)),
        ("network.captive-portal-service.enabled", json!(false)),
        ("network.connectivity-service.enabled", json!(false)),
        ("media.peerconnection.ice.proxy_only", json!(true)),
        ("app.update.enabled", json!(false)),
        ("app.normandy.enabled", json!(false)),
        ("datareporting.policy.dataSubmissionEnabled", json!(false)),
        ("toolkit.telemetry.enabled", json!(false)),
        ("browser.safebrowsing.malware.enabled", json!(false)),
        ("browser.safebrowsing.phishing.enabled", json!(false)),
        ("browser.safebrowsing.downloads.remote.enabled", json!(false)),
        ("extensions.update.enabled", json!(false)),
        ("extensions.getAddons.cache.enabled", json!(false)),
        ("browser.places.speculativeConnect.enabled", json!(false)),
        ("browser.urlbar.speculativeConnect.enabled", json!(false)),
        ("browser.startup.homepage", json!(PROBE_URL)),
        ("browser.shell.checkDefaultBrowser", json!(false)),
        ("media.gmp-manager.updateEnabled", json!(false)),
        ("media.gmp-provider.enabled", json!(false)),
        ("privacy.resistFingerprinting", json!(false)),
        ("privacy.fingerprintingProtection", json!(false)),
    ];
    prefs
        .iter()
        .map(|(k, v)| format!("user_pref(\"{k}\", {v});\n"))
        .collect()
}

pub fn render(id: &Identity, program: &str) -> EngineLaunch {
    let mut env = BTreeMap::new();
    let mut files = BTreeMap::new();
    let mut cfg = common_config(id);
    let args;
    match id.engine {
        EngineId::Camoucat => {
            if let Some(o) = &id.oscpu {
                cfg.insert("navigator.oscpu".into(), json!(o));
            }
            cfg.insert("navigator.language".into(), json!(id.locale));
            let (lang, region) = id.locale.split_once('-').unwrap_or((&id.locale, ""));
            cfg.insert("locale:language".into(), json!(lang));
            cfg.insert("locale:region".into(), json!(region));
            // Liste complète (navigator.languages et Accept-Language) : sans elle, Camoucat
            // n'annonce que la langue principale, ce qu'un Firefox réel fait rarement.
            cfg.insert("locale:all".into(), json!(id.languages.join(", ")));
            let profile = format!("{SILO_HOME}/profile");
            files.insert(format!("{profile}/user.js"), firefox_prefs());
            args = vec!["--no-remote".into(), "--profile".into(), profile, PROBE_URL.into()];
        }
        EngineId::Camouwolf => {
            if let Some(m) = id.device_memory {
                cfg.insert("navigator.deviceMemory".into(), json!(m));
            }
            cfg.insert("locale:intl".into(), json!(id.locale));
            cfg.insert("network:ipv4Only".into(), json!(true));
            // Jeton de bruit canvas propre au silo (Brave-like farbling dans Camouwolf).
            cfg.insert("canvas:farblingToken".into(), json!(id.noise_seed));
            args = vec![
                format!("--user-data-dir={SILO_HOME}/profile"),
                format!("--proxy-server=socks5://{SILO_SOCKS}"),
                // Résolution DNS par le proxy uniquement : aucun nom n'est résolu dans le silo.
                "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".into(),
                "--no-first-run".into(),
                "--no-default-browser-check".into(),
                "--disable-background-networking".into(),
                "--disable-component-update".into(),
                "--disable-sync".into(),
                "--disable-features=HttpsFirstBalancedModeAutoEnable,OptimizationHints,MediaRouter,Translate".into(),
                "--webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
                // Langue : Chromium sert navigator.languages ET Accept-Language d'une même
                // préférence, que --accept-lang fixe (comme camoucore) ; --lang = interface.
                format!("--lang={}", id.locale),
                format!("--accept-lang={}", id.languages.join(",")),
                // Pas de GPU dans le silo : WebGL par SwiftShader (livré avec Camouwolf),
                // que Chromium bloque sans ce drapeau. Le moteur annonce le GPU de l'identité.
                "--use-gl=angle".into(),
                "--use-angle=swiftshader".into(),
                "--enable-unsafe-swiftshader".into(),
                // Canvas 2D sur le processeur : le même rendu quel que soit le moteur graphique.
                "--disable-accelerated-2d-canvas".into(),
                // Fenêtre = espace disponible de l'identité (pas de gestionnaire de fenêtres).
                format!("--window-size={},{}", id.screen.avail_width, id.screen.avail_height),
                "--window-position=0,0".into(),
                PROBE_URL.into(),
            ];
            env.insert("LANGUAGE".into(), id.locale.replace('-', "_"));
        }
    }
    chunk_env("CAMOU_CONFIG", &Value::Object(cfg).to_string(), &mut env);
    // Polices du système annoncé (fontconfig du paquet Camoucat) : l'agent génère FONTCONFIG_FILE
    // d'après ce nom, comme le lanceur officiel (camoucore utils.getEnvVars). Retiré avant le lancement.
    env.insert("KODUCK_FONT_OS".into(), font_os(&id.os_claim).into());
    // Xvfb est un serveur X : GTK ne doit pas tenter Wayland.
    env.insert("GDK_BACKEND".into(), "x11".into());
    env.insert("MOZ_ENABLE_WAYLAND".into(), "0".into());
    env.insert("TZ".into(), id.timezone.clone());
    // Locale C du système : l'image n'embarque pas de locales glibc (sinon GTK se plaint et
    // retombe sur C). La langue vue par les sites vient de CAMOU_CONFIG (locale:*, languages).
    env.insert("LANG".into(), "C.UTF-8".into());
    env.insert("HOME".into(), SILO_HOME.into());
    EngineLaunch { engine: id.engine, program: program.into(), args, env, files }
}

/// Taille de l'écran virtuel (Xvfb) du silo. Chromium dessine en pixels physiques : son écran
/// fait la taille CSS de l'identité × devicePixelRatio (comme camoucore, ownedDisplay.fit).
/// Camoucat lit l'écran dans sa configuration : taille CSS.
pub fn display_size(id: &Identity) -> (u32, u32) {
    match id.engine {
        EngineId::Camouwolf => {
            let d = id.device_pixel_ratio.max(1.0);
            ((id.screen.width as f64 * d).ceil() as u32, (id.screen.height as f64 * d).ceil() as u32)
        }
        EngineId::Camoucat => (id.screen.width, id.screen.height),
    }
}

/// Dossier fontconfig du paquet pour un système annoncé (linux, macos, windows).
pub fn font_os(os_claim: &str) -> &'static str {
    let o = os_claim.to_ascii_lowercase();
    if o.starts_with("win") {
        "windows"
    } else if o.starts_with("mac") {
        "macos"
    } else {
        "linux"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{draw, Constraints, Dataset};
    use rand::SeedableRng;

    fn ident(e: EngineId) -> Identity {
        let ds = Dataset::embedded().unwrap();
        draw(
            &ds,
            &Constraints { engine: e, engine_major: info(e).major, os_claim: "auto".into(), country: "FR".into(), rare_threshold: 0.005, max_cores: 16, taken: vec![] },
            &mut rand::rngs::StdRng::seed_from_u64(5),
        )
        .unwrap()
    }

    /// Écrit la configuration d'agent d'un vrai tirage (essai de l'image invitée en conteneur).
    /// KODUCK_DUMP_AGENT=/chemin.json cargo test -p koduck-core dump_agent_config -- --ignored
    #[test]
    #[ignore]
    fn dump_agent_config() {
        let seed: u64 = std::env::var("KODUCK_DUMP_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(5);
        let ds = Dataset::embedded().unwrap();
        let id = draw(
            &ds,
            &Constraints { engine: EngineId::Camoucat, engine_major: 159, os_claim: std::env::var("KODUCK_DUMP_OS").unwrap_or("auto".into()), country: "FR".into(), rare_threshold: 0.005, max_cores: 16, taken: vec![] },
            &mut rand::rngs::StdRng::seed_from_u64(seed),
        )
        .unwrap();
        let cfg = crate::isolation::AgentConfig {
            silo_id: "essai".into(),
            transport: "vsock".into(),
            launch: render(&id, info(EngineId::Camoucat).guest_program),
            screen_width: id.screen.width,
            screen_height: id.screen.height,
            color_depth: id.screen.color_depth,
            timezone: id.timezone.clone(),
            keyboard: id.keyboard.clone(),
            locale: id.locale.clone(),
            audio: false,
            work_key: None,
        };
        std::fs::write(std::env::var("KODUCK_DUMP_AGENT").unwrap(), serde_json::to_string(&cfg).unwrap()).unwrap();
    }

    #[test]
    fn identity_never_in_argv() {
        for e in [EngineId::Camoucat, EngineId::Camouwolf] {
            let l = render(&ident(e), "x");
            let argv = l.args.join(" ");
            assert!(!argv.contains("Mozilla/5.0"), "{argv}");
            assert!(!argv.contains("--user-agent") && !argv.contains("--enable-automation"));
            // Langue : seul Camouwolf la reçoit en argument (--lang / --accept-lang, comme camoucore),
            // car Chromium tire navigator.languages et Accept-Language de cette seule préférence.
            assert_eq!(argv.contains("--lang"), e == EngineId::Camouwolf, "{argv}");
            assert!(!argv.contains("remote-debugging") && !argv.contains("marionette") && !argv.contains("juggler"));
            assert!(l.env.contains_key("CAMOU_CONFIG_1"));
        }
    }

    #[test]
    fn firefox_proxies_everything_with_remote_dns() {
        let l = render(&ident(EngineId::Camoucat), "x");
        let prefs = l.files.values().next().unwrap();
        assert!(prefs.contains("\"network.proxy.socks_remote_dns\", true"));
        assert!(prefs.contains("\"network.proxy.type\", 1"));
    }

    #[test]
    fn chromium_never_resolves_locally() {
        let l = render(&ident(EngineId::Camouwolf), "x");
        assert!(l.args.iter().any(|a| a.starts_with("--host-resolver-rules=MAP * ~NOTFOUND")));
        assert!(l.args.iter().any(|a| a == "--proxy-server=socks5://127.0.0.1:1080"));
    }

    #[test]
    fn round_robin_balances() {
        let mut open = BTreeMap::new();
        open.insert(EngineId::Camoucat, 2);
        let e = pick(&[EngineId::Camoucat, EngineId::Camouwolf], "round-robin", None, &open, &mut rand::thread_rng());
        assert_eq!(e, Some(EngineId::Camouwolf));
    }
}
