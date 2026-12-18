//! Tirage d'identité conditionnel, depuis un jeu de données figé (data/identities.json,
//! exporté de fpgen : modèle bayésien entraîné sur du trafic réel). Aucun tirage en ligne,
//! aucune valeur inventée.
//!
//! Ordre imposé : route (pays) → moteur → OS annoncé → appareil → langue et fuseau → graines.

use crate::types::{EngineId, Identity, Screen};
use anyhow::{anyhow, bail, Result};
use rand::Rng;
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    pub browser: String,
    pub os: String,
    pub major: u32,
    pub platform: Option<String>,
    pub oscpu: Option<String>,
    pub hardware_concurrency: u32,
    pub device_memory: Option<serde_json::Value>,
    #[serde(default)]
    pub max_touch_points: u32,
    pub screen: RecScreen,
    pub device_pixel_ratio: f64,
    pub gpu: RecGpu,
    pub count: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecScreen {
    pub width: u32,
    pub height: u32,
    pub avail_width: u32,
    pub avail_height: u32,
    pub color_depth: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RecGpu {
    pub vendor: Option<String>,
    pub renderer: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Dataset {
    pub format: u32,
    pub source: String,
    pub generated: String,
    pub records: Vec<Record>,
}

impl Dataset {
    pub fn parse(text: &str) -> Result<Dataset> {
        let d: Dataset = serde_json::from_str(text).map_err(|e| anyhow!("jeu d'identités illisible : {e}"))?;
        if d.format != 1 {
            bail!("format de jeu d'identités inconnu : {}", d.format);
        }
        if d.records.is_empty() {
            bail!("jeu d'identités vide");
        }
        Ok(d)
    }

    pub fn embedded() -> Result<Dataset> {
        Dataset::parse(include_str!("../../../data/identities.json"))
    }

    pub fn label(&self) -> String {
        format!("{} ({})", self.source, self.generated)
    }
}

/// Contraintes d'un tirage.
#[derive(Debug, Clone)]
pub struct Constraints {
    pub engine: EngineId,
    /// Version réelle du moteur : l'identité annonce toujours la version que le moteur est.
    pub engine_major: u32,
    /// "windows" | "macos" | "linux" | "auto"
    pub os_claim: String,
    pub country: String,
    /// Fréquence minimale de chaque attribut à forte entropie dans sa foule.
    pub rare_threshold: f64,
    /// vCPU maximum que l'hôte peut donner (le nombre de cœurs annoncé est rendu vrai).
    pub max_cores: u32,
    /// Couples (écran, GPU) déjà portés par des silos ouverts.
    pub taken: Vec<(u32, u32, Option<String>)>,
}

fn os_name(claim: &str) -> &'static str {
    match claim {
        "macos" => "macOS",
        "linux" => "Linux",
        _ => "Windows",
    }
}

/// Fréquence marginale de chaque attribut à forte entropie dans la foule (famille, OS).
struct Marginals {
    total: f64,
    screen: HashMap<(u32, u32), f64>,
    cores: HashMap<u32, f64>,
    gpu: HashMap<String, f64>,
    dpr: HashMap<u64, f64>,
}

fn marginals(recs: &[&Record]) -> Marginals {
    let mut m = Marginals { total: 0.0, screen: HashMap::new(), cores: HashMap::new(), gpu: HashMap::new(), dpr: HashMap::new() };
    for r in recs {
        let c = r.count as f64;
        m.total += c;
        *m.screen.entry((r.screen.width, r.screen.height)).or_default() += c;
        *m.cores.entry(r.hardware_concurrency).or_default() += c;
        *m.gpu.entry(r.gpu.renderer.clone().unwrap_or_default()).or_default() += c;
        *m.dpr.entry((r.device_pixel_ratio * 100.0) as u64).or_default() += c;
    }
    m
}

impl Marginals {
    /// La fréquence d'une identité = celle de son attribut le plus rare.
    fn frequency(&self, r: &Record) -> f64 {
        let t = self.total.max(1.0);
        [
            self.screen.get(&(r.screen.width, r.screen.height)).copied().unwrap_or(0.0),
            self.cores.get(&r.hardware_concurrency).copied().unwrap_or(0.0),
            self.gpu.get(&r.gpu.renderer.clone().unwrap_or_default()).copied().unwrap_or(0.0),
            self.dpr.get(&((r.device_pixel_ratio * 100.0) as u64)).copied().unwrap_or(0.0),
        ]
        .into_iter()
        .fold(f64::INFINITY, f64::min)
            / t
    }
}

/// Langue, fuseau et clavier cohérents avec le pays de sortie.
pub fn locale_for(country: &str) -> Option<(&'static str, &'static [&'static str], &'static str, &'static str)> {
    // (locale, langues, fuseau, clavier XKB)
    Some(match country.to_ascii_uppercase().as_str() {
        "FR" => ("fr-FR", &["fr-FR", "fr", "en-US", "en"], "Europe/Paris", "fr"),
        "BE" => ("fr-BE", &["fr-BE", "fr", "nl", "en"], "Europe/Brussels", "be"),
        "CH" => ("fr-CH", &["fr-CH", "fr", "de", "en"], "Europe/Zurich", "ch(fr)"),
        "CA" => ("en-CA", &["en-CA", "en", "fr-CA", "fr"], "America/Toronto", "us"),
        "DE" => ("de-DE", &["de-DE", "de", "en-US", "en"], "Europe/Berlin", "de"),
        "ES" => ("es-ES", &["es-ES", "es"], "Europe/Madrid", "es"),
        "IT" => ("it-IT", &["it-IT", "it", "en-US", "en"], "Europe/Rome", "it"),
        "NL" => ("nl-NL", &["nl-NL", "nl", "en-US", "en"], "Europe/Amsterdam", "us"),
        "GB" => ("en-GB", &["en-GB", "en"], "Europe/London", "gb"),
        "US" => ("en-US", &["en-US", "en"], "America/New_York", "us"),
        _ => return None,
    })
}

pub fn draw(ds: &Dataset, c: &Constraints, rng: &mut impl Rng) -> Result<Identity> {
    let family = c.engine.family();
    let os = os_name(&c.os_claim);
    let crowd: Vec<&Record> = ds.records.iter().filter(|r| r.browser == family && r.os == os).collect();
    if crowd.is_empty() {
        bail!("aucune donnée pour {family} sur {os}");
    }
    let m = marginals(&crowd);
    let candidates: Vec<(&Record, f64)> = crowd
        .iter()
        .copied()
        .filter(|r| r.hardware_concurrency <= c.max_cores && r.hardware_concurrency >= 2)
        .filter(|r| r.max_touch_points == 0)
        // Le trafic réel contient des navigateurs maquillés (UA Windows, platform Linux…) :
        // on ne garde que les enregistrements cohérents avec eux-mêmes.
        .filter(|r| r.platform.as_deref().map(|p| p == default_platform(os) || (os == "Linux" && p.starts_with("Linux"))).unwrap_or(false))
        // Rendus logiciels (SwiftShader, llvmpipe) : présents dans le trafic réel, mais signal
        // classique d'automatisation. On ne les annonce jamais.
        .filter(|r| {
            let g = r.gpu.renderer.as_deref().unwrap_or("").to_ascii_lowercase();
            !g.is_empty() && !g.contains("swiftshader") && !g.contains("llvmpipe") && !g.contains("software")
        })
        .filter(|r| {
            !c.taken.iter().any(|(w, h, g)| *w == r.screen.width && *h == r.screen.height && *g == r.gpu.renderer)
        })
        .map(|r| (r, m.frequency(r)))
        .filter(|(_, f)| *f >= c.rare_threshold)
        .collect();
    if candidates.is_empty() {
        bail!(
            "aucune identité {family}/{os} au-dessus du seuil de rareté {} avec au plus {} cœurs",
            c.rare_threshold,
            c.max_cores
        );
    }
    let total: f64 = candidates.iter().map(|(r, _)| r.count as f64).sum();
    let mut pick = rng.gen_range(0.0..total);
    let mut chosen = candidates[0];
    for cand in &candidates {
        pick -= cand.0.count as f64;
        if pick <= 0.0 {
            chosen = *cand;
            break;
        }
    }
    let (r, freq) = chosen;
    let (locale, langs, tz, kb) =
        locale_for(&c.country).ok_or_else(|| anyhow!("pays {} non pris en charge (langue et fuseau inconnus)", c.country))?;
    let seed: [u8; 16] = rng.gen();
    Ok(Identity {
        engine: c.engine,
        family: family.into(),
        os_claim: os.into(),
        browser_major: c.engine_major,
        platform: r.platform.clone().unwrap_or_else(|| default_platform(os).into()),
        oscpu: if c.engine == EngineId::Camoucat { r.oscpu.clone() } else { None },
        cores: r.hardware_concurrency,
        device_memory: r.device_memory.as_ref().and_then(|v| v.as_f64()),
        screen: Screen {
            width: r.screen.width,
            height: r.screen.height,
            avail_width: r.screen.avail_width,
            avail_height: r.screen.avail_height,
            color_depth: r.screen.color_depth,
        },
        device_pixel_ratio: r.device_pixel_ratio,
        gpu_vendor: r.gpu.vendor.clone(),
        gpu_renderer: r.gpu.renderer.clone(),
        locale: locale.into(),
        languages: langs.iter().map(|s| s.to_string()).collect(),
        timezone: tz.into(),
        keyboard: kb.into(),
        country: c.country.to_ascii_uppercase(),
        frequency: freq,
        dataset: ds.label(),
        noise_seed: seed.iter().map(|b| format!("{b:02x}")).collect(),
    })
}

fn default_platform(os: &str) -> &'static str {
    match os {
        "macOS" => "MacIntel",
        "Linux" => "Linux x86_64",
        _ => "Win32",
    }
}

/// User-Agent annoncé, construit depuis l'OS et la version réelle du moteur.
pub fn user_agent(id: &Identity) -> String {
    let v = id.browser_major;
    match (id.family.as_str(), id.os_claim.as_str()) {
        ("Firefox", "Windows") => format!("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{v}.0) Gecko/20100101 Firefox/{v}.0"),
        ("Firefox", "macOS") => format!("Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:{v}.0) Gecko/20100101 Firefox/{v}.0"),
        ("Firefox", _) => format!("Mozilla/5.0 (X11; Linux x86_64; rv:{v}.0) Gecko/20100101 Firefox/{v}.0"),
        (_, "Windows") => format!("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0.0.0 Safari/537.36"),
        (_, "macOS") => format!("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0.0.0 Safari/537.36"),
        _ => format!("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0.0.0 Safari/537.36"),
    }
}

/// Contrôles de cohérence avant lancement. Renvoie la liste des incohérences.
pub fn check(id: &Identity) -> Vec<String> {
    let mut out = Vec::new();
    let plat_ok = match id.os_claim.as_str() {
        "Windows" => id.platform == "Win32",
        "macOS" => id.platform == "MacIntel",
        _ => id.platform.starts_with("Linux"),
    };
    if !plat_ok {
        out.push(format!("platform {} incohérent avec {}", id.platform, id.os_claim));
    }
    if id.screen.avail_width > id.screen.width || id.screen.avail_height > id.screen.height {
        out.push("zone disponible plus grande que l'écran".into());
    }
    if id.family == "Firefox" && id.device_memory.is_some() {
        out.push("deviceMemory annoncé par Firefox (n'existe que dans Chromium)".into());
    }
    if id.family == "Chrome" && id.oscpu.is_some() {
        out.push("oscpu annoncé par Chrome (n'existe que dans Firefox)".into());
    }
    if let Some(r) = &id.gpu_renderer {
        let lower = r.to_ascii_lowercase();
        if id.os_claim == "Windows" && !lower.contains("direct3d") && !lower.contains("d3d") && lower.contains("angle") {
            out.push("GPU ANGLE sans Direct3D sous Windows".into());
        }
        if id.os_claim != "macOS" && (lower.contains("apple m") || lower.contains("metal")) {
            out.push("GPU Apple hors macOS".into());
        }
    }
    if !id.languages.first().map(|l| l == &id.locale).unwrap_or(false) {
        out.push("la première langue n'est pas la locale".into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    fn cons(engine: EngineId) -> Constraints {
        Constraints {
            engine,
            engine_major: if engine == EngineId::Camoucat { 159 } else { 158 },
            os_claim: "auto".into(),
            country: "FR".into(),
            rare_threshold: 0.005,
            max_cores: 16,
            taken: vec![],
        }
    }

    #[test]
    fn draws_coherent_identities_for_both_engines() {
        let ds = Dataset::embedded().unwrap();
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        for e in [EngineId::Camoucat, EngineId::Camouwolf] {
            for _ in 0..200 {
                let id = draw(&ds, &cons(e), &mut rng).unwrap();
                assert_eq!(id.family, e.family());
                assert!(id.frequency >= 0.005);
                assert!(id.cores <= 16);
                assert_eq!(id.timezone, "Europe/Paris");
                let bad = check(&id);
                assert!(bad.is_empty(), "{bad:?} {id:?}");
            }
        }
    }

    #[test]
    fn taken_screen_gpu_is_avoided() {
        let ds = Dataset::embedded().unwrap();
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let first = draw(&ds, &cons(EngineId::Camoucat), &mut rng).unwrap();
        let mut c = cons(EngineId::Camoucat);
        c.taken.push((first.screen.width, first.screen.height, first.gpu_renderer.clone()));
        for _ in 0..100 {
            let id = draw(&ds, &c, &mut rng).unwrap();
            assert!(!(id.screen.width == first.screen.width && id.screen.height == first.screen.height && id.gpu_renderer == first.gpu_renderer));
        }
    }

    #[test]
    fn unknown_country_refused() {
        let ds = Dataset::embedded().unwrap();
        let mut c = cons(EngineId::Camoucat);
        c.country = "ZZ".into();
        assert!(draw(&ds, &c, &mut rand::rngs::StdRng::seed_from_u64(1)).is_err());
    }

    #[test]
    fn ua_uses_engine_version() {
        let ds = Dataset::embedded().unwrap();
        let id = draw(&ds, &cons(EngineId::Camoucat), &mut rand::rngs::StdRng::seed_from_u64(3)).unwrap();
        assert!(user_agent(&id).contains("Firefox/159.0"));
    }
}
