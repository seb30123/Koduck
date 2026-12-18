//! Types d'échange entre modules. Ils sont aussi le format du journal d'audit :
//! tout changement incompatible change `SCHEMA`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SCHEMA: u32 = 1;

/// Profil de sécurité. L'ordre compte : un profil « plus fort » est plus grand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Standard,
    Fort,
    Maximal,
}

impl Profile {
    pub fn parse(s: &str) -> Option<Profile> {
        match s.to_ascii_lowercase().as_str() {
            "standard" => Some(Profile::Standard),
            "fort" | "strong" => Some(Profile::Fort),
            "maximal" | "max" => Some(Profile::Maximal),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Profile::Standard => "standard",
            Profile::Fort => "fort",
            Profile::Maximal => "maximal",
        }
    }
}

/// Niveau d'isolation. L'ordre compte : Vm est le plus fort.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Hash)]
#[serde(rename_all = "lowercase")]
pub enum IsolationLevel {
    Ns,
    Vm,
}

impl IsolationLevel {
    pub fn parse(s: &str) -> Option<IsolationLevel> {
        match s {
            "ns" => Some(IsolationLevel::Ns),
            "vm" => Some(IsolationLevel::Vm),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            IsolationLevel::Ns => "ns",
            IsolationLevel::Vm => "vm",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Hash, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum EngineId {
    Camoucat,
    Camouwolf,
}

impl EngineId {
    pub fn parse(s: &str) -> Option<EngineId> {
        match s {
            "camoucat" => Some(EngineId::Camoucat),
            "camouwolf" => Some(EngineId::Camouwolf),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            EngineId::Camoucat => "camoucat",
            EngineId::Camouwolf => "camouwolf",
        }
    }
    /// Famille de navigateur annoncée : un moteur ne peut annoncer que sa propre famille.
    pub fn family(self) -> &'static str {
        match self {
            EngineId::Camoucat => "Firefox",
            EngineId::Camouwolf => "Chrome",
        }
    }
}

/// Axes du score de risque.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Axis {
    Reseau,
    Isolation,
    Empreinte,
    Hote,
    Usage,
}

impl Axis {
    pub const ALL: [Axis; 5] = [Axis::Reseau, Axis::Isolation, Axis::Empreinte, Axis::Hote, Axis::Usage];
    pub fn label(self) -> &'static str {
        match self {
            Axis::Reseau => "Réseau",
            Axis::Isolation => "Isolation",
            Axis::Empreinte => "Empreinte",
            Axis::Hote => "Hôte",
            Axis::Usage => "Usage",
        }
    }
}

/// Note de A (risque faible) à E (risque élevé).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Hash)]
pub enum Grade {
    A,
    B,
    C,
    D,
    E,
}

impl Grade {
    pub fn letter(self) -> char {
        match self {
            Grade::A => 'A',
            Grade::B => 'B',
            Grade::C => 'C',
            Grade::D => 'D',
            Grade::E => 'E',
        }
    }
}

/// Un fait mesuré ou déclaré. `declared` = l'outil ne peut pas le vérifier.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Fact {
    pub key: String,
    pub value: serde_json::Value,
    #[serde(default)]
    pub declared: bool,
}

pub type Facts = BTreeMap<String, Fact>;

pub fn fact(facts: &mut Facts, key: &str, value: impl Into<serde_json::Value>) {
    facts.insert(key.to_string(), Fact { key: key.to_string(), value: value.into(), declared: false });
}

pub fn declared(facts: &mut Facts, key: &str, value: impl Into<serde_json::Value>) {
    facts.insert(key.to_string(), Fact { key: key.to_string(), value: value.into(), declared: true });
}

/// Résultat d'une règle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub rule: String,
    pub axis: Axis,
    pub grade: Grade,
    /// Bloquant pour le profil courant : refus du silo.
    pub blocking: bool,
    pub fact: String,
    pub consequence: String,
    pub remedy: Option<String>,
}

/// Identité d'un silo : ce que la VM rend vrai et ce que le moteur annonce.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Identity {
    pub engine: EngineId,
    pub family: String,
    pub os_claim: String,
    pub browser_major: u32,
    pub platform: String,
    pub oscpu: Option<String>,
    pub cores: u32,
    pub device_memory: Option<f64>,
    pub screen: Screen,
    pub device_pixel_ratio: f64,
    pub gpu_vendor: Option<String>,
    pub gpu_renderer: Option<String>,
    pub locale: String,
    pub languages: Vec<String>,
    pub timezone: String,
    pub keyboard: String,
    pub country: String,
    /// Fréquence de cette combinaison dans le jeu de données de sa famille et de son OS.
    pub frequency: f64,
    pub dataset: String,
    /// Graines de bruit propres au silo (hex).
    pub noise_seed: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Screen {
    pub width: u32,
    pub height: u32,
    pub avail_width: u32,
    pub avail_height: u32,
    pub color_depth: u32,
}

/// Un saut d'une chaîne réseau.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hop {
    pub operator: String,
    pub kind: HopKind,
    pub address: String,
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HopKind {
    Tor,
    Socks5,
    Http,
}

/// Plan de route d'un silo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoutePlan {
    pub chain: String,
    pub hops: Vec<Hop>,
    /// Session collante propre au silo (remplace {session} dans les identifiants).
    pub session: String,
    /// Opérateurs que l'utilisateur déclare indépendants deux à deux (invérifiable).
    pub independent_operators: bool,
    pub exit_type: String,
}

impl RoutePlan {
    pub fn is_direct(&self) -> bool {
        self.hops.is_empty()
    }
    pub fn operator_count(&self) -> usize {
        let mut ops: Vec<&str> = self.hops.iter().map(|h| h.operator.as_str()).collect();
        ops.sort();
        ops.dedup();
        ops.len()
    }
}

/// Ce que la sonde interne a mesuré dans le moteur.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProbeReport {
    pub user_agent: Option<String>,
    pub platform: Option<String>,
    pub languages: Vec<String>,
    pub timezone: Option<String>,
    pub screen_width: Option<u32>,
    pub screen_height: Option<u32>,
    pub hardware_concurrency: Option<u32>,
    pub webdriver: Option<bool>,
    pub webgl_renderer: Option<String>,
    pub ip_seen: Option<String>,
    #[serde(default)]
    pub color_depth: Option<u32>,
    #[serde(default)]
    pub device_pixel_ratio: Option<f64>,
    /// "local" : mesure immédiate, sans IP ; "ip" : complétée par l'IP vue (via la chaîne).
    #[serde(default)]
    pub phase: Option<String>,
    /// En-tête Accept-Language reçu par la page de sonde (ajouté par l'agent).
    #[serde(default)]
    pub accept_language: Option<String>,
    /// Polices testées par la sonde : nom → visible.
    #[serde(default)]
    pub fonts: Option<std::collections::BTreeMap<String, bool>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SiloState {
    Preparation,
    Demarrage,
    Verification,
    Navigation,
    Quarantaine,
    Ferme,
}
