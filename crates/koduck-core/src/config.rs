//! Configuration utilisateur (TOML). Elle exprime des intentions et des ressources ;
//! elle ne peut jamais affaiblir la politique compilée du profil choisi (voir `policy`).

use crate::types::{EngineId, HopKind, IsolationLevel, Profile};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_profile")]
    pub profile: String,
    #[serde(default)]
    pub engines: EnginesCfg,
    #[serde(default)]
    pub isolation: IsolationCfg,
    #[serde(default)]
    pub network: NetworkCfg,
    #[serde(default)]
    pub identity: IdentityCfg,
    #[serde(default)]
    pub usage: UsageCfg,
}

fn default_profile() -> String {
    "maximal".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnginesCfg {
    /// weighted | fixed | round-robin
    #[serde(default = "default_selection")]
    pub selection: String,
    pub fixed: Option<String>,
    /// Exécutable du moteur pour le backend ns (dans la VM, le chemin est fixé par l'image).
    pub camoucat_path: Option<PathBuf>,
    pub camouwolf_path: Option<PathBuf>,
}

fn default_selection() -> String {
    "weighted".into()
}

impl Default for EnginesCfg {
    fn default() -> Self {
        EnginesCfg { selection: default_selection(), fixed: None, camoucat_path: None, camouwolf_path: None }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsolationCfg {
    #[serde(default = "default_backend")]
    pub backend: String,
    /// Nombre de silos simultanés, ou "auto" (calculé depuis la mémoire libre).
    #[serde(default = "default_auto")]
    pub max_silos: String,
    #[serde(default = "default_memory")]
    pub memory_mb: u32,
    #[serde(default)]
    pub vm: VmCfg,
}

fn default_backend() -> String {
    "vm".into()
}
fn default_auto() -> String {
    "auto".into()
}
fn default_memory() -> u32 {
    1024
}

impl Default for IsolationCfg {
    fn default() -> Self {
        IsolationCfg { backend: default_backend(), max_silos: default_auto(), memory_mb: default_memory(), vm: VmCfg::default() }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmCfg {
    pub cloud_hypervisor: Option<PathBuf>,
    pub kernel: Option<PathBuf>,
    pub image_firefox: Option<PathBuf>,
    pub image_chromium: Option<PathBuf>,
    /// Empreintes SHA-256 attendues des images (hex). Absentes = refus en maximal.
    pub image_firefox_sha256: Option<String>,
    pub image_chromium_sha256: Option<String>,
    pub kernel_sha256: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkCfg {
    pub default_chain: Option<String>,
    #[serde(default)]
    pub operators: Vec<OperatorCfg>,
    #[serde(default)]
    pub chains: Vec<ChainCfg>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorCfg {
    pub name: String,
    /// tor | socks5 | http
    pub kind: String,
    /// tor : "127.0.0.1:9050" ; socks5 : "socks5h://user-{session}:pass@hote:port" ; http : "http://user:pass@hote:port"
    pub url: String,
    /// Opérateurs que l'utilisateur déclare indépendants de celui-ci (invérifiable, affiché comme hypothèse).
    #[serde(default)]
    pub independent_of: Vec<String>,
    /// residential | isp | mobile | datacenter | tor | unknown (déclaré)
    #[serde(default = "default_exit_type")]
    pub exit_type: String,
}

fn default_exit_type() -> String {
    "unknown".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainCfg {
    pub name: String,
    /// Noms d'opérateurs, de l'utilisateur vers le site. Vide = connexion directe.
    pub hops: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityCfg {
    #[serde(default = "default_country")]
    pub country: String,
    /// auto | windows | macos | linux
    #[serde(default = "default_auto")]
    pub os_claim: String,
    pub rare_threshold: Option<f64>,
}

fn default_country() -> String {
    "FR".into()
}

impl Default for IdentityCfg {
    fn default() -> Self {
        IdentityCfg { country: default_country(), os_claim: default_auto(), rare_threshold: None }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageCfg {
    pub block_known_logins: Option<bool>,
    /// explicit | shared
    pub clipboard: Option<String>,
    pub audio: Option<bool>,
}

impl Default for UsageCfg {
    fn default() -> Self {
        UsageCfg { block_known_logins: None, clipboard: None, audio: None }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            profile: default_profile(),
            engines: EnginesCfg::default(),
            isolation: IsolationCfg::default(),
            network: NetworkCfg::default(),
            identity: IdentityCfg::default(),
            usage: UsageCfg::default(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        let text = std::fs::read_to_string(path).with_context(|| format!("lecture de {}", path.display()))?;
        Config::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Config> {
        let cfg: Config = toml::from_str(text).map_err(|e| anyhow!("configuration illisible : {e}"))?;
        cfg.validate_shape()?;
        Ok(cfg)
    }

    pub fn profile(&self) -> Result<Profile> {
        Profile::parse(&self.profile).ok_or_else(|| anyhow!("profil inconnu : {}", self.profile))
    }

    pub fn backend(&self) -> Result<IsolationLevel> {
        IsolationLevel::parse(&self.isolation.backend)
            .ok_or_else(|| anyhow!("isolation.backend inconnu : {} (vm | ns)", self.isolation.backend))
    }

    pub fn fixed_engine(&self) -> Result<Option<EngineId>> {
        match &self.engines.fixed {
            None => Ok(None),
            Some(s) => EngineId::parse(s).map(Some).ok_or_else(|| anyhow!("moteur inconnu : {s}")),
        }
    }

    /// Vérifications de forme, indépendantes du profil.
    fn validate_shape(&self) -> Result<()> {
        self.profile()?;
        self.backend()?;
        self.fixed_engine()?;
        match self.engines.selection.as_str() {
            "weighted" | "fixed" | "round-robin" => {}
            s => bail!("engines.selection inconnu : {s} (weighted | fixed | round-robin)"),
        }
        if self.engines.selection == "fixed" && self.engines.fixed.is_none() {
            bail!("engines.selection = fixed exige engines.fixed");
        }
        if self.isolation.max_silos != "auto" && self.isolation.max_silos.parse::<u32>().is_err() {
            bail!("isolation.max_silos doit être \"auto\" ou un nombre");
        }
        match self.identity.os_claim.as_str() {
            "auto" | "windows" | "macos" | "linux" => {}
            s => bail!("identity.os_claim inconnu : {s}"),
        }
        if self.identity.country.len() != 2 {
            bail!("identity.country doit être un code pays à deux lettres");
        }
        for op in &self.network.operators {
            parse_kind(&op.kind)?;
        }
        // Un saut d'exemple ne doit jamais être actif : il ferait échouer chaque silo.
        let active: Vec<&String> = self.network.chains.iter().filter(|c| Some(&c.name) == self.network.default_chain.as_ref()).flat_map(|c| c.hops.iter()).collect();
        for op in self.network.operators.iter().filter(|o| active.contains(&&o.name)) {
            if op.url.contains("exemple.net") || op.url.contains("example.") {
                bail!(
                    "la chaîne par défaut « {} » utilise l'opérateur d'exemple « {} » ({}) : remplacez-le par un vrai proxy, ou mettez default_chain = \"tor\"",
                    self.network.default_chain.as_deref().unwrap_or(""),
                    op.name,
                    op.url
                );
            }
        }
        for ch in &self.network.chains {
            for h in &ch.hops {
                if !self.network.operators.iter().any(|o| &o.name == h) {
                    bail!("chaîne {} : opérateur inconnu {h}", ch.name);
                }
            }
        }
        if let Some(c) = &self.usage.clipboard {
            if c != "explicit" && c != "shared" {
                bail!("usage.clipboard inconnu : {c} (explicit | shared)");
            }
        }
        Ok(())
    }
}

pub fn parse_kind(s: &str) -> Result<HopKind> {
    match s {
        "tor" => Ok(HopKind::Tor),
        "socks5" => Ok(HopKind::Socks5),
        "http" => Ok(HopKind::Http),
        _ => bail!("type d'opérateur inconnu : {s} (tor | socks5 | http)"),
    }
}

pub const EXAMPLE: &str = include_str!("../../../koduck.example.toml");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_parses() {
        let c = Config::parse(EXAMPLE).unwrap();
        assert_eq!(c.profile().unwrap(), Profile::Maximal);
        assert!(c.network.chains.iter().any(|c| c.name == "tor-residentiel"));
        assert_eq!(c.network.default_chain.as_deref(), Some("tor"));
    }

    #[test]
    fn example_operator_cannot_be_active() {
        let t = EXAMPLE.replace("default_chain = \"tor\"", "default_chain = \"tor-residentiel\"");
        assert!(Config::parse(&t).unwrap_err().to_string().contains("exemple"));
    }

    #[test]
    fn unknown_key_refused() {
        assert!(Config::parse("profil = \"maximal\"").is_err());
    }

    #[test]
    fn chain_with_unknown_operator_refused() {
        let t = "[network]\nchains = [{ name = \"x\", hops = [\"nope\"] }]";
        assert!(Config::parse(t).is_err());
    }
}
