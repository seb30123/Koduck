//! Couche d'isolation. Elle ne sait rien du réseau ni de l'empreinte : elle reçoit
//! une spécification, démarre un silo sans interface réseau, et le détruit.
//!
//! Dans les deux backends, le silo ne communique avec l'hôte que par trois canaux :
//! - contrôle (port 1025) : configuration de l'agent, rapport de sonde ;
//! - réseau (port 1080) : flux SOCKS5 du moteur vers le relais du silo ;
//! - affichage (port 5900) : pixels VNC, de l'invité vers le visualiseur.
//! En VM ce sont des ports vsock ; en ns, des sockets Unix d'un dossier monté.

pub mod ns;
pub mod vm;

use crate::engines::EngineLaunch;
use crate::types::{Fact, IsolationLevel};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const PORT_CONTROL: u32 = 1025;
pub const PORT_SOCKS: u32 = 1080;
pub const PORT_VNC: u32 = 5900;

/// Configuration envoyée à silo-agent (même format pour les deux backends).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentConfig {
    pub silo_id: String,
    /// "unix:/run/silo" (ns) ou "vsock" (vm)
    pub transport: String,
    pub launch: EngineLaunch,
    pub screen_width: u32,
    pub screen_height: u32,
    pub color_depth: u32,
    pub timezone: String,
    pub keyboard: String,
    pub locale: String,
    pub audio: bool,
    /// Clé (hex) du disque de travail chiffré, en VM. Éphémère : n'existe qu'en mémoire.
    #[serde(default)]
    pub work_key: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SandboxSpec {
    pub silo_id: String,
    /// Dossier privé du silo sur l'hôte (sockets, disque de travail).
    pub dir: PathBuf,
    pub memory_mb: u32,
    pub vcpus: u32,
    /// Image invitée (vm) ; ignoré en ns.
    pub image: Option<PathBuf>,
    /// Dossier du moteur sur l'hôte (ns) ; ignoré en vm.
    pub engine_dir: Option<PathBuf>,
    /// Garder le dossier personnel du silo (épinglé).
    pub persistent_home: Option<PathBuf>,
}

pub struct SandboxHandle {
    pub spec: SandboxSpec,
    pub child: Option<std::process::Child>,
    /// Socket hôte où le relais doit écouter (le silo s'y connecte).
    pub socks_socket: PathBuf,
    /// Socket hôte où le démon sert le contrôle.
    pub control_socket: PathBuf,
    /// Comment joindre l'affichage.
    pub display: DisplayEndpoint,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum DisplayEndpoint {
    /// Socket Unix VNC direct.
    Unix(PathBuf),
    /// Socket vsock hybride de Cloud Hypervisor : écrire "CONNECT <port>\n".
    Vsock(PathBuf, u32),
}

#[derive(Debug, Clone, Serialize)]
pub struct DestroyReport {
    pub silo_id: String,
    pub process_stopped: bool,
    pub work_removed: bool,
    pub kept_home: bool,
}

pub trait IsolationBackend: Send + Sync {
    fn level(&self) -> IsolationLevel;
    /// Faits de l'hôte utiles au bilan (outil présent, KVM, empreintes d'images…).
    fn facts(&self) -> Vec<Fact>;
    /// Prépare le silo (dossiers, disques) sans le démarrer.
    fn create(&self, spec: SandboxSpec) -> Result<SandboxHandle>;
    /// Démarre le silo. Le relais et le serveur de contrôle doivent déjà écouter.
    fn start(&self, h: &mut SandboxHandle) -> Result<()>;
    fn destroy(&self, h: SandboxHandle) -> Result<DestroyReport>;
}

pub(crate) fn which(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        let p = PathBuf::from(name);
        return p.exists().then_some(p);
    }
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths).map(|d| d.join(name)).find(|p| p.is_file())
    })
}

pub(crate) fn kill_and_wait(child: &mut std::process::Child) -> bool {
    let _ = child.kill();
    child.wait().is_ok()
}
