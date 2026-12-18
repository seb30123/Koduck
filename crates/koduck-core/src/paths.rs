//! Emplacements et écriture de fichiers privés (0600, dossiers 0700).

use anyhow::{Context, Result};
use rand::RngCore;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/tmp"))
}

/// ~/.config/koduck
pub fn config_dir() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| home().join(".config")).join("koduck")
}

/// ~/.local/state/koduck : journal, registre des sorties, silos épinglés.
pub fn state_dir() -> PathBuf {
    std::env::var_os("KODUCK_STATE").map(PathBuf::from).unwrap_or_else(|| {
        std::env::var_os("XDG_STATE_HOME").map(PathBuf::from).unwrap_or_else(|| home().join(".local/state")).join("koduck")
    })
}

/// $XDG_RUNTIME_DIR/koduck : sockets (API, relais, vsock), dossiers de silos éphémères.
pub fn runtime_dir() -> PathBuf {
    std::env::var_os("KODUCK_RUNTIME").map(PathBuf::from).unwrap_or_else(|| {
        std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join(format!("koduck-{}", unsafe { libc::getuid() })))
            .join("koduck")
    })
}

pub fn api_socket() -> PathBuf {
    runtime_dir().join("api.sock")
}

pub fn private_dir(p: &Path) -> Result<()> {
    std::fs::create_dir_all(p).with_context(|| format!("création de {}", p.display()))?;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(d) = path.parent() {
        private_dir(d)?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Secret aléatoire persistant (créé au premier usage, 0600).
pub fn secret(path: &Path, len: usize) -> Result<Vec<u8>> {
    if let Ok(k) = std::fs::read(path) {
        if k.len() == len {
            return Ok(k);
        }
    }
    let mut k = vec![0u8; len];
    rand::rngs::OsRng.fill_bytes(&mut k);
    write_private(path, &k)?;
    Ok(k)
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
