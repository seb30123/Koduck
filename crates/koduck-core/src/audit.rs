//! Journal d'audit local : une ligne par événement, chaînée par hachage (chaque ligne
//! contient le SHA-256 de la précédente) et chiffrée (ChaCha20-Poly1305, clé 0600).
//! Jamais d'URL ni de contenu de page : seulement décisions, faits, refus, destructions.

use anyhow::{anyhow, bail, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::{BufRead, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    pub seq: u64,
    pub at: u64,
    pub prev: String,
    pub kind: String,
    pub silo: Option<String>,
    pub data: Value,
}

pub struct Journal {
    path: PathBuf,
    cipher: ChaCha20Poly1305,
    state: Mutex<(u64, String)>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        bail!("hex invalide");
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| anyhow!(e))).collect()
}

impl Journal {
    pub fn open(dir: &Path) -> Result<Journal> {
        crate::paths::private_dir(dir)?;
        let key = crate::paths::secret(&dir.join("audit.key"), 32)?;
        let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|_| anyhow!("clé du journal invalide"))?;
        let path = dir.join("audit.log");
        let j = Journal { path, cipher, state: Mutex::new((0, "0".repeat(64))) };
        let (seq, last) = j.verify()?;
        *j.state.lock().unwrap() = (seq, last);
        Ok(j)
    }

    fn seal(&self, plain: &[u8]) -> Result<String> {
        let mut n = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut n);
        let ct = self.cipher.encrypt(Nonce::from_slice(&n), plain).map_err(|_| anyhow!("chiffrement"))?;
        Ok(format!("{}:{}", hex(&n), hex(&ct)))
    }

    fn unseal(&self, line: &str) -> Result<Vec<u8>> {
        let (n, c) = line.split_once(':').ok_or_else(|| anyhow!("ligne de journal malformée"))?;
        let n = unhex(n)?;
        if n.len() != 12 {
            bail!("nonce invalide");
        }
        self.cipher.decrypt(Nonce::from_slice(&n), unhex(c)?.as_ref()).map_err(|_| anyhow!("ligne de journal altérée ou clé différente"))
    }

    pub fn append(&self, kind: &str, silo: Option<&str>, data: Value) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        let e = Entry { seq: st.0 + 1, at: crate::paths::now(), prev: st.1.clone(), kind: kind.into(), silo: silo.map(|s| s.into()), data };
        let plain = serde_json::to_vec(&e)?;
        let line = self.seal(&plain)?;
        let mut f = std::fs::OpenOptions::new().create(true).append(true).mode(0o600).open(&self.path)?;
        writeln!(f, "{line}")?;
        st.0 = e.seq;
        st.1 = hex(&Sha256::digest(&plain));
        Ok(())
    }

    /// Relit tout le journal et vérifie la chaîne. Renvoie (dernier numéro, dernier hachage).
    pub fn verify(&self) -> Result<(u64, String)> {
        let mut seq = 0;
        let mut last = "0".repeat(64);
        let Ok(f) = std::fs::File::open(&self.path) else { return Ok((seq, last)) };
        for (i, line) in std::io::BufReader::new(f).lines().enumerate() {
            let line = line?;
            let plain = self.unseal(&line).with_context(|| format!("journal, ligne {}", i + 1))?;
            let e: Entry = serde_json::from_slice(&plain)?;
            if e.prev != last || e.seq != seq + 1 {
                bail!("journal, ligne {} : chaîne rompue (ligne supprimée, déplacée ou modifiée)", i + 1);
            }
            seq = e.seq;
            last = hex(&Sha256::digest(&plain));
        }
        Ok((seq, last))
    }

    pub fn read(&self, since: u64) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        let Ok(f) = std::fs::File::open(&self.path) else { return Ok(out) };
        for line in std::io::BufReader::new(f).lines() {
            let e: Entry = serde_json::from_slice(&self.unseal(&line?)?)?;
            if e.at >= since {
                out.push(e);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_detects_tampering() {
        let dir = std::env::temp_dir().join(format!("koduck-audit-{}", rand::random::<u32>()));
        let j = Journal::open(&dir).unwrap();
        for i in 0..3 {
            j.append("test", Some("s1"), serde_json::json!({ "i": i })).unwrap();
        }
        assert_eq!(j.verify().unwrap().0, 3);
        let text = std::fs::read_to_string(dir.join("audit.log")).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        std::fs::write(dir.join("audit.log"), format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        assert!(j.verify().unwrap_err().to_string().contains("chaîne rompue"));
        assert!(!text.contains("s1"), "le journal doit être chiffré");
    }
}
