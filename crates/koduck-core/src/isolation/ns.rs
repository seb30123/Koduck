//! Backend « ns » : bac à sable bubblewrap, sans interface réseau (--unshare-all).
//! Version dégradée pour les machines sans KVM ; refusée en profil maximal.
//! Le noyau de l'hôte reste partagé : c'est la raison de la note B sur l'axe Isolation.

use super::*;
use crate::types::{fact, Facts};
use anyhow::{bail, Context};
use std::process::{Command, Stdio};

pub struct NsBackend {
    pub bwrap: Option<PathBuf>,
    pub agent: PathBuf,
}

impl NsBackend {
    pub fn detect(agent: PathBuf) -> NsBackend {
        NsBackend { bwrap: which("bwrap"), agent }
    }

    /// Arguments bwrap. Exposés pour les tests : c'est ici que se joue le cloisonnement.
    pub fn args(&self, spec: &SandboxSpec) -> Vec<String> {
        let run = spec.dir.join("run");
        let mut a: Vec<String> = vec![
            "--unshare-all".into(), // utilisateur, pid, ipc, uts, cgroup ET réseau : seule la boucle locale existe
            "--die-with-parent".into(),
            "--new-session".into(),
            "--cap-drop".into(),
            "ALL".into(),
            "--clearenv".into(),
            "--hostname".into(),
            "localhost".into(),
            "--ro-bind".into(),
            "/usr".into(),
            "/usr".into(),
            "--symlink".into(),
            "usr/lib".into(),
            "/lib".into(),
            "--symlink".into(),
            "usr/lib64".into(),
            "/lib64".into(),
            "--symlink".into(),
            "usr/bin".into(),
            "/bin".into(),
            "--symlink".into(),
            "usr/sbin".into(),
            "/sbin".into(),
            "--proc".into(),
            "/proc".into(),
            "--dev".into(),
            "/dev".into(),
            "--tmpfs".into(),
            "/tmp".into(),
            "--tmpfs".into(),
            "/etc".into(),
        ];
        // Seulement ce que les programmes graphiques exigent de /etc : pas de machine-id,
        // pas de hostname, pas de resolv.conf (aucun DNS dans le silo).
        for e in ["/etc/fonts", "/etc/ssl", "/etc/ca-certificates", "/etc/ld.so.cache", "/etc/alternatives", "/etc/X11"] {
            if std::path::Path::new(e).exists() {
                a.extend(["--ro-bind".into(), e.into(), e.into()]);
            }
        }
        match &spec.persistent_home {
            Some(h) => a.extend(["--bind".into(), h.display().to_string(), "/home/silo".into()]),
            None => a.extend(["--tmpfs".into(), "/home".into(), "--dir".into(), "/home/silo".into()]),
        }
        a.extend(["--bind".into(), run.display().to_string(), "/run/silo".into()]);
        if let Some(d) = &spec.engine_dir {
            a.extend(["--ro-bind".into(), d.display().to_string(), d.display().to_string()]);
        }
        a.extend(["--ro-bind".into(), self.agent.display().to_string(), "/run/koduck-agent".into()]);
        a.extend(["--setenv".into(), "HOME".into(), "/home/silo".into()]);
        a.extend(["--setenv".into(), "PATH".into(), "/usr/bin:/bin".into()]);
        a.extend(["--".into(), "/run/koduck-agent".into(), "--transport".into(), "unix:/run/silo".into()]);
        a
    }
}

impl IsolationBackend for NsBackend {
    fn level(&self) -> IsolationLevel {
        IsolationLevel::Ns
    }

    fn facts(&self) -> Vec<Fact> {
        let mut f = Facts::new();
        fact(&mut f, "host.bwrap", self.bwrap.is_some());
        fact(&mut f, "host.xvfb", which("Xvfb").is_some());
        fact(&mut f, "host.x11vnc", which("x11vnc").is_some());
        f.into_values().collect()
    }

    fn create(&self, spec: SandboxSpec) -> Result<SandboxHandle> {
        if self.bwrap.is_none() {
            bail!("bubblewrap (bwrap) introuvable");
        }
        crate::paths::private_dir(&spec.dir)?;
        let run = spec.dir.join("run");
        crate::paths::private_dir(&run)?;
        Ok(SandboxHandle {
            socks_socket: run.join("socks.sock"),
            control_socket: run.join("control.sock"),
            display: DisplayEndpoint::Unix(run.join("vnc.sock")),
            spec,
            child: None,
        })
    }

    fn start(&self, h: &mut SandboxHandle) -> Result<()> {
        let bwrap = self.bwrap.as_ref().unwrap();
        let log = std::fs::File::create(h.spec.dir.join("silo.log"))?;
        let child = Command::new(bwrap)
            .args(self.args(&h.spec))
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()
            .context("lancement de bubblewrap")?;
        h.child = Some(child);
        Ok(())
    }

    fn destroy(&self, mut h: SandboxHandle) -> Result<DestroyReport> {
        let stopped = h.child.as_mut().map(kill_and_wait).unwrap_or(true);
        let removed = std::fs::remove_dir_all(&h.spec.dir).is_ok();
        Ok(DestroyReport { silo_id: h.spec.silo_id.clone(), process_stopped: stopped, work_removed: removed, kept_home: h.spec.persistent_home.is_some() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_has_no_network_and_no_host_identity_files() {
        let b = NsBackend { bwrap: Some("/usr/bin/bwrap".into()), agent: "/x/silo-agent".into() };
        let spec = SandboxSpec { silo_id: "s".into(), dir: "/tmp/s".into(), memory_mb: 1024, vcpus: 4, image: None, engine_dir: Some("/opt/camoucat".into()), persistent_home: None };
        let a = b.args(&spec).join(" ");
        assert!(a.contains("--unshare-all"));
        assert!(!a.contains("--share-net"));
        assert!(!a.contains("machine-id"));
        assert!(!a.contains("resolv.conf"));
        assert!(!a.contains("/etc/hostname"));
        assert!(a.contains("--tmpfs /home"));
        assert!(a.contains("--bind /tmp/s/run /run/silo"));
        assert!(!a.contains("XAUTHORITY") && !a.contains("/tmp/.X11-unix"), "aucun accès à l'affichage de l'hôte");
    }
}
