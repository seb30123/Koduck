//! Backend « vm » : une micro-VM Cloud Hypervisor (KVM) par silo.
//! - racine en lecture seule (image par moteur, empreinte SHA-256 vérifiée avant chaque lancement) ;
//! - éphémère : aucun disque inscriptible (/home/silo en mémoire dans la VM) ;
//! - épinglé : un disque de travail chiffré dans l'invité (clé gardée côté hôte, 0600) ;
//! - AUCUNE carte réseau : seul le vsock relie la VM à l'hôte ;
//! - pas de GPU : rendu logiciel, l'hôte ne reçoit que des pixels.

use super::*;
use crate::types::{fact, Facts};
use anyhow::{bail, Context};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::process::{Command, Stdio};

pub struct VmBackend {
    pub cloud_hypervisor: Option<PathBuf>,
    pub kernel: Option<PathBuf>,
    /// (chemin, empreinte attendue) par image.
    pub images: Vec<(PathBuf, Option<String>)>,
    pub kernel_sha256: Option<String>,
    pub work_disk_mb: u64,
}

pub fn sha256_file(p: &std::path::Path) -> Result<String> {
    let mut f = std::fs::File::open(p).with_context(|| format!("ouverture de {}", p.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn kvm_usable() -> bool {
    std::fs::OpenOptions::new().read(true).write(true).open("/dev/kvm").is_ok()
}

impl VmBackend {
    /// Vérifie noyau et images. Some(true) = tout correspond ; Some(false) = un écart ;
    /// None = au moins une empreinte non déclarée.
    pub fn verify_images(&self) -> Option<bool> {
        let mut all_declared = true;
        let mut items: Vec<(PathBuf, Option<String>)> = self.images.clone();
        if let Some(k) = &self.kernel {
            items.push((k.clone(), self.kernel_sha256.clone()));
        }
        if items.is_empty() {
            return None;
        }
        for (p, want) in items {
            match want {
                None => all_declared = false,
                Some(w) => match sha256_file(&p) {
                    Ok(got) if got.eq_ignore_ascii_case(&w) => {}
                    _ => return Some(false),
                },
            }
        }
        all_declared.then_some(true)
    }

    /// Cloud Hypervisor récent (v50+) exige image_type= sur chaque disque ; les anciens refusent l'option.
    fn wants_image_type(&self) -> bool {
        static CACHE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let Some(ch) = self.cloud_hypervisor.clone() else { return false };
        *CACHE.get_or_init(|| {
            Command::new(ch)
                .arg("--help")
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).contains("image_type") || String::from_utf8_lossy(&o.stderr).contains("image_type"))
                .unwrap_or(false)
        })
    }

    pub fn args(&self, h: &SandboxHandle, vsock: &std::path::Path, work: Option<&std::path::Path>) -> Vec<String> {
        let image = h.spec.image.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
        let raw = if self.wants_image_type() { ",image_type=raw" } else { "" };
        let mut a: Vec<String> = vec![
            "--kernel".into(),
            self.kernel.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
            "--cmdline".into(),
            "console=ttyS0 root=/dev/vda ro rootwait systemd.unit=koduck-silo.target systemd.show_status=1".into(),
            "--cpus".into(),
            format!("boot={}", h.spec.vcpus),
            "--memory".into(),
            format!("size={}M", h.spec.memory_mb),
            "--disk".into(),
            format!("path={image},readonly=on{raw}"),
            "--vsock".into(),
            format!("cid=3,socket={}", vsock.display()),
            "--rng".into(),
            "src=/dev/urandom".into(),
            // Console série vers un fichier : c'est le seul moyen de voir le démarrage de l'invité
            // (koduck silo logs <id>). hvc0 était désactivé : rien n'était visible.
            "--console".into(),
            "off".into(),
            "--serial".into(),
            format!("file={}", h.spec.dir.join("serial.log").display()),
            "--seccomp".into(),
            "true".into(),
            // Pas de --net, pas de --gpu, pas de --fs : rien d'autre ne relie la VM à l'hôte.
        ];
        // Silo éphémère : aucun disque inscriptible, /home/silo est en mémoire dans la VM.
        // Silo épinglé : un second disque, chiffré dans l'invité.
        if let Some(w) = work {
            let i = a.iter().position(|x| x.starts_with("path=") && x.contains("readonly=on")).unwrap();
            a.insert(i + 1, format!("path={}{raw}", w.display()));
        }
        a
    }
}

impl IsolationBackend for VmBackend {
    fn level(&self) -> IsolationLevel {
        IsolationLevel::Vm
    }

    fn facts(&self) -> Vec<Fact> {
        let mut f = Facts::new();
        fact(&mut f, "host.kvm", kvm_usable());
        fact(&mut f, "host.cloud_hypervisor", self.cloud_hypervisor.is_some());
        fact(&mut f, "vm.kernel_present", self.kernel.as_ref().map(|k| k.exists()).unwrap_or(false));
        if let Some(v) = self.verify_images() {
            fact(&mut f, "vm.images_verified", v);
        }
        f.into_values().collect()
    }

    fn create(&self, spec: SandboxSpec) -> Result<SandboxHandle> {
        if self.cloud_hypervisor.is_none() {
            bail!("cloud-hypervisor introuvable");
        }
        if !kvm_usable() {
            bail!("/dev/kvm inaccessible");
        }
        if self.verify_images() == Some(false) {
            bail!("empreinte d'image ou de noyau différente de l'attendue");
        }
        crate::paths::private_dir(&spec.dir)?;
        let vsock = spec.dir.join("vsock.sock");
        Ok(SandboxHandle {
            socks_socket: PathBuf::from(format!("{}_{PORT_SOCKS}", vsock.display())),
            control_socket: PathBuf::from(format!("{}_{PORT_CONTROL}", vsock.display())),
            display: DisplayEndpoint::Vsock(vsock, PORT_VNC),
            spec,
            child: None,
        })
    }

    fn start(&self, h: &mut SandboxHandle) -> Result<()> {
        let vsock = h.spec.dir.join("vsock.sock");
        let work = h.spec.persistent_home.as_ref().map(|p| p.join("work.img"));
        if let Some(w) = &work {
            if !w.exists() {
                let f = std::fs::File::create(w)?;
                f.set_len(self.work_disk_mb * 1024 * 1024)?; // creux : l'invité le chiffre et le formate
            }
        }
        let log = std::fs::File::create(h.spec.dir.join("vmm.log"))?;
        let child = Command::new(self.cloud_hypervisor.as_ref().unwrap())
            .args(self.args(h, &vsock, work.as_deref()))
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()
            .context("lancement de cloud-hypervisor")?;
        h.child = Some(child);
        Ok(())
    }

    fn destroy(&self, mut h: SandboxHandle) -> Result<DestroyReport> {
        let stopped = h.child.as_mut().map(kill_and_wait).unwrap_or(true);
        // Éphémère : rien n'a été écrit sur le disque de l'hôte hors sockets et journaux de la VM.
        let removed = std::fs::remove_dir_all(&h.spec.dir).is_ok();
        Ok(DestroyReport { silo_id: h.spec.silo_id.clone(), process_stopped: stopped, work_removed: removed, kept_home: h.spec.persistent_home.is_some() })
    }
}

/// VM orphelines : cloud-hypervisor de cet utilisateur dont la ligne de commande vise un dossier
/// de silo de Koduck (`<runtime>/silos/`), laissées par un démon tué brutalement. Aucun démon ne
/// les gère plus : elles gardent l'image ouverte et leur silo. Renvoie les pid arrêtés.
pub fn reap_orphans(silos_dir: &std::path::Path, keep: &[u32]) -> Vec<u32> {
    let uid = unsafe { libc::getuid() };
    let needle = silos_dir.to_string_lossy().to_string();
    let mut found = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else { return found };
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        if keep.contains(&pid) {
            continue;
        }
        use std::os::unix::fs::MetadataExt;
        if e.metadata().map(|m| m.uid()).ok() != Some(uid) {
            continue;
        }
        let Ok(raw) = std::fs::read(e.path().join("cmdline")) else { continue };
        let args: Vec<String> = raw.split(|b| *b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
        let is_vmm = args.first().map(|a| a.rsplit('/').next().unwrap_or("").contains("cloud-hypervisor")).unwrap_or(false);
        if is_vmm && args.iter().any(|a| a.contains(&needle)) {
            found.push(pid);
        }
    }
    for p in &found {
        unsafe { libc::kill(*p as i32, libc::SIGTERM) };
    }
    for _ in 0..30 {
        if found.iter().all(|p| unsafe { libc::kill(*p as i32, 0) } != 0) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    for p in &found {
        if unsafe { libc::kill(*p as i32, 0) } == 0 {
            unsafe { libc::kill(*p as i32, libc::SIGKILL) };
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_has_no_network_gpu_or_shared_fs() {
        let b = VmBackend { cloud_hypervisor: Some("/usr/bin/cloud-hypervisor".into()), kernel: Some("/k".into()), images: vec![], kernel_sha256: None, work_disk_mb: 2048 };
        let spec = SandboxSpec { silo_id: "s".into(), dir: "/tmp/s".into(), memory_mb: 1024, vcpus: 4, image: Some("/img".into()), engine_dir: None, persistent_home: None };
        let h = SandboxHandle { spec, child: None, socks_socket: "/a".into(), control_socket: "/b".into(), display: DisplayEndpoint::Unix("/c".into()) };
        let a = b.args(&h, std::path::Path::new("/tmp/s/vsock.sock"), None).join(" ");
        assert_eq!(a.matches("path=").count(), 1, "un éphémère n'a aucun disque inscriptible");
        for banned in ["--net", "--gpu", "--fs", "--pmem", "--user-device", "--device"] {
            assert!(!a.split(' ').any(|x| x == banned), "{banned} présent");
        }
        assert!(a.contains("readonly=on"));
        assert!(a.contains("boot=4") && a.contains("size=1024M"));
    }

    #[test]
    fn hash_mismatch_detected() {
        let p = std::env::temp_dir().join(format!("koduck-img-{}", rand::random::<u32>()));
        std::fs::write(&p, b"image").unwrap();
        let good = sha256_file(&p).unwrap();
        let mut b = VmBackend { cloud_hypervisor: None, kernel: None, images: vec![(p.clone(), Some(good))], kernel_sha256: None, work_disk_mb: 1 };
        assert_eq!(b.verify_images(), Some(true));
        b.images[0].1 = Some("00".repeat(32));
        assert_eq!(b.verify_images(), Some(false));
        b.images[0].1 = None;
        assert_eq!(b.verify_images(), None);
    }
}
