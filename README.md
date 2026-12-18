# Koduck 3

Koduck is a Linux browser launcher that opens every browsing session in its own isolated silo, so that websites cannot link one session to another or to your real IP address. Each silo is a Cloud Hypervisor micro-VM with no network card, a read-only system and a memory-only home directory, destroyed when the silo is closed. Inside it runs a hardened browser engine (Camoucat, based on Firefox, or Camouwolf, based on Chromium) that presents a complete fingerprint drawn from real-world data: user agent, platform, screen, languages, time zone, fonts and WebGL renderer. All traffic leaves the silo through a per-silo SOCKS relay on the host, over a network chain such as Tor alone or Tor followed by a residential proxy, with Tor circuits and proxy sessions kept separate for every silo. An internal probe checks what a web page actually sees against the intended identity, and every silo receives a risk grade from A to E on each axis (network, isolation, fingerprint, host, usage), the overall grade being the worst axis. Koduck does not make you anonymous on its own: your accounts, your schedule and your behaviour can still identify you.

## Requirements

- Linux x86_64 (tested on Kali and Debian) with hardware virtualisation available as `/dev/kvm`.
  In VMware: power off the VM, then Settings > Processors > "Virtualize Intel VT-x/EPT or AMD-V/RVI".
- Rust 1.80 or later (https://rustup.rs) to build from source.
- Free disk space: about 6 GB for the Firefox image, about 10 GB more while building the Chromium image.
- Tor, for the default network chain.

The command-line messages are in French.

## 1. Install

```sh
sudo apt install bubblewrap xvfb x11vnc x11-xkb-utils tigervnc-viewer tor
git clone <repository URL> koduck3
cd koduck3
./install.sh
koduck doctor
```

`install.sh` builds the binaries if needed, copies `koduck` and `silo-agent` to `~/.local/bin` and writes `~/.config/koduck/koduck.toml`. `koduck doctor` reports what is missing on the host without starting anything.

## 2. Prepare the micro-VM

```sh
scripts/setup-vm.sh
```

This installs Cloud Hypervisor, downloads its guest kernel and the Camoucat engine, builds the guest image with mkosi (sudo is requested) and records paths and SHA-256 hashes in the configuration.

Optional second engine (Chromium, experimental):

```sh
scripts/setup-chromium.sh
```

## 3. Start Tor and test

```sh
sudo systemctl start tor
koduck silo test
```

`silo test` starts a throw-away silo, launches the browser, waits for the probe, prints the grade and destroys the silo.

## 4. Daily use

```sh
koduck silo new              # new silo: prints its id and its grade
koduck view <id>             # open the silo window (TigerVNC)
koduck silo list             # open silos and their grades
koduck silo risk <id>        # grade explained rule by rule
koduck silo close <id>       # destroy the silo
```

Options for `silo new`: `--country DE` (language and time zone of that country), `--engine camoucat` or `--engine camouwolf`, `--chain <name>`, `--pin <name>` (a pinned silo keeps its identity and an encrypted disk between sessions).

Other commands: `koduck silo logs <id>`, `koduck net check`, `koduck audit`, `koduck policy`, `koduck daemon stop`. The daemon starts by itself on the first command.

## 5. Add a residential proxy after Tor (optional)

A second, independent hop hides the Tor exit from websites. In `~/.config/koduck/koduck.toml`, replace the `url` of the `resi-1` operator with your provider's SOCKS5 address, then set `default_chain = "tor-residentiel"`. `{session}` (or `{session8}`, 8 characters) is replaced by a sticky session unique to each silo; examples are given in `koduck.example.toml`. Check the chain with:

```sh
koduck net check --chain tor-residentiel
```

Keep this file out of any repository: it contains your proxy credentials.

## 6. Update

Close your silos first, then:

```sh
git pull
./install.sh
koduck daemon stop
scripts/patch-image.sh
```

`patch-image.sh` updates the agent inside the existing guest image without rebuilding it.

## Profiles

`profile` in the configuration sets the minimum rules: `standard`, `fort` (strong) or `maximal`. The maximal profile requires a micro-VM, two independent network operators and pinned image hashes, and refuses experimental engines. The configuration can only make a profile stricter. `koduck policy --profile maximal` prints the exact rules.

## Repository layout

```text
crates/koduck-core   policy, identity, engines, isolation, network, risk, audit, silos
crates/koduck        command-line tool and daemon
crates/silo-agent    agent running inside the silo
guest/               guest image definition (mkosi) and build script
scripts/             VM setup, Chromium image, image update
data/identities.json frozen identity dataset, exported from fpgen-js 1.3.0 (Apache-2.0)
tools/               dataset export and archive helpers
```

Tests: `cargo test`.

License: MPL-2.0. Identity data: Apache-2.0 (fpgen).
