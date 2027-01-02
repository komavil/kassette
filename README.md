<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kassette-logo-sombre.svg">
    <img alt="kassette" src="docs/logo/kassette-logo-clair.svg" height="64">
  </picture>
</h1>

**by [Komavil](https://komavil.eu)** · [GitHub](https://github.com/komavil) · [YouTube](https://www.youtube.com/@komavil)

**A virtual LTO tape library**: your backup software thinks it talks to real tapes. For testing and training.
Version 0.0.1-alpha. *[Français](README.fr.md)*

![Robot view](docs/screenshots/robot-dark-en.png)

## Install

[Latest release](https://github.com/komavil/kassette/releases)

| System | File |
|---|---|
| VMware | `kassette-<version>.ova` |
| Proxmox VE, Hyper-V, KVM, server | `kassette-<version>-amd64.iso` |
| USB drive, no installation | `kassette-<version>-usb-amd64.img.xz` |

No Docker image.

## Features

- **Libraries**: IBM TS3500 or generic, LTO-5 to LTO-10
- **Cartridges** with barcodes: data, WORM, cleaning
- **iSCSI export**, password protected (CHAP)
- **Robot view**, live, with import/export door
- **SCSI command log**
- **Alerts** by e-mail
- **Sign-in**: local accounts, two-factor codes, Active Directory, Keycloak
- **Backup**, encrypted, by hand or scheduled
- **Updates** from the interface
- **Theme**: light or dark
- **Languages**: English, French

## Works with

Tried with Veeam Backup & Replication 13 and Bareos 26. Any software that drives a SCSI library can use it.

This is not an offline copy: the tapes are files on disk.

## Documentation

[Network ports](docs/ports.en.md) · [Build](docs/building.md) · [Changelog](CHANGELOG.md)

## License

[AGPL-3.0-or-later](LICENSE) — Gregory Roche and Claude Code. Emulation: [mhVTL](https://github.com/markh794/mhvtl), GPL-2.0 ([details](docs/licences.md)).

> **Artificial intelligence is amazing — don't trust it.** Written with the help of an AI: check your backups 😊
