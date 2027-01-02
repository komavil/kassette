<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kassette-logo-sombre.svg">
    <img alt="kassette" src="docs/logo/kassette-logo-clair.svg" height="64">
  </picture>
</h1>

**by [Komavil](https://komavil.eu)** · [GitHub](https://github.com/komavil) · [YouTube](https://www.youtube.com/@komavil)

**Une bandothèque LTO virtuelle** : votre logiciel de sauvegarde croit parler à de vraies bandes. Pour les essais et la formation.
Version 0.0.1-alpha. *[English](README.md)*

![Robot](docs/screenshots/robot-dark-fr.png)

## Installation

[Dernière version](https://github.com/komavil/kassette/releases)

| Système | Fichier |
|---|---|
| VMware | `kassette-<version>.ova` |
| Proxmox VE, Hyper-V, KVM, serveur | `kassette-<version>-amd64.iso` |
| Clé USB, sans installation | `kassette-<version>-usb-amd64.img.xz` |

Pas d'image Docker.

## Fonctions

- **Bibliothèques** IBM TS3500 ou génériques, LTO-5 à LTO-10
- **Cartouches** avec codes-barres : données, WORM, nettoyage
- **Export iSCSI** protégé par mot de passe (CHAP)
- **Robot** animé, porte d'import et d'export
- **Journal** des commandes SCSI
- **Alertes** par e-mail
- **Connexion** : comptes locaux, double authentification, Active Directory, Keycloak
- **Sauvegarde** chiffrée, à la main ou planifiée
- **Mises à jour** depuis l'interface
- **Thème** : clair ou sombre
- **Langues** : français, anglais

## Compatible avec

Essayé avec Veeam Backup & Replication 13 et Bareos 26. Tout logiciel qui pilote une bibliothèque SCSI peut l'utiliser.

Ce n'est pas une copie hors ligne : les bandes sont des fichiers sur disque.

## Documentation

[Ports réseau](docs/ports.md) · [Construction](docs/building.md) · [Versions](CHANGELOG.md)

## Licence

[AGPL-3.0-or-later](LICENSE) — Gregory Roche et Claude Code. Émulation : [mhVTL](https://github.com/markh794/mhvtl), GPL-2.0 ([détail](docs/licences.md)).

> **L'intelligence artificielle est formidable, ne lui faites pas confiance.** Écrit avec l'aide d'une IA : vérifiez vos sauvegardes 😊
