# kassette: build from source

Debian 13, root required. `DIR` is the GnuPG folder of your own signing key. Put the matching public keys in `appliance/socle/`
(`socle-publication.gpg` and `kassette-publication.gpg`).

```sh
S=0.0.3          # base system version
V=0.0.1-alpha    # kassette version

# base system, from https://github.com/komavil/socle-immuable-debian cloned next to this folder
sudo ../socle-immuable-debian/construction/build-socle.sh $S --signature DIR --out dist/socle-$S
# kassette image (mhVTL is compiled from source in a throw-away Debian environment)
sudo appliance/build-appli.sh image $V --socle dist/socle-$S --signature DIR
# the two images go together
python3 appliance/socle-immuable/outils/paires.py ajouter --liste dist/appli-$V/kassette.paires --socle dist/socle-$S --appli dist/appli-$V
gpg --homedir DIR --detach-sign --output dist/appli-$V/kassette.paires.sig dist/appli-$V/kassette.paires
# OVA, ISO and USB image, in dist/livrables-$V/
sudo appliance/build-appli.sh livrables $V --socle dist/socle-$S --signature DIR --formats iso,ova,usb
```
