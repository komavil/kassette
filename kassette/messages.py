"""Messages d'erreur de l'API en français. Les messages sont écrits en anglais dans le code ; l'API les traduit
quand l'interface demande le français (en-tête X-Langue: fr, sinon Accept-Language). Chaque entrée : motif
(expression régulière sur le message anglais complet) → modèle français ({0}, {1}… = groupes du motif).
tools/i18n-check.py vérifie que chaque message du code a une entrée.

Messages communs des appliances (compte, double authentification, enrôlement, console : règle
docs/socle-appliances-acces-admin.md du workspace, § 4) : MSG, clé commune → (français, anglais). L'API les renvoie
avec leur clé ({"detail": texte, "key": clé}) ; l'interface les affiche dans sa langue à partir de la clé."""
from __future__ import annotations

import re

MSG: dict[str, tuple[str, str]] = {
    'auth.session': ('Session expirée : se reconnecter.', 'Session expired: sign in again.'),
    'enrol.deja_fait': ('Le compte administrateur existe déjà.', 'The administrator account already exists.'),
    'etat.abime': ('{fichier} est abîmé sur le disque de données. Page Système immuable : revenir à une version de la configuration '
                   'signée.',
                   '{fichier} is damaged on the data disk. Immutable system page: go back to a version of the signed configuration.'),
    # socle d'administration des applis locales (docs/socle-administration-applis.md)
    'acces.role': ('Droits insuffisants : rôle {role} requis.', 'Insufficient rights: {role} role required.'),
    'travaux.pause': ('Mise en service d\'une mise à jour ou redémarrage en cours : réessayer dans quelques minutes.',
                      'An update is being put into service or the machine is restarting: try again in a few minutes.'),
    'sauvegarde.phrase_absente': ('Phrase de passe des sauvegardes à saisir (12 caractères au moins).',
                                  'Enter the backup passphrase (at least 12 characters).'),
    'sauvegarde.en_cours': ('Une sauvegarde ou une restauration est déjà en cours.',
                            'A backup or a restore is already running.'),
    'sauvegarde.destination_absente': ('Aucune destination de sauvegarde réglée.', 'No backup destination set.'),
    'sauvegarde.introuvable': ('Fichier de sauvegarde introuvable.', 'Backup file not found.'),
}


def text(key: str, lang: str = 'fr', **params) -> str:
    """Texte d'un message commun dans la langue demandée."""
    fr, en = MSG[key]
    return (en if lang == 'en' else fr).format(**params)


FR: list[tuple[str, str]] = [
    (r'tape activity check already running', 'relevé des bandes déjà en cours'),
    (r'nft failed: (.+)', 'nft en échec : {0}'),
    (r'iSCSI sessions still refused', 'refus des sessions iSCSI non levé'),
    (r'immutable system not active on this machine', 'système immuable non actif sur cette machine'),
    (r'unreadable account database: (.*)', 'base des comptes illisible : {0}'),
    (r'API tokens are not accepted for this action: sign in to the interface',
     'jeton d\'API refusé pour cette action : se connecter à l\'interface'),
    (r'format: kassette-config expected', 'format : kassette-config attendu'),
    (r'invalid work folder: link or file in the path', 'dossier de travail invalide : lien ou fichier dans le chemin'),
    # système
    (r'PEM certificate and private key expected', 'certificat et clé privée PEM attendus'),
    # bibliothèques et cartouches
    (r'library not found', 'bibliothèque introuvable'),
    (r'license file not found', 'fichier de licence introuvable'),
    (r'version not available', 'version non disponible'),
    (r'a library with this name already exists', 'une bibliothèque porte déjà ce nom'),
    (r'nine libraries at most', 'neuf bibliothèques au plus'),
    (r'more cartridges than storage slots', 'plus de cartouches que d\'emplacements'),
    (r'barcodes already used: (.+)', 'codes-barres déjà utilisés : {0}'),
    (r'invalid change: (.+)', 'modification refusée : {0}'),
    (r'type the library name to confirm', 'saisir le nom de la bibliothèque pour confirmer'),
    (r'only (\d+) free slots', 'seulement {0} emplacements libres'),
    (r'invalid barcode', 'code-barres invalide'),
    (r'type the barcode to confirm', 'saisir le code-barres pour confirmer'),
    (r'cartridge not found', 'cartouche introuvable'),
    (r'barcode required', 'code-barres requis'),
    (r'(\S+) belongs to library (\S+)', '{0} appartient à la bibliothèque {1}'),
    (r'(\S+) is already in the library \(slot (.+)\)', '{0} est déjà dans la bibliothèque (emplacement {1})'),
    (r'invalid settings: (.+)', 'réglages refusés : {0}'),
    (r'duplicate barcode: (\S+)', 'code-barres en double : {0}'),
    (r'(\S+): slot (\d+) beyond (\d+)', '{0} : emplacement {1} au-delà de {2}'),
    (r'slot (\d+) used twice', 'emplacement {0} occupé deux fois'),
    (r'(\S+): a cleaning cartridge starts with CLN', '{0} : une cartouche de nettoyage commence par CLN'),
    (r'(\S+): suffix (\S+) does not match (\S+) \((\w+), expected (\S+)\)',
     '{0} : suffixe {1} incompatible avec {2} ({3}, attendu {4})'),
    (r'duplicate initiator: (\S+)', 'initiateur en double : {0}'),
    (r'capacity beyond the native capacity of (\S+) \((\d+) MB\)', 'capacité au-delà de la capacité native {0} ({1} Mo)'),
    (r'invalid CHAP key: (.+)', 'clé CHAP invalide : {0}'),
    (r'CHAP secret: 12 to 255 printable characters without spaces', 'secret CHAP : 12 à 255 caractères imprimables sans blanc'),
    (r'missing CHAP secret for (\S+) \((.+)\)', 'secret CHAP manquant pour {0} ({1})'),
    (r'duplicate library identifier: (\d+)', 'identifiant de bibliothèque en double : {0}'),
    (r'duplicate library name: (\S+)', 'nom de bibliothèque en double : {0}'),
    (r'barcode (\S+) in two libraries \((.+)\)', 'code-barres {0} dans deux bibliothèques ({1})'),
    (r'prefix: 1 to 5 capital letters', 'préfixe : 1 à 5 lettres majuscules'),
    (r'range out of bounds \((\d+) numbers at most with this prefix\)', 'plage hors limites ({0} numéros au plus avec ce préfixe)'),
    (r'a cleaning cartridge has the CLN prefix', 'une cartouche de nettoyage a le préfixe CLN'),
    (r'initiators connected \((.+)\): disconnect them or force', 'initiateurs connectés ({0}) : déconnectez-les ou forcez'),
    (r'library required to create the cartridge', 'bibliothèque requise pour créer la cartouche'),
    (r'invalid cartridge type', 'type de cartouche invalide'),
    (r'library still configured: (.+)', 'bibliothèque encore configurée : {0}'),
    (r'identifier out of bounds', 'identifiant hors limites'),
    (r'invalid work folder', 'dossier de travail invalide'),
    (r'changer not found on the local loopback \(library stopped\?\)', 'changeur absent du bouclage local (bibliothèque arrêtée ?)'),
    (r'invalid port: (.+)', 'port invalide : {0}'),
    # fichier de configuration
    (r'file too large \(4 MiB max\)', 'fichier trop gros (4 Mio au plus)'),
    (r'https:// address expected', 'adresse https:// attendue'),
    (r'unreadable file: (.+)', 'fichier illisible : {0}'),
    (r'a mapping is expected at the top level', 'un dictionnaire est attendu au premier niveau'),
    (r'format: kassette-config expected', 'format : kassette-config attendu'),
    (r'invalid configuration: (.+)', 'configuration invalide : {0}'),
    (r'unknown section: (.+)', 'section inconnue : {0}'),
    (r'passphrase: 12 characters at least', 'phrase de passe : 12 caractères au moins'),
    (r'the file holds encrypted secrets: passphrase required', 'le fichier contient des secrets chiffrés : phrase de passe requise'),
    (r'wrong passphrase or altered secrets', 'phrase de passe incorrecte ou secrets altérés'),
    # moteur
    (r'kassette-agent unreachable: (.+)', 'kassette-agent injoignable : {0}'),
    (r'invalid answer from kassette-agent', 'réponse invalide de kassette-agent'),
    (r'agent error', 'erreur du moteur'),
    (r'program not found: (.+)', 'programme absent : {0}'),
    (r'timeout: (.+)', 'délai dépassé : {0}'),
    (r'configuration refused: (.+)', 'configuration refusée : {0}'),
    (r'invalid CHAP secret', 'secret CHAP invalide'),
    (r'invalid address', 'adresse invalide'),
    (r'cartridge folder: link refused: (.+)', 'dossier des cartouches : lien refusé : {0}'),
    (r'unknown action: (.+)', 'action inconnue : {0}'),
    (r'unknown operation: (.+)', 'opération inconnue : {0}'),
    (r'args: object expected', 'args : objet attendu'),
    (r'since: timestamp in microseconds expected', 'since : horodatage en microsecondes attendu'),
    # messages de validation de pydantic (champ : message)
    (r'Field required', 'champ requis'),
    (r'Value error, (.+)', '{0}'),
    (r'String should match pattern \'(.+)\'', 'le texte doit correspondre au motif {0}'),
    (r'String should have at least (\d+) characters?', '{0} caractère(s) au moins'),
    (r'String should have at most (\d+) characters?', '{0} caractère(s) au plus'),
    (r'Input should be greater than or equal to (\S+)', 'valeur supérieure ou égale à {0} attendue'),
    (r'Input should be less than or equal to (\S+)', 'valeur inférieure ou égale à {0} attendue'),
    (r'Input should be a valid integer.*', 'nombre entier attendu'),
    (r'Input should be a valid string', 'texte attendu'),
    (r'Input should be a valid boolean.*', 'oui / non attendu'),
    (r'Input should be (.+)', 'valeur attendue : {0}'),
    (r'Extra inputs are not permitted', 'champ inconnu'),
    (r'List should have at most (\d+) items? after validation.*', '{0} élément(s) au plus'),
    (r'List should have at least (\d+) items? after validation.*', '{0} élément(s) au moins'),
]
_COMPILED = [(re.compile(p + r'\Z'), m) for p, m in FR]


def to_fr(msg: str) -> str:
    """Traduction française d'un message anglais ; « a ; b » et « champ : message » traduits par morceaux ;
    message inconnu (sortie d'un programme externe, par exemple) rendu tel quel."""
    if not isinstance(msg, str):
        return msg
    if '\n' in msg:
        return '\n'.join(to_fr(x) for x in msg.split('\n'))
    for rx, tpl in _COMPILED:
        m = rx.match(msg)
        if m:
            return tpl.format(*[to_fr(g) if g else g for g in m.groups()])
    if ': ' in msg:   # « champ : message » (validation) ou « contexte: message »
        head, tail = msg.split(': ', 1)
        t2 = to_fr(tail)
        if t2 != tail:
            return f'{head} : {t2}'
    return msg


def lang_of(headers) -> str:
    v = (headers.get('x-langue') or '').strip().lower()[:2]
    if v in ('fr', 'en'):
        return v
    al = (headers.get('accept-language') or '').lower()
    return 'fr' if al.startswith('fr') else 'en'


def localize(detail, lang: str):
    if isinstance(detail, dict) and detail.get('key') in MSG:   # message commun : texte de la langue + clé
        return text(detail['key'], lang, **(detail.get('params') or {}))
    if lang != 'fr':
        return detail
    if isinstance(detail, str):
        return to_fr(detail)
    if isinstance(detail, list):   # erreurs de validation de FastAPI
        out = []
        for e in detail:
            if isinstance(e, dict) and 'msg' in e:
                e = dict(e, msg=to_fr(e['msg']))
            out.append(e)
        return out
    return detail
