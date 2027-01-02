# Emby Proxy Player

Appli de bureau (Windows, Linux, Mac) pour regarder les films et séries d'un
serveur Emby **à travers Emby Proxy**, à la place de l'appli Emby. La lecture
se fait avec **VLC** (libVLC) : tous les formats sont lus tels quels, sans
conversion sur le serveur.

Nécessite Emby Proxy **2.7.0 ou plus** côté serveur.

## Ce que fait l'appli

- **Connexion** avec la double authentification du proxy :
  - à la première connexion du compte, le **QR code** s'affiche dans l'appli,
    à scanner avec Google Authenticator ;
  - depuis un nouvel appareil, le **code à 6 chiffres** est demandé ;
  - ensuite, plus rien pendant le délai réglé dans le proxy (6 mois par défaut).
- **Catalogue** : bibliothèques, reprise de lecture, derniers ajouts,
  recherche, fiches (résumé, année, genres, note), saisons et épisodes,
  marquer vu, favoris.
- **Lecture VLC** intégrée : pause, avance et retour, pistes audio,
  sous-titres, volume, plein écran (double-clic ou touche F), reprise là où
  on s'était arrêté.
- **Quota** : le temps restant (jour, semaine, mois) est affiché en haut et
  mis à jour chaque minute. Les messages du proxy (bienvenue, avertissements,
  coupure) s'affichent par-dessus la vidéo, et l'arrêt demandé par le proxy
  arrête la lecture.

## Installation

- **Windows** : dézipper, lancer `EmbyProxyPlayer.exe`. VLC est inclus.
- **Mac** : dézipper ; la première fois, clic droit sur l'appli → Ouvrir
  (appli non signée). VLC est inclus.
- **Linux** : installer VLC (`sudo apt install vlc`), détarer, lancer
  `EmbyProxyPlayer`.

## Depuis le code

```
pip install -r requirements.txt     # et VLC installé sur la machine
python main.py
```

Essai complet sans écran (faux serveur Emby derrière le vrai proxy, vraie
vidéo lue par VLC) : `QT_QPA_PLATFORM=offscreen python -m pytest tests`.

## Licences

Appli sous licence MIT. VLC (libVLC) est sous licence LGPL 2.1 : ses
bibliothèques sont livrées telles quelles, sans modification, avec leur
licence (`vlc/VLC-LICENSE.txt`) ; leur code source est disponible sur
videolan.org. Emby est une marque de ses propriétaires : cette appli est un
client indépendant, sans lien avec eux.
