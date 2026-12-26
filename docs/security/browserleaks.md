# Bilan d’observation BrowserLeaks (Linux Mint, Firefox natif)

## Contexte de l’essai

Observation réalisée sur **Linux Mint** avec **Firefox natif** (`/usr/lib/firefox/firefox`)
lancé dans une boîte Antyx (profil temporaire durci, **sans proxy externe**), avec le
filtre réseau limité aux noms DNS exacts de BrowserLeaks (incluant `tls`, `tls10`,
`tls11`, `tls12`, `tls13` et `quic.browserleaks.com`).

- **24 pages réelles visitées**.
- Aucun identifiant, aucune adresse IP ni valeur d’empreinte brute n’est publiée.
- Aucun score global n’est attribué : ce relevé décrit uniquement les comportements observés.

## Constats par surface

| Surface / Page | Constat observé |
|---|---|
| **IP** | Adresse IP publique visible (essai effectué hors proxy externe). |
| **JavaScript** | Le fuseau horaire et le nombre de cœurs exposent les valeurs rapportées. |
| **WebRTC** | `false` — *No Leak*. |
| **Canvas** | Signature différente entre deux profils neufs, mais mesurable. |
| **WebGL** | Désactivé. |
| **Polices (Fonts)** | Empreinte stable sur deux profils neufs. |
| **Géolocalisation** | `denied`. |
| **Features** | `RTC` et `geolocation` à `false`. |
| **TLS** (`tls`, `tls10/11/12/13.browserleaks.com`) | Empreinte TLS observable. |
| **Proxy** | Détection non concluante. |
| **QUIC** (`quic.browserleaks.com`) | `false`. |
| **TCP/IP** | Informations TCP présentes. |
| **HTTP/2** | `N/A` (HTTP/2 désactivé dans le profil temporaire). |
| **Chrome Extensions** | Non applicable (navigateur Firefox). |
| **WebGPU** | Pas d’adaptateur disponible. |
| **Client Hints** | Page consultée. |
| **DNS** | Erreur / non concluant sans autoriser environ 50 hôtes dynamiques (incompatible avec la liste blanche exacte bornée). |
| **CSS** | Surface mesurable. |
| **ClientRects (`rects`)** | 4 chaînes identiques entre deux profils neufs. |
| **GPC** | En-tête `Sec-GPC=1` transmis. |
| **Flash** | Absent. |
| **Silverlight** | Absent. |
| **Java** | Redirige vers la page JavaScript. |
| **Resource URLs** | Page consultée, résultat non concluant. |

## Portée

Cet essai confirme la réduction de plusieurs surfaces réseau et navigateur dans le
profil temporaire (WebRTC, WebGL, WebGPU, QUIC, HTTP/2, géolocalisation, anciens
greffons) tout en rappelant les limites attendues hors proxy externe : IP publique
et informations TCP/TLS observables, et plusieurs signaux d’empreinte navigateur
(polices, CSS, ClientRects, JS) mesurables ou stables entre profils.
