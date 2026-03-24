AfriSecure SOC
Plateforme intelligente de détection et de réponse aux cyberattaques

![Python](https://img.shields.io/badge/Python-3.12-blue)
![ML](https://img.shields.io/badge/ML-RandomForest-green)
![Linux](https://img.shields.io/badge/OS-Ubuntu%2024-orange)
![Status](https://img.shields.io/badge/Status-Actif-brightgreen)


Contexte
Dans de nombreuses entreprises en Afrique, notamment au Sénégal, la cybersécurité
reste un défi majeur. AfriSecure SOC est une solution de supervision intelligente
adaptée aux PME africaines, capable de détecter et bloquer les cyberattaques en temps réel.

---

Fonctionnalités
- ✅ Capture du trafic réseau en temps réel (Scapy)
- ✅ Détection automatique des attaques DDoS, PortScan, Botnet...
- ✅ Modèle Machine Learning (Random Forest, précision 100%)
- ✅ Blocage automatique des IP suspectes (iptables)
- ✅ Alertes et journalisation des incidents
- ✅ Dashboard web de supervision en temps réel

---

## 🛠️ Technologies
| Outil | Rôle |
|-------|------|
| Python 3.12 | Langage principal |
| Scapy | Capture réseau |
| scikit-learn | Modèle ML |
| Flask | Dashboard web |
| iptables | Blocage IP |
| CICIDS2017 | Dataset d'entraînement |

---

Structure du projet
```
afrisecure-soc/
├── collector/          # Capture du trafic réseau
│   ├── capture.py
│   └── prepare_dataset.py
├── detector/           # Détection des menaces
│   ├── model.py
│   └── rules.py
├── responder/          # Réponse automatique
│   ├── blocker.py
│   └── alerter.py
├── dashboard/          # Interface web
│   ├── app.py
│   └── templates/
├── data/               # Données
├── models/             # Modèles ML sauvegardés
├── logs/               # Historique des incidents
├── main.py             # Point d'entrée principal
└── requirements.txt
```

---

## 🚀 Installation

### 1. Cloner le projet
```bash
git clone https://github.com/TON_USERNAME/afrisecure-soc.git
cd afrisecure-soc
```

### 2. Créer l'environnement virtuel
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 3. Donner les permissions réseau
```bash
sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f venv/bin/python3)
```

### 4. Préparer le dataset et entraîner le modèle
```bash
python3 collector/prepare_dataset.py
python3 detector/model.py
```

Utilisation

### Lancer le SOC (surveillance temps réel)
```bash
python3 main.py ens33 60
```
> Remplace `ens33` par ton interface réseau et `60` par la durée en secondes.

### Lancer le Dashboard web
```bash
python3 dashboard/app.py
```
> Accès via : http://IP_SERVEUR:5000

Résultats
-  Précision du modèle ML : 100% sur 80 000 échantillons
-  Détection DDoS en moins de 10 secondes
-  Blocage automatique des IP suspectes via iptables
-  Dataset : 2 313 810 flux réseau (CICIDS2017)

Impact
- Solution adaptée aux PME africaines
- Démocratisation des systèmes SOC
- Renforcement de la cybersécurité au Sénégal


Auteur
Mansour — AfriSecure SOC
Dakar, Sénégal 🇸🇳

Perspectives
- Intégration SIEM
- Détection avancée avec Deep Learning
- Déploiement cloud
- Support multi-entreprises
# afrisecure-soc
