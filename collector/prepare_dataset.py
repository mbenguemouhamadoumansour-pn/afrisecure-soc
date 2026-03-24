import pandas as pd
import numpy as np
import os
import glob

RAW_DIR = "data/raw"
OUTPUT  = "data/processed/dataset_clean.csv"

print("[*] Chargement de tous les fichiers parquet...")
files = glob.glob(f"{RAW_DIR}/*.parquet")
dfs = []
for f in files:
    print(f"    → {os.path.basename(f)}")
    df = pd.read_parquet(f)
    dfs.append(df)

df = pd.concat(dfs, ignore_index=True)
print(f"\n[*] Shape total : {df.shape}")

# ── 1. Encoder le label : Benign = 0, Attaque = 1
df['Label'] = df['Label'].apply(lambda x: 0 if str(x).strip() == 'Benign' else 1)
print(f"[*] Distribution : {df['Label'].value_counts().to_dict()}")

# ── 2. Supprimer valeurs infinies et NaN
df.replace([np.inf, -np.inf], np.nan, inplace=True)
df.dropna(inplace=True)
print(f"[*] Shape après nettoyage : {df.shape}")

# ── 3. Garder les features les plus utiles
features = [
    'Protocol', 'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
    'Fwd Packets Length Total', 'Bwd Packets Length Total',
    'Fwd Packet Length Max', 'Fwd Packet Length Min', 'Fwd Packet Length Mean',
    'Bwd Packet Length Max', 'Bwd Packet Length Min', 'Bwd Packet Length Mean',
    'Flow Bytes/s', 'Flow Packets/s',
    'Flow IAT Mean', 'Flow IAT Std', 'Flow IAT Max',
    'Fwd IAT Mean', 'Bwd IAT Mean',
    'SYN Flag Count', 'RST Flag Count', 'PSH Flag Count', 'ACK Flag Count',
    'Packet Length Min', 'Packet Length Max', 'Packet Length Mean', 'Packet Length Std',
    'Avg Packet Size', 'Fwd Packets/s', 'Bwd Packets/s',
    'Init Fwd Win Bytes', 'Init Bwd Win Bytes',
    'Label'
]
df = df[features]

# ── 4. Équilibrer les classes (éviter le biais vers Benign)
benign  = df[df['Label'] == 0].sample(n=200000, random_state=42)
attacks = df[df['Label'] == 1].sample(n=200000, random_state=42)
df = pd.concat([benign, attacks]).sample(frac=1, random_state=42)
print(f"[*] Shape équilibré : {df.shape}")

# ── 5. Sauvegarder
os.makedirs("data/processed", exist_ok=True)
df.to_csv(OUTPUT, index=False)
print(f"\n[✓] Dataset propre sauvegardé → {OUTPUT}")
print(f"[✓] Prêt pour l'entraînement ML !")
