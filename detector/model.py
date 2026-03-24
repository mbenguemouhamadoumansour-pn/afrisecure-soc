import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix
import joblib
import os

DATASET = "data/processed/dataset_clean.csv"
MODEL_PATH   = "models/detector.pkl"
SCALER_PATH  = "models/scaler.pkl"

print("[*] Chargement du dataset...")
df = pd.read_csv(DATASET)

X = df.drop("Label", axis=1)
y = df["Label"]

# ── 1. Split train/test
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)
print(f"[*] Train : {X_train.shape} | Test : {X_test.shape}")

# ── 2. Normalisation
scaler = StandardScaler()
X_train = scaler.fit_transform(X_train)
X_test  = scaler.transform(X_test)

# ── 3. Entraînement Random Forest
print("[*] Entraînement du modèle Random Forest...")
model = RandomForestClassifier(
    n_estimators=100,
    max_depth=20,
    n_jobs=-1,
    random_state=42
)
model.fit(X_train, y_train)
print("[✓] Entraînement terminé !")

# ── 4. Évaluation
print("\n[*] Évaluation sur le jeu de test :")
y_pred = model.predict(X_test)
print(classification_report(y_test, y_pred, target_names=["Benign", "Attaque"]))

# ── 5. Sauvegarde
os.makedirs("models", exist_ok=True)
joblib.dump(model, MODEL_PATH)
joblib.dump(scaler, SCALER_PATH)
print(f"[✓] Modèle sauvegardé  → {MODEL_PATH}")
print(f"[✓] Scaler sauvegardé  → {SCALER_PATH}")
