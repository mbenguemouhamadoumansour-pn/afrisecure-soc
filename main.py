from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime
import pandas as pd
import numpy as np
import joblib
import os
import threading
import time

from detector.rules   import check_ddos, check_portscan
from responder.blocker  import block_ip
from responder.alerter  import log_incident

# ── Chargement du modèle ML
MODEL_PATH  = "models/detector.pkl"
SCALER_PATH = "models/scaler.pkl"
LOG_FILE    = "logs/incidents.log"
TRAFFIC_LOG = "data/raw/traffic_live.csv"

print("[*] Chargement du modèle ML...")
model  = joblib.load(MODEL_PATH)
scaler = joblib.load(SCALER_PATH)
print("[✓] Modèle chargé !")

# ── Liste des IP déjà bloquées
blocked_ips = set()

os.makedirs("logs", exist_ok=True)
os.makedirs("data/raw", exist_ok=True)

# ── Initialiser le fichier de trafic live
if not os.path.exists(TRAFFIC_LOG):
    pd.DataFrame(columns=[
        "timestamp","src_ip","dst_ip","protocol",
        "src_port","dst_port","length","prediction"
    ]).to_csv(TRAFFIC_LOG, index=False)

def get_protocol(packet):
    if packet.haslayer(TCP):  return "TCP"
    if packet.haslayer(UDP):  return "UDP"
    if packet.haslayer(ICMP): return "ICMP"
    return "OTHER"

def get_ports(packet):
    if packet.haslayer(TCP):
        return packet[TCP].sport, packet[TCP].dport
    if packet.haslayer(UDP):
        return packet[UDP].sport, packet[UDP].dport
    return 0, 0

def build_features(packet):
    """Construit un vecteur de features pour le modèle ML"""
    length = len(packet)
    src_port, dst_port = get_ports(packet)
    proto = 6 if packet.haslayer(TCP) else (17 if packet.haslayer(UDP) else 1)

    features = {
        'Protocol': proto,
        'Flow Duration': 0,
        'Total Fwd Packets': 1,
        'Total Backward Packets': 0,
        'Fwd Packets Length Total': length,
        'Bwd Packets Length Total': 0,
        'Fwd Packet Length Max': length,
        'Fwd Packet Length Min': length,
        'Fwd Packet Length Mean': length,
        'Bwd Packet Length Max': 0,
        'Bwd Packet Length Min': 0,
        'Bwd Packet Length Mean': 0,
        'Flow Bytes/s': length,
        'Flow Packets/s': 1,
        'Flow IAT Mean': 0,
        'Flow IAT Std': 0,
        'Flow IAT Max': 0,
        'Fwd IAT Mean': 0,
        'Bwd IAT Mean': 0,
        'SYN Flag Count': 1 if (packet.haslayer(TCP) and packet[TCP].flags & 0x02) else 0,
        'RST Flag Count': 1 if (packet.haslayer(TCP) and packet[TCP].flags & 0x04) else 0,
        'PSH Flag Count': 1 if (packet.haslayer(TCP) and packet[TCP].flags & 0x08) else 0,
        'ACK Flag Count': 1 if (packet.haslayer(TCP) and packet[TCP].flags & 0x10) else 0,
        'Packet Length Min': length,
        'Packet Length Max': length,
        'Packet Length Mean': length,
        'Packet Length Std': 0,
        'Avg Packet Size': length,
        'Fwd Packets/s': 1,
        'Bwd Packets/s': 0,
        'Init Fwd Win Bytes': packet[TCP].window if packet.haslayer(TCP) else 0,
        'Init Bwd Win Bytes': 0,
    }
    return pd.DataFrame([features])

def analyze_packet(packet):
    """Analyse chaque paquet capturé"""
    if not packet.haslayer(IP):
        return

    src_ip   = packet[IP].src
    dst_ip   = packet[IP].dst
    protocol = get_protocol(packet)
    src_port, dst_port = get_ports(packet)
    length   = len(packet)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Ignorer les IP déjà bloquées
    if src_ip in blocked_ips:
        return

    attack_detected = False
    attack_type     = ""

    # ── Règle 1 : Détection DDoS
    if check_ddos(src_ip):
        attack_detected = True
        attack_type     = "DDoS"

    # ── Règle 2 : Détection PortScan
    elif check_portscan(src_ip, dst_port):
        attack_detected = True
        attack_type     = "PortScan"

    # ── Règle 3 : Modèle ML
    else:
        try:
            features = build_features(packet)
            features_scaled = scaler.transform(features)
            prediction = model.predict(features_scaled)[0]
            if prediction == 1:
                attack_detected = True
                attack_type     = "ML-Détecté"
        except:
            pass

    # ── Réponse automatique
    if attack_detected:
        print(f"[🚨 ALERTE] {timestamp} | {src_ip} → {attack_type}")
        block_ip(src_ip, attack_type)
        log_incident(src_ip, attack_type)
        blocked_ips.add(src_ip)
    else:
        print(f"[✓] {timestamp} | {src_ip}:{src_port} → {dst_ip}:{dst_port} | {protocol} | {length}B")

    # ── Sauvegarder le trafic live
    row = pd.DataFrame([{
        "timestamp": timestamp, "src_ip": src_ip,
        "dst_ip": dst_ip, "protocol": protocol,
        "src_port": src_port, "dst_port": dst_port,
        "length": length, "prediction": 1 if attack_detected else 0
    }])
    row.to_csv(TRAFFIC_LOG, mode='a', header=False, index=False)

def start_soc(interface="eth0", duration=60):
    print(f"\n{'='*50}")
    print(f"  🔐 AfriSecure SOC — Démarrage")
    print(f"  Interface : {interface}")
    print(f"  Durée     : {duration}s")
    print(f"{'='*50}\n")
    sniff(iface=interface, prn=analyze_packet, timeout=duration, store=False)
    print("\n[✓] Capture terminée.")

if __name__ == "__main__":
    import sys
    iface    = sys.argv[1] if len(sys.argv) > 1 else "eth0"
    duration = int(sys.argv[2]) if len(sys.argv) > 2 else 60
    start_soc(interface=iface, duration=duration)
