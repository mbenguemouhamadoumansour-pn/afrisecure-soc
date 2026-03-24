from collections import defaultdict
import time

# Compteurs par IP
ip_packet_count = defaultdict(list)
ip_port_count   = defaultdict(set)

DDOS_THRESHOLD     = 100   # paquets en 10 secondes
PORTSCAN_THRESHOLD = 15    # ports différents en 10 secondes
WINDOW             = 10    # fenêtre de temps en secondes

def check_ddos(ip: str) -> bool:
    """Détecte une attaque DDoS basée sur le volume de paquets"""
    now = time.time()
    ip_packet_count[ip] = [t for t in ip_packet_count[ip] if now - t < WINDOW]
    ip_packet_count[ip].append(now)
    return len(ip_packet_count[ip]) > DDOS_THRESHOLD

def check_portscan(ip: str, port: int) -> bool:
    """Détecte un scan de ports"""
    ip_port_count[ip].add(port)
    return len(ip_port_count[ip]) > PORTSCAN_THRESHOLD

def reset_ip(ip: str):
    """Remet à zéro les compteurs d'une IP"""
    ip_packet_count[ip] = []
    ip_port_count[ip]   = set()
