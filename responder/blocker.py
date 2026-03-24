import subprocess
import datetime
import os

LOG_FILE = "logs/incidents.log"
os.makedirs("logs", exist_ok=True)

def block_ip(ip: str, reason: str = "Attaque détectée"):
    """Bloque une IP via iptables"""
    try:
        # Vérifier si déjà bloquée
        check = subprocess.run(
            ["sudo", "iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"],
            capture_output=True
        )
        if check.returncode == 0:
            print(f"[!] IP {ip} déjà bloquée.")
            return False

        # Bloquer l'IP
        subprocess.run(
            ["sudo", "iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"],
            check=True
        )

        # Logger l'incident
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_entry = f"[{timestamp}] BLOQUÉ | IP: {ip} | Raison: {reason}\n"
        with open(LOG_FILE, "a") as f:
            f.write(log_entry)

        print(f"[✓] IP bloquée : {ip} — {reason}")
        return True

    except Exception as e:
        print(f"[✗] Erreur blocage {ip} : {e}")
        return False

def unblock_ip(ip: str):
    """Débloque une IP"""
    try:
        subprocess.run(
            ["sudo", "iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
            check=True
        )
        print(f"[✓] IP débloquée : {ip}")
        return True
    except Exception as e:
        print(f"[✗] Erreur déblocage {ip} : {e}")
        return False

def list_blocked():
    """Liste les IP bloquées"""
    result = subprocess.run(
        ["sudo", "iptables", "-L", "INPUT", "-n", "--line-numbers"],
        capture_output=True, text=True
    )
    print(result.stdout)

if __name__ == "__main__":
    # Test
    print("[*] Test du bloqueur d'IP...")
    block_ip("192.168.1.100", "Test DDoS")
    list_blocked()
    unblock_ip("192.168.1.100")
