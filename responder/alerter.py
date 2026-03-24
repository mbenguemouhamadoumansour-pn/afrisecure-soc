import smtplib
import datetime
import os
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

LOG_FILE = "logs/incidents.log"
os.makedirs("logs", exist_ok=True)

# ── Configuration email (à modifier)
EMAIL_FROM     = "afrisecure@gmail.com"
EMAIL_PASSWORD = "TON_MOT_DE_PASSE_APP"
EMAIL_TO       = "admin@afrisecure.sn"
SMTP_SERVER    = "smtp.gmail.com"
SMTP_PORT      = 587

def send_email_alert(ip: str, attack_type: str, details: str = ""):
    """Envoie une alerte par email"""
    try:
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        msg = MIMEMultipart()
        msg['From']    = EMAIL_FROM
        msg['To']      = EMAIL_TO
        msg['Subject'] = f"🚨 AfriSecure SOC — Attaque détectée : {attack_type}"

        body = f"""
        ╔══════════════════════════════════╗
        ║   🔐 AfriSecure SOC — ALERTE     ║
        ╚══════════════════════════════════╝

        ⏰ Timestamp  : {timestamp}
        🌐 IP source  : {ip}
        ⚠️  Type      : {attack_type}
        📋 Détails    : {details}

        ✅ Action     : IP bloquée automatiquement via iptables

        — AfriSecure SOC
        """
        msg.attach(MIMEText(body, 'plain'))

        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()
            server.login(EMAIL_FROM, EMAIL_PASSWORD)
            server.send_message(msg)

        print(f"[✓] Alerte email envoyée pour {ip}")
        return True

    except Exception as e:
        print(f"[✗] Erreur email : {e}")
        return False

def log_incident(ip: str, attack_type: str, action: str = "BLOQUÉ"):
    """Journalise un incident"""
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_entry = f"[{timestamp}] {action} | IP: {ip} | Type: {attack_type}\n"
    with open(LOG_FILE, "a") as f:
        f.write(log_entry)
    print(f"[✓] Incident journalisé : {ip} — {attack_type}")

if __name__ == "__main__":
    print("[*] Test de l'alerteur...")
    log_incident("10.0.0.1", "DDoS", "BLOQUÉ")
    print("[✓] Log écrit avec succès !")
