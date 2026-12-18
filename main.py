from __future__ import annotations

import ipaddress
import json
import os
import random
from datetime import datetime, timedelta
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import requests

# ---------- Настройки ----------
LOG_DIR = Path("logs")
LOG_FILE = LOG_DIR / "eve.json"
OUT_DIR = Path("output")

VT_API_KEY = os.getenv("VT_API_KEY")
TG_BOT_TOKEN = os.getenv("TG_BOT_TOKEN")
TG_CHAT_ID = os.getenv("TG_CHAT_ID")

ALERT_COUNT_LIMIT = 3
DNS_LIMIT_PER_MIN = 60
VT_MALICIOUS_LIMIT = 3

INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                  ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def is_internal(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr in net for net in INTERNAL_NETS)


# ---------- Этап 1. Сбор данных ----------
def generate_sample_logs() -> None:
    if LOG_FILE.exists():
        return
    LOG_DIR.mkdir(exist_ok=True)
    random.seed(42)
    now = datetime.now()
    events = []

    def ts(sec):
        return (now + timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%S.000000+0000")

    for i in range(40):
        events.append({"timestamp": ts(i * 7), "event_type": "dns",
                       "src_ip": f"192.168.1.{random.randint(10, 30)}",
                       "dest_ip": "8.8.8.8",
                       "dns": {"rrname": random.choice(["google.com", "github.com", "python.org"])}})
    for i in range(120):
        events.append({"timestamp": ts(100 + i * 0.4), "event_type": "dns",
                       "src_ip": "192.168.1.50", "dest_ip": "8.8.8.8",
                       "dns": {"rrname": f"x{random.randint(10000, 99999)}.evil-domain.test"}})
    attackers = {
        "203.0.113.5":  ("ET SCAN Nmap Scripting Engine", 2, 6),
        "198.51.100.23": ("ET MALWARE Possible CnC Beacon", 1, 4),
        "192.0.2.77":   ("ET POLICY Curl User-Agent", 3, 2),
    }
    for ip, (sig, sev, cnt) in attackers.items():
        for i in range(cnt):
            events.append({"timestamp": ts(200 + i * 11), "event_type": "alert",
                           "src_ip": ip, "dest_ip": "192.168.1.10",
                           "alert": {"signature": sig, "severity": sev}})
    with LOG_FILE.open("w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    print(f"[i] Создан пример логов: {LOG_FILE} ({len(events)} событий)")


def load_suricata(path: Path) -> pd.DataFrame:
    rows = []
    with path.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            rows.append({
                "timestamp": e.get("timestamp"),
                "event_type": e.get("event_type"),
                "src_ip": e.get("src_ip"),
                "dest_ip": e.get("dest_ip"),
                "signature": e.get("alert", {}).get("signature"),
                "severity": e.get("alert", {}).get("severity"),
                "dns_query": e.get("dns", {}).get("rrname"),
            })
    df = pd.DataFrame(rows)

    if df.empty:
        return df

    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)

    return df


def check_virustotal(ip: str) -> dict:
    if not VT_API_KEY:
        fake = {"203.0.113.5": 5, "198.51.100.23": 12}.get(ip, 0)
        return {"malicious": fake, "suspicious": 0, "source": "mock"}
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    try:
        r = requests.get(url, headers={"x-apikey": VT_API_KEY}, timeout=15)
        r.raise_for_status()
        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        return {"malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0), "source": "virustotal"}
    except requests.RequestException as err:
        print(f"[!] VirusTotal недоступен для {ip}: {err}")
        return {"malicious": 0, "suspicious": 0, "source": "error"}


# ---------- Этап 2. Анализ ----------
def analyze(df: pd.DataFrame) -> list[dict]:
    threats: dict[str, dict] = {}

    def add(ip, reason, score):
        t = threats.setdefault(ip, {"ip": ip, "reasons": [], "score": 0})
        t["reasons"].append(reason)
        t["score"] += score

    alerts = df[(df["event_type"] == "alert") & (df["severity"] <= 2)]
    per_ip = alerts.groupby("src_ip").size()
    for ip, cnt in per_ip.items():
        if cnt >= ALERT_COUNT_LIMIT and not is_internal(ip):
            add(ip, f"{cnt} серьёзных алертов Suricata", cnt)

    dns = df[df["event_type"] == "dns"].copy()
    dns["minute"] = dns["timestamp"].dt.floor("min")
    per_min = dns.groupby(["src_ip", "minute"]).size().groupby("src_ip").max()
    for ip, cnt in per_min.items():
        if cnt > DNS_LIMIT_PER_MIN:
            add(ip, f"{cnt} DNS-запросов в минуту", cnt // 10)

    external = df.loc[df["event_type"] == "alert", "src_ip"].dropna().unique()
    for ip in external:
        if is_internal(ip):
            continue
        vt = check_virustotal(ip)
        if vt["malicious"] >= VT_MALICIOUS_LIMIT:
            add(ip, f"VirusTotal: {vt['malicious']} движков считают IP вредоносным "
                    f"({vt['source']})", vt["malicious"])
    return sorted(threats.values(), key=lambda t: t["score"], reverse=True)


# ---------- Этап 3. Реагирование ----------
def notify(text: str) -> None:
    if TG_BOT_TOKEN and TG_CHAT_ID:
        try:
            r = requests.post(
                f"https://api.telegram.org/bot{TG_BOT_TOKEN}/sendMessage",
                json={"chat_id": TG_CHAT_ID, "text": text},
                timeout=10
            )
            r.raise_for_status()
            return
        except requests.RequestException as err:
            print(f"[!] Telegram не отправился: {err}")
    print(f"[УВЕДОМЛЕНИЕ] {text}")


def respond(threats: list[dict]) -> None:
    for t in threats:
        reasons = "; ".join(t["reasons"])
        if is_internal(t["ip"]):
            action = "ИМИТАЦИЯ: хост помещён в карантин"
        else:
            action = "ИМИТАЦИЯ: IP заблокирован на файрволе"
        t["action"] = action
        print(f"[УГРОЗА] {t['ip']} -> {reasons}")
        print(f"[ДЕЙСТВИЕ] {action}")
        notify(f"Угроза: {t['ip']}. {reasons}. {action}")


# ---------- Этап 4. Отчёт и график ----------
def save_report(threats: list[dict], df: pd.DataFrame) -> None:
    OUT_DIR.mkdir(exist_ok=True)
    report = {"generated": datetime.now().isoformat(timespec="seconds"),
              "events_total": int(len(df)), "threats": threats}
    (OUT_DIR / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    pd.DataFrame([{**t, "reasons": " | ".join(t["reasons"])} for t in threats]) \
        .to_csv(OUT_DIR / "report.csv", index=False, encoding="utf-8-sig")

    top = df["src_ip"].value_counts().head(5)
    colors = ["#d9534f" if ip in {t["ip"] for t in threats} else "#5b9bd5"
              for ip in top.index]
    plt.figure(figsize=(9, 5))
    plt.bar(top.index, top.values, color=colors)
    plt.title("Топ-5 IP по числу событий (красные - признаны угрозой)")
    plt.xlabel("IP-адрес")
    plt.ylabel("Количество событий")
    plt.xticks(rotation=20)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "top5_ip.png", dpi=150)
    plt.close()
    print(f"[i] Отчёты сохранены в папку {OUT_DIR}/")


def main() -> None:
    generate_sample_logs()
    df = load_suricata(LOG_FILE)
    if df.empty:
        print("[!] Логи пустые. Анализ невозможен.")
        return
    print(f"[i] Загружено событий: {len(df)}")
    if not VT_API_KEY:
        print("[i] VT_API_KEY не задан - VirusTotal работает в режиме имитации")
    threats = analyze(df)
    if threats:
        respond(threats)
    else:
        print("[OK] Угроз не найдено")
    save_report(threats, df)


if __name__ == "__main__":
    main()