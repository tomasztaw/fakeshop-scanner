import argparse
from urllib.parse import urlparse

from dotenv import load_dotenv

from domain_intel import get_domain_age_days, get_ssl_info, get_dns_records
from threat_intel import check_urlhaus
from web_analyzer import analyze_webpage
from scorer import evaluate_risk

import json
from datetime import datetime, timezone
from pathlib import Path


def normalize_target(raw_target: str) -> tuple[str, str]:
    """Zwraca (pelny_url, domena) na podstawie podanego URL lub domeny."""
    cleaned = raw_target.strip()
    if not cleaned.startswith(("http://", "https://")):
        cleaned = f"https://{cleaned}"

    parsed = urlparse(cleaned)
    domain = (parsed.hostname or "").lower().removeprefix("www.")
    return cleaned, domain


def save_report_json(report_data: dict, reports_dir: Path = Path("reports")) -> Path:
    """Zapisuje raport z analizy do pliku JSON w katalogu reports/."""
    reports_dir.mkdir(parents=True, exist_ok=True)
    safe_domain = report_data["domain"].replace(".", "_") or "unknown"
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    file_path = reports_dir / f"{safe_domain}_{timestamp}.json"

    with file_path.open("w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=2, ensure_ascii=False)

    return file_path


def main() -> None:
    load_dotenv()  # Wczytuje zmienne środowiskowe z pliku .env

    parser = argparse.ArgumentParser(
        description="Skaner podejrzanych sklepów internetowych (OSINT / Threat Intel)."
    )
    parser.add_argument(
        "target",
        help="Adres URL lub domena do sprawdzenia (np. example.com)",
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="Nie zapisuj raportu do pliku JSON",
    )
    args = parser.parse_args()

    target_url, domain = normalize_target(args.target)
    if not domain:
        raise SystemExit("Błąd: podaj poprawną domenę lub adres URL.")

    print(f"[*] Sprawdzanie domeny: {domain}")

    age_days = get_domain_age_days(domain)
    if age_days is not None:
        print(f"[+] Wiek domeny: {age_days} dni")
        if age_days < 30:
            print("[!] UWAGA: Bardzo młoda domena (mniej niż 30 dni) — podwyższone ryzyko!")
    else:
        print("[-] Wiek domeny: nie udało się pobrać (brak danych WHOIS lub blokada rejestru)")

    ssl_info = get_ssl_info(domain)
    if ssl_info.get("valid"):
        print(f"[+] SSL/TLS: ważny ({ssl_info.get('tls_version')})")
        print(f"    Wystawca: {ssl_info.get('issuer')}")
        print(f"    Ważny od: {ssl_info.get('not_before')} | do: {ssl_info.get('not_after')}")
    elif ssl_info.get("reachable"):
        print(f"[!] SSL/TLS: problem z certyfikatem — {ssl_info.get('error')}")
    else:
        print(f"[-] SSL/TLS: brak połączenia HTTPS — {ssl_info.get('error')}")

    dns_records = get_dns_records(domain)
    print(f"[*] Rekordy A (IP): {', '.join(dns_records['A']) if dns_records['A'] else 'brak'}")
    print(f"[*] Rekordy MX (mail): {', '.join(dns_records['MX']) if dns_records['MX'] else 'brak'}")
    print(f"[*] Rekordy NS (DNS): {', '.join(dns_records['NS']) if dns_records['NS'] else 'brak'}")

    if not dns_records["MX"]:
        print("[!] UWAGA: Brak rekordów MX — domena może nie mieć skonfigurowanej poczty.")

    urlhaus_result = check_urlhaus(target_url)
    uh_status = urlhaus_result.get("status")

    if uh_status == "found":
        tags = ", ".join(urlhaus_result.get("tags") or []) or "brak"
        print(
            f"[!] URLhaus: WYKRYTO WPIS! Status: {urlhaus_result.get('url_status')} | "
            f"Zagrożenie: {urlhaus_result.get('threat')} | Tagi: {tags}"
        )
        if urlhaus_result.get("reference"):
            print(f"    Źródło: {urlhaus_result.get('reference')}")
    elif uh_status == "clean":
        print("[+] URLhaus: brak wpisów dla tego adresu URL.")
    else:
        print(f"[-] URLhaus: {urlhaus_result.get('error')}")

    # web_info = analyze_webpage(target_url)
    # if web_info.get("reachable"):
    #     print(f"[*] Strona WWW: HTTP {web_info.get('status_code')} | Tytuł: {web_info.get('title')}")
    #     print(f"    Końcowy URL: {web_info.get('final_url')}")
    #     print(f"    Długość tekstu: {web_info.get('text_length')} znaków | Wygląda na sklep: {'tak' if web_info.get('looks_like_shop') else 'nie'}")
    #     for signal in web_info.get("signals") or []:
    #         print(f"    [!] Sygnał: {signal}")
    #     if not web_info.get("signals"):
    #         print("    [+] Brak prostych sygnałów ostrzegawczych w treści.")
    # else:
    #     print(f"[-] Strona WWW: {web_info.get('error')}")

    web_info = analyze_webpage(target_url)
    if web_info.get("reachable"):
        print(f"[*] Strona WWW: HTTP {web_info.get('status_code')} | Tytuł: {web_info.get('title')}")
        print(f"    Końcowy URL: {web_info.get('final_url')}")
        print(
            f"    Długość tekstu: {web_info.get('text_length')} znaków | "
            f"Wygląda na sklep: {'tak' if web_info.get('looks_like_shop') else 'nie'}"
        )
        print(
            f"    Formularze: {web_info.get('forms_count', 0)} | "
            f"Linki zewnętrzne: {web_info.get('external_links_count', 0)} | "
            f"Możliwa blokada botów: {'tak' if web_info.get('possible_bot_block') else 'nie'}"
        )
        for signal in web_info.get("signals") or []:
            print(f"    [!] Sygnał: {signal}")
        if not web_info.get("signals"):
            print("    [+] Brak prostych sygnałów ostrzegawczych w treści.")
    else:
        print(f"[-] Strona WWW: {web_info.get('error')}")

    risk = evaluate_risk(
        age_days=age_days,
        ssl_info=ssl_info,
        dns_records=dns_records,
        urlhaus_result=urlhaus_result,
        web_info=web_info,
    )

    print("\n=== PODSUMOWANIE RYZYKA ===")
    print(f"Poziom: {risk['level']} ({risk['score']}/100)")
    if risk["reasons"]:
        for reason in risk["reasons"]:
            print(f"  - {reason}")
    else:
        print("  - Brak istotnych sygnałów ostrzegawczych.")



    report_data = {
          "checked_at_utc": datetime.now(timezone.utc).isoformat(),
          "target_url": target_url,
          "domain": domain,
          "risk": risk,
          "checks": {
              "domain_age_days": age_days,
              "ssl": ssl_info,
              "dns": dns_records,
              "urlhaus": urlhaus_result,
              "webpage": web_info,
          },
      }

    if not args.no_save:
        saved_path = save_report_json(report_data)
        print(f"\n[+] Zapisano raport JSON: {saved_path}")


if __name__ == "__main__":
    main()