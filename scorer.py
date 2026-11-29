def evaluate_risk(
    age_days: int | None,
    ssl_info: dict,
    dns_records: dict[str, list[str]],
    urlhaus_result: dict,
    web_info: dict,
) -> dict:
    """Liczy prosty wynik ryzyka (0–100) i zwraca podsumowanie sygnałów."""
    score = 0
    reasons: list[str] = []

    # 1. Wiek domeny (świeże domeny to częsty sygnał przy szybkich sklepach-pułapkach)
    if age_days is not None:
        if age_days < 14:
            score += 35
            reasons.append(f"Bardzo młoda domena ({age_days} dni) [+35]")
        elif age_days < 30:
            score += 20
            reasons.append(f"Młoda domena ({age_days} dni) [+20]")

    # 2. Threat Intelligence (URLhaus)
    if urlhaus_result.get("status") == "found":
        score += 45
        threat = urlhaus_result.get("threat") or "nieznane zagrożenie"
        reasons.append(f"Wpis w bazie URLhaus ({threat}) [+45]")

    # 3. SSL/TLS
    if ssl_info.get("reachable") and not ssl_info.get("valid"):
        score += 20
        reasons.append("Problem z weryfikacją certyfikatu SSL/TLS [+20]")
    elif not ssl_info.get("reachable"):
        score += 10
        reasons.append("Brak dostępnego połączenia HTTPS [+10]")

    # 4. DNS (brak rekordu A oznacza brak adresu serwera w tym wpisie)
    if not dns_records.get("A"):
        score += 15
        reasons.append("Brak rekordu DNS A dla domeny [+15]")

    # 5. Treść strony WWW (tylko gdy strona odpowiedziała i nie wygląda na twardą blokadę)
    if web_info.get("reachable"):
        status_code = web_info.get("status_code") or 0
        signals = web_info.get("signals") or []

        if status_code < 400:
            if any("Impressum" in s for s in signals):
                score += 15
                reasons.append("Brak oczywistych informacji prawnych / Impressum / regulaminu [+15]")
            if any("kontaktowych" in s for s in signals):
                score += 10
                reasons.append("Brak widocznych danych kontaktowych lub e-maila [+10]")
            if any("kryptowalutach" in s for s in signals):
                score += 15
                reasons.append("Wzmianki o kryptowalutach na stronie [+15]")

    score = min(score, 100)

    if score >= 60:
        level = "HIGH RISK"
    elif score >= 25:
        level = "MEDIUM RISK"
    else:
        level = "LOW RISK"

    return {
        "score": score,
        "level": level,
        "reasons": reasons,
    }