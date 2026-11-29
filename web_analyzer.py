import re
from bs4 import BeautifulSoup
import requests


def analyze_webpage(target_url: str, timeout: float = 8.0) -> dict:
    """Pobiera treść strony przez HTTP/HTTPS i szuka prostych sygnałów ostrzegawczych."""
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/124.0.0.0 Safari/537.36"
        ),
        "Accept-Language": "de-DE,de;q=0.9,pl;q=0.8,en;q=0.7",
    }

    try:
        response = requests.get(
            target_url,
            headers=headers,
            timeout=timeout,
            allow_redirects=True,
        )
    except requests.RequestException as exc:
        return {
            "reachable": False,
            "error": f"Nie udało się pobrać strony: {exc}",
        }

    html = response.text or ""
    soup = BeautifulSoup(html, "html.parser")

    # Usuwamy skrypty i style, żeby analizować widoczny tekst
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()

    visible_text = " ".join(soup.get_text(separator=" ", strip=True).split())
    text_lower = visible_text.lower()

    title = soup.title.string.strip() if (soup.title and soup.title.string) else "brak tytułu"

    # Linki (href) i tekst strony — sprawdzamy typowe elementy dla sklepów
    links_href = " ".join(
        (a.get("href") or "").lower() for a in soup.find_all("a", href=True)
    )
    searchable_blob = f"{text_lower} {links_href}"

    has_legal_info = any(
        term in searchable_blob
        for term in (
            "impressum",
            "agb",
            "datenschutz",
            "widerruf",
            "regulamin",
            "polityka prywatności",
            "polityka prywatnosci",
            "nip",
        )
    )

    has_contact_info = any(
        term in searchable_blob
        for term in ("kontakt", "impressum", "mailto:", "@")
    ) or bool(re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", visible_text))

    crypto_keywords = ("bitcoin", "btc", "usdt", "ethereum", "crypto", "kryptowalut")
    mentions_crypto = any(word in text_lower for word in crypto_keywords)

    # Sprawdzenie podstawowych elementów koszyka / sklepu
    shop_terms = ("warenkorb", "kasse", "checkout", "koszyk", "dodaj do koszyka", "add to cart")
    looks_like_shop = any(term in searchable_blob for term in shop_terms)

    signals: list[str] = []
    if not has_legal_info:
        signals.append("Brak oczywistych odwołań do Impressum / regulaminu / polityki prywatności")
    if not has_contact_info:
        signals.append("Brak widocznych danych kontaktowych lub adresu e-mail")
    if mentions_crypto:
        signals.append("W treści strony pojawiają się wzmianki o kryptowalutach")
    if len(visible_text) < 400:
        signals.append("Bardzo mało tekstu na stronie głównej (możliwy świeży szablon lub blokada)")

    return {
        "reachable": True,
        "status_code": response.status_code,
        "final_url": response.url,
        "title": title,
        "text_length": len(visible_text),
        "looks_like_shop": looks_like_shop,
        "signals": signals,
    }