import re
from urllib.parse import urlparse

from bs4 import BeautifulSoup
import requests

FREE_EMAIL_PROVIDERS = {
    "gmail.com",
    "googlemail.com",
    "gmx.de",
    "gmx.net",
    "web.de",
    "outlook.com",
    "hotmail.com",
    "yahoo.com",
    "icloud.com",
    "wp.pl",
    "onet.pl",
    "interia.pl",
    "o2.pl",
}


def extract_contacts(visible_text: str, soup: BeautifulSoup) -> dict[str, list[str]]:
    """Wyciąga unikalne adresy e-mail i potencjalne numery telefonów ze strony."""
    emails: set[str] = set()
    phones: set[str] = set()

    # 1. Linki mailto: oraz tel:
    for link in soup.find_all("a", href=True):
        href = link.get("href", "").strip()
        href_lower = href.lower()
        if href_lower.startswith("mailto:"):
            raw_mail = href.split(":", 1)[1].split("?", 1)[0].strip().lower()
            if re.match(r"^[\w.+-]+@[\w-]+\.[\w.-]+$", raw_mail):
                emails.add(raw_mail)
        elif href_lower.startswith("tel:"):
            raw_tel = href.split(":", 1)[1].split("?", 1)[0].strip()
            cleaned_tel = re.sub(r"[^\d+]", "", raw_tel)
            if len(re.sub(r"\D", "", cleaned_tel)) >= 7:
                phones.add(cleaned_tel)

    # 2. E-maile w widocznym tekście
    for match in re.findall(r"\b[\w.+-]+@[\w-]+\.[a-zA-Z]{2,}\b", visible_text):
        emails.add(match.lower())

    # 3. Potencjalne numery telefonów w widocznym tekście (np. +49 ..., 0..., +48 ...)
    phone_pattern = re.compile(r"(?:\+\d{1,3}|0)\s*[\d\s./()-]{6,18}\d")
    for raw_match in phone_pattern.findall(visible_text):
        digits_only = re.sub(r"\D", "", raw_match)
        if 7 <= len(digits_only) <= 15:
            normalized = re.sub(r"\s+", " ", raw_match.strip())
            phones.add(normalized)

    return {
        "emails": sorted(emails),
        "phones": sorted(phones),
    }


def analyze_webpage(target_url: str, timeout: float = 8.0) -> dict:
    """Pobiera stronę przez HTTP/HTTPS i analizuje jej strukturę oraz sygnały ostrzegawcze."""
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/124.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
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

    # Liczymy elementy strukturalne zanim zmodyfikujemy drzewo DOM
    forms = soup.find_all("form")
    password_inputs = soup.find_all("input", attrs={"type": re.compile(r"^password$", re.I)})
    all_inputs = soup.find_all(["input", "textarea", "select"])

    base_host = (urlparse(response.url).hostname or "").lower().removeprefix("www.")
    external_links = 0
    for link in soup.find_all("a", href=True):
        href = link.get("href", "").strip()
        if href.startswith(("http://", "https://")):
            link_host = (urlparse(href).hostname or "").lower().removeprefix("www.")
            if link_host and base_host and link_host != base_host:
                external_links += 1

    links_href = " ".join(
        (a.get("href") or "").lower() for a in soup.find_all("a", href=True)
    )

    # Kopiujemy zupę albo wyciągamy widoczny tekst po usunięciu skryptów/styli
    soup_text = BeautifulSoup(html, "html.parser")
    for tag in soup_text(["script", "style", "noscript"]):
        tag.decompose()

    visible_text = " ".join(soup_text.get_text(separator=" ", strip=True).split())
    text_lower = visible_text.lower()

    title = soup.title.string.strip() if (soup.title and soup.title.string) else "brak tytułu"

    input_hints = " ".join(
        " ".join(
            str(el.get(attr) or "")
            for attr in ("name", "id", "placeholder", "aria-label", "type")
        )
        for el in all_inputs
    ).lower()

    searchable_blob = f"{text_lower} {links_href}"

    # Wyciąganie kontaktów z widocznego tekstu oraz linków mailto:/tel:
    contacts = extract_contacts(visible_text, soup)
    emails = contacts["emails"]
    phones = contacts["phones"]

    free_email_used = False
    foreign_domain_email = False
    for email in emails:
        email_domain = email.split("@", 1)[1]
        if email_domain in FREE_EMAIL_PROVIDERS:
            free_email_used = True
        elif base_host and email_domain != base_host and not email_domain.endswith(f".{base_host}"):
            foreign_domain_email = True

    # Wykrywanie potencjalnej blokady / strony wyzwania
    block_markers = (
        "cloudflare",
        "captcha",
        "access denied",
        "zugriff verweigert",
        "ddos-guard",
        "checking your browser",
        "enable javascript and cookies",
    )
    possible_bot_block = (
        response.status_code in (401, 403, 429, 503)
        or (len(visible_text) < 300 and any(m in f"{title.lower()} {text_lower}" for m in block_markers))
    )

    # Podstawowe sprawdzenia pod kątem sklepów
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
            "ust-idnr",
        )
    )

    has_contact_info = bool(emails) or bool(phones) or any(
        term in searchable_blob
        for term in ("kontakt", "impressum", "kundenservice", "support", "tel:", "telefon")
    )

    crypto_keywords = ("bitcoin", "btc", "usdt", "ethereum", "crypto", "kryptowalut", "kryptowaluty")
    mentions_crypto = any(
        re.search(rf"\b{re.escape(word)}\b", text_lower) for word in crypto_keywords
    )

    has_card_or_payment_fields = bool(
        re.search(r"(card|karte|cvv|cvc|iban|kreditkarte|numer karty)", f"{input_hints} {text_lower}")
    )

    extreme_discount = bool(re.search(r"-\s*(7[0-9]|8[0-9]|9[0-9])\s*%", text_lower))

    shop_terms = (
        "warenkorb",
        "kasse",
        "checkout",
        "koszyk",
        "dodaj do koszyka",
        "add to cart",
        "in den warenkorb",
    )
    looks_like_shop = any(term in searchable_blob for term in shop_terms)

    signals: list[str] = []
    if possible_bot_block:
        signals.append("Możliwa blokada antybotowa lub strona wyzwania (wynik treści może być niepełny)")
    elif response.status_code < 400:
        if not has_legal_info:
            signals.append("Brak oczywistych odwołań do Impressum / regulaminu / polityki prywatności")
        if not has_contact_info:
            signals.append("Brak widocznych danych kontaktowych lub adresu e-mail")
        if free_email_used:
            signals.append("Użyto darmowej skrzynki e-mail zamiast domeny sklepu")
        if foreign_domain_email:
            signals.append("Adres e-mail wskazuje na inną domenę niż badany sklep")
        if mentions_crypto:
            signals.append("W treści strony pojawiają się wzmianki o kryptowalutach")
        if extreme_discount and looks_like_shop:
            signals.append("Bardzo wysokie rabaty (70% lub więcej) na stronie wyglądającej na sklep")
        if has_card_or_payment_fields and target_url.lower().startswith("http://"):
            signals.append("Pola płatności/karty wykryte na adresie bez szyfrowania HTTPS")
        if len(visible_text) < 400:
            signals.append("Bardzo mało tekstu na stronie głównej (możliwy świeży szablon lub niepełna treść)")

    return {
        "reachable": True,
        "status_code": response.status_code,
        "final_url": response.url,
        "title": title,
        "text_length": len(visible_text),
        "looks_like_shop": looks_like_shop,
        "forms_count": len(forms),
        "password_fields_count": len(password_inputs),
        "external_links_count": external_links,
        "possible_bot_block": possible_bot_block,
        "emails": emails,
        "phones": phones,
        "signals": signals,
    }