# Fake Shop Intel Scanner

Lekkie narzędzie CLI w języku Python do wstępnej analizy OSINT oraz Threat Intelligence podejrzanych adresów URL i sklepów internetowych. Łączy informacje o domenie, certyfikacie SSL/TLS, rekordach DNS, reputacji w zewnętrznym źródle Threat Intel oraz podstawową analizę zawartości HTML, aby wyliczyć prosty wynik ryzyka i zapisać raport w formacie JSON.

> **Uwaga:** Narzędzie wspiera wstępną ocenę i priorytetyzację zgłoszeń — nie zastępuje pełnej analizy analityka bezpieczeństwa ani weryfikacji prawnej. Nie otwieraj podejrzanych adresów URL w zwykłej przeglądarce; skrypt wykonuje jedynie lekkie zapytania z limitem czasu (`timeout`).

---

## Zakres analizy

* **Wiek domeny (WHOIS):** sprawdza datę rejestracji domeny i oblicza jej wiek w dniach (`domain_intel.py`). Bardzo świeże domeny to częsty sygnał przy szybkich sklepach-pułapkach.
* **Certyfikat SSL/TLS:** weryfikuje dostępność połączenia HTTPS, poprawność certyfikatu, wersję protokołu TLS, wystawcę oraz okres ważności (`domain_intel.py`).
* **Rekordy DNS:** pobiera rekordy `A`, `MX` oraz `NS` (`domain_intel.py`).
* **Threat Intelligence (URLhaus):** odpytuje API `abuse.ch` (URLhaus) pod kątem znanych wpisów dla badanego adresu URL (`threat_intel.py`).
* **Analiza strony WWW (HTML):** pobiera odpowiedź HTTP, sprawdza tytuł, długość widocznego tekstu oraz szuka prostych sygnałów ostrzegawczych (np. brak odwołań do *Impressum* / regulaminu / polityki prywatności, brak widocznego kontaktu czy wzmianki o kryptowalutach) (`web_analyzer.py`).
* **Ocena ryzyka (Risk Scoring):** sumuje wybrane sygnały w skali `0–100` i przypisuje poziom `LOW RISK`, `MEDIUM RISK` lub `HIGH RISK` (`scorer.py`).
* **Eksport do JSON:** zapisuje kompletny wynik skanu w katalogu `reports/` (z pominięciem przy użyciu flagi `--no-save`).

---

## Struktura projektu

```text
.
├── main.py             # Punkt wejścia CLI, orkiestracja modułów i eksport raportów JSON
├── domain_intel.py     # Wiek domeny (WHOIS), certyfikat SSL/TLS oraz rekordy DNS (A, MX, NS)
├── threat_intel.py     # Integracja z API URLhaus (abuse.ch)
├── web_analyzer.py     # Pobieranie strony i podstawowa analiza treści HTML
├── scorer.py           # Prosta logika punktacji i klasyfikacji ryzyka
├── .env.example        # Przykładowy plik zmiennych środowiskowych
├── .gitignore          # Wykluczenia dla Git (.venv, .env, reports itp.)
└── reports/            # Lokalnie generowane raporty JSON (ignorowane przez Git)
```

---

## Instalacja i konfiguracja

### 1. Sklonuj repozytorium i utwórz środowisko wirtualne

```bash
git clone [https://github.com/](https://github.com/)[TWÓJ-NICK]/[NAZWA-REPOZYTORIUM].git
cd [NAZWA-REPOZYTORIUM]

python3 -m venv .venv
source .venv/bin/activate
```

### 2. Zainstaluj zależności

```bash
pip install requests python-whois dnspython beautifulsoup4 python-dotenv
```

*(Opcjonalnie możesz wygenerować `requirements.txt` poleceniem `pip freeze > requirements.txt`).*

### 3. Skonfiguruj zmienne środowiskowe

Skopiuj `.env.example` do `.env` i uzupełnij swój klucz `Auth-Key` z portalu `abuse.ch`:

```bash
cp .env.example .env
```

Zawartość `.env`:

```env
URLHAUS_AUTH_KEY=twoj_klucz_api
```

---

## Użycie

Podstawowe uruchomienie dla domeny lub adresu URL:

```bash
python main.py example.com
```

Przykłady z pełnym adresem oraz pominięciem zapisu raportu:

```bash
python main.py "[https://example.com/produkt](https://example.com/produkt)"
python main.py example.com --no-save
```

Po udanym skanie plik JSON trafia do katalogu `reports/`, np.:

```text
reports/example_com_20261129_180000.json
```

---

## Ograniczenia i kierunki rozwoju

* **Ograniczenia danych:** niektóre rejestry domen (np. `.de`) ograniczają widoczność daty rejestracji w publicznym WHOIS, a część witryn stosuje mechanizmy antybotowe lub blokady po stronie serwera, co wpływa na widoczność treści HTML.
* **Planowane rozszerzenia:**
  * dodanie kolejnych źródeł Threat Intelligence (np. reputacja domeny/IP),
  * lepsze wykrywanie podszywania się pod znane marki (*typosquatting*),
  * przygotowanie opisu kilku prawdziwych przypadków testowych (*case studies*) na podstawie publicznych list ostrzeżeń.