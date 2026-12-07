# Portfel – PWA do analizy IKE, IKZE, rachunku maklerskiego i obligacji skarbowych

Wersja 1. Dane są tylko na telefonie, zaszyfrowane (AES-GCM 256).

## 1. Publikacja na GitHub Pages (ok. 10 min, bezpłatnie)

1. Utwórz konto na github.com (jeśli nie masz).
2. Utwórz nowe repozytorium, np. `portfel` (może być publiczne – zawiera tylko kod, bez danych).
3. „Add file” → „Upload files” → przeciągnij wszystkie pliki z archiwum (z katalogiem `icons`). Zatwierdź „Commit changes”.
4. Settings → Pages → Source: „Deploy from a branch”, Branch: `main`, folder `/ (root)` → Save.
5. Po 1–2 min aplikacja jest pod adresem `https://<login>.github.io/portfel/`.

## 2. Instalacja na Androidzie

1. Otwórz adres w Chrome.
2. Menu ⋮ → „Zainstaluj aplikację” (albo „Dodaj do ekranu głównego”).
3. Ustaw PIN (min. 6 cyfr). **PIN-u nie da się odzyskać.**
4. Ustawienia → Biometria → Włącz. Telefon zapisze passkey „Portfel” w Menedżerze haseł Google.

Ważne: nie zmieniaj później adresu aplikacji. Dane i passkey są przypisane do adresu (domeny).

## 3. Kopia zapasowa na koncie Google

Ustawienia → „Eksportuj kopię” → w menu udostępniania wybierz „Dysk”.
Plik jest zaszyfrowany PIN-em. Przywrócenie: „Przywróć z pliku” + PIN z dnia eksportu.
Po przywróceniu włącz biometrię ponownie.

## 4. Walory na kontach

Na Pulpicie dotknij konta (IKE, IKZE, rachunek maklerski…). W widoku konta:
- **+ Kup walor** – akcje, ETF, fundusze inwestycyjne, kryptowaluty. W polu „Walor” wybierz „+ Nowy walor…”, aby dodać go od razu.
- **+ Obligacje skarbowe** – EDO, COI, TOS, ROS, ROD, OTS, ROR, DOR.
- **Wpłata**, **Inna operacja** – sprzedaż, dywidenda, odsetki, opłata, wypłata, wykup obligacji.

**Bilans otwarcia** – dla walorów, które już masz: data, walor, ilość i (opcjonalnie) kwota zainwestowana – bez kwoty aplikacja przyjmie wartość z dnia bilansu i liczy zysk od tej daty (dla PPK z podziałem na wpłaty Twoje, pracodawcy i państwa). Gotówkę na koncie wpisz jako wpłatę, a posiadane obligacje skarbowe jako zakup z datą zakupu (z zaznaczonym „Dodaj wpłatę”).
**PPK** – konto typu PPK, przycisk „+ Wpłata PPK” (źródło wpłaty + zakup jednostek). Widok konta pokazuje zysk i XIRR od Twoich wpłat oraz szacunek kwoty przy zwrocie.

Fundusze (np. Skarbiec24): w formularzu waloru wpisz nazwę funduszu i kliknij „Szukaj”. Aplikacja pobiera dzienną wycenę jednostki z oficjalnego API KNF (wybieramfundusze-api.knf.gov.pl). Kategorię jednostki (np. A) podaj, jeśli masz inną niż podstawowa.
Kryptowaluty: cena w PLN pobierana z CoinGecko (pole „Identyfikator CoinGecko”, np. `bitcoin`). Aplikacja ostrzega, gdy kryptowaluta jest na IKE/IKZE.

## 5. Notowania online (Stooq, KNF, CoinGecko)

- Przy instrumencie wpisz symbol Stooq: `cdr` (GPW), `aapl.us` (USA), `vwra.uk` (Londyn), `eunl.de` (Xetra).
- Kursy walut aplikacja pobiera automatycznie (`usdpln`, `eurpln` …).
- Jeśli pobieranie nie działa (blokada CORS albo zmiany po stronie serwisu):
  1. Utwórz bezpłatne konto Cloudflare → Workers → „Create Worker”.
  2. Wklej kod z `worker.js` → Deploy.
  3. W aplikacji: Ustawienia → Adres proxy: `https://<nazwa>.<konto>.workers.dev/?url=`
- Zawsze możesz wpisać cenę ręcznie (pole „Cena” w instrumencie).

## 6. Obligacje skarbowe

- Dodajesz je jako transakcję „Zakup obligacji skarbowych”: rodzaj, seria, liczba, oprocentowanie 1. okresu, marża.
- Od 2. okresu oprocentowanie EDO/COI/ROS/ROD = inflacja r/r (GUS, 2 miesiące przed początkiem okresu) + marża.
  Inflację wpisz w Ustawieniach (`RRRR-MM;wartość`). Inny sposób: wpisz stawki kolejnych okresów w transakcji (np. z serwisu obligacji).
- Gdy brak danych, aplikacja przyjmuje ostatnią znaną stawkę i oznacza ją `*`.
- Wartość jest brutto: bez podatku Belki i opłaty za wcześniejszy wykup. Dla COI/ROR/DOR zawiera wypłacone odsetki (nie dodawaj ich osobno).

## 7. Jak wpisywać dane, aby XIRR był poprawny

- **Wpłata / Wypłata** = pieniądze z zewnątrz. Od nich liczy się XIRR.
- Kupno, sprzedaż, dywidendy, odsetki, opłaty zmieniają gotówkę na koncie.
- Zakup w walucie: cena w walucie instrumentu + kurs do PLN z dnia transakcji. Gotówka konta jest liczona w PLN.

## 8. Ograniczenia wersji 1

- Brak automatycznej synchronizacji z Dyskiem Google (etap 2).
- Brak importu CSV z domów maklerskich.
- XIRR nie uwzględnia ulgi podatkowej IKZE.
- Biometria z szyfrowaniem wymaga obsługi WebAuthn PRF (aktualny Chrome + Menedżer haseł Google). Bez PRF działa PIN.

## Pliki

`index.html`, `styles.css`, `app.js` (interfejs, szyfrowanie), `calc.js` (obliczenia), `sw.js` (offline),
`manifest.webmanifest`, `icons/`, `worker.js` (opcjonalne proxy, nie wgrywaj go na GitHub Pages – nie szkodzi, ale jest zbędny).
