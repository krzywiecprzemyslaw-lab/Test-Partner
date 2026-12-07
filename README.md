# HPE Partner Analyzer — portal zespołu

## Uruchomienie lokalne w Windows

Zainstaluj Python 3.11 lub nowszy. Rozpakuj cały ZIP, otwórz PowerShell w katalogu zawierającym app.py i uruchom:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py init
.\.venv\Scripts\python.exe app.py
```

Otwórz http://127.0.0.1:8080. Polecenie init tworzy konta Przemyslaw.Krzywiec@ingrammicro.com i Sebastian.Bardo@ingrammicro.com oraz jednorazowo wypisuje losowe hasło początkowe każdego nowego konta. Przekaż każde hasło prywatnie właściwej osobie. Pierwsze logowanie oraz logowanie po resecie wymagają ustawienia własnego hasła. Adresy e-mail są rozpoznawane bez względu na wielkość liter.

## Praca zespołowa

Uruchom jedną instancję na firmowym serwerze za reverse proxy z HTTPS. Ustaw HPE_HTTPS=1 w środowisku procesu serwera, aby wymagać HTTPS dla ciasteczka sesji. Proxy ma przekazywać ruch do 127.0.0.1:8080. W SharePoint umieść odsyłacz do adresu HTTPS portalu. Dane i klucze w katalogu private przechowuj poza katalogami udostępnianymi przez serwer WWW. Konto usługi powinno mieć wyłączny dostęp do tego katalogu (w Windows ustaw ACL). HPE_DATA pozwala wskazać inny trwały katalog. Kopię zapasową bazy i obu kluczy wykonuj przy zatrzymanym procesie i chroń ją przed dostępem osób postronnych.

Administrator wczytuje CSV. Następnie w „Mój profil” wybiera „Zarządzaj użytkownikami i dostępem”, otwiera konto, zaznacza raporty i zapisuje dostęp. Uprawnienie dotyczy całego importu wraz z eksportem CSV. Nowe konto zaczyna bez raportów. Obaj administratorzy mają dostęp do wszystkich importów. Blokada i reset unieważniają sesje. Usunięcie konta wymaga potwierdzenia. Rozesłanie haseł tymczasowych odbywa się ręcznie.

Serwer przechowuje solony weryfikator PBKDF2-HMAC-SHA256 (600 000 iteracji) zaszyfrowany AES-256-GCM z indywidualnym nonce. Reset generuje nowe hasło tymczasowe. Importy CSV trafiają do SQLite na serwerze. Aby udostępnić wcześniejsze raporty z samodzielnej wersji HTML, administrator wczytuje ich źródłowe pliki CSV w portalu. Datą takiego importu jest dzień ponownego wczytania.
