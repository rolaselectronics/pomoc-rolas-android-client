# Pomoc Rolas – Klient Android

Aplikacja zdalnej pomocy Rolas Electronics na Androida. Działa jak
[klient Windows Pomoc Rolas](https://github.com/rolaselectronics/pomoc-rolas):
pokazuje losowy sześciocyfrowy numer ID i zestawia wychodzące, szyfrowane
połączenie z repeaterem UltraVNC w trybie Mode II. Serwisant łączy się tymi
samymi Viewerami UltraVNC (z wtyczką SecureVNCPlugin) co z komputerami Windows.

## Właściwości

- udostępnianie ekranu (MediaProjection) i zdalne sterowanie (usługa ułatwień dostępu);
- wyłącznie połączenie wychodzące – brak portu nasłuchującego i serwera WWW;
- szyfrowanie zgodne z **UltraVNC SecureVNCPlugin** (RSA-2048 + AES-256), to samo
  hasło (passphrase) co w kliencie Windows; bez hasła serwer nie wystartuje;
- sesja trwa do naciśnięcia **Zakończ pomoc**, przy zerwaniu sieci połączenie jest wznawiane;
- brak telemetrii; łączy się wyłącznie z repeaterem wskazanym podczas budowania.

## Jak to działa

1. Użytkownik uruchamia aplikację i naciska **Udostępnij ekran**.
2. Android prosi o zgodę na sterowanie (ułatwienia dostępu) i nagrywanie ekranu.
3. Aplikacja łączy się z repeaterem jako `ID:xxxxxx`.
4. Serwisant łączy się Viewerem UltraVNC z repeaterem, podając to samo ID.

Szczegóły protokołu szyfrowania: `app/src/main/cpp/rolas_securevnc.c`.

## Budowanie

APK buduje GitHub Actions (`.github/workflows/build.yml`). W ustawieniach
repozytorium (*Settings → Secrets and variables → Actions*) muszą być te same
sekrety co w repozytorium klienta Windows:

| Sekret | Opis |
|---|---|
| `ROLAS_DOWNLOAD_PASSWORD` | hasło do zaszyfrowanego archiwum z gotowym APK (inne niż hasło dostępu) |
| `ROLAS_ACCESS_PASSWORD` | hasło VNC = passphrase SecureVNC (1–8 znaków ASCII) |
| `ROLAS_REPEATER_HOST` | adres repetera |
| `ROLAS_REPEATER_PORT` | port repetera dla serwerów (np. 5500) |

Opcjonalnie, aby kolejne wersje instalowały się jako aktualizacja (ten sam podpis):
`ROLAS_KEYSTORE_B64` (plik .jks w base64), `ROLAS_KEYSTORE_PASSWORD`,
`ROLAS_KEY_ALIAS`, `ROLAS_KEY_PASSWORD`. Bez nich APK jest podpisywany
tymczasowym kluczem debug.

Gotowy, skonfigurowany APK zawiera adres serwera i hasło, dlatego **nigdy nie jest publikowany jawnie**:
w zakładce **Actions** (sekcja *Artifacts*) jest tylko zaszyfrowane archiwum `.7z` (AES-256).
Otwiera się je w 7-Zip hasłem z sekretu `ROLAS_DOWNLOAD_PASSWORD`.

Lokalnie (Android Studio / SDK + NDK):

```bash
git clone --recursive https://github.com/rolaselectronics/pomoc-rolas-android-client
ROLAS_ACCESS_PASSWORD='...' ROLAS_REPEATER_HOST='...' ROLAS_REPEATER_PORT=5500 \
  ./gradlew assembleRelease
```

## Test szyfrowania

`tools/securevnc-test/run.sh` buduje moduł SecureVNC z LibVNCServer i mbedTLS,
a następnie łączy się do niego implementacją SecureVNCPlugin z bVNC – bezpośrednio
i przez repeater [uvncrepeater-native-dsm](https://github.com/rolaselectronics/uvncrepeater-native-dsm).
Test uruchamia się automatycznie przy każdym buildzie.

## Licencja i pochodzenie

Projekt bazuje na [droidVNC-NG](https://github.com/bk138/droidVNC-NG) 2.22.2
(Christian Beier, GPL-2.0) i jest udostępniany na licencji **GPL-2.0** (plik
`COPYING`). Moduł `rolas_securevnc.c` – GPL-2.0-or-later. Wykorzystane biblioteki:
LibVNCServer (GPL-2.0-or-later), libjpeg-turbo (BSD/IJG), mbedTLS
(Apache-2.0 OR GPL-2.0-or-later). Oryginalny README: `doc/droidVNC-NG-README.md`.
