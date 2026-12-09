# Sestavení image bez Docker daemonu

`build.bat` sestaví image `zoraxy-multi:latest` pro **linux/amd64** a uloží
jej do `build/output/zoraxy-multi.tar`. Sestavení probíhá lokálně ve WSL 1
bez Docker daemonu, Docker Desktopu a virtualizace. Z internetu se stahují
jen veřejné balíčky a Go moduly, nikoliv zdrojový kód projektu.

## Požadavky

Ve WSL musí být dostupné `python3`, `curl`, `tar`, `musl-gcc` a Go odpovídající
verzi v `src/go.mod`. Výchozí cesta ke Go je
`/usr/local/zoraxy-go-1.26.10/bin/go`; jinou cestu lze nastavit proměnnou
`ZORAXY_GO`. Případně lze `ZORAXY_CC` nastavit na jiný musl kompilátor.

Na Ubuntu ve WSL lze musl kompilátor připravit například pomocí:

```sh
apt-get install -y --no-install-recommends musl-tools
```

Go je možné stáhnout z oficiálního `https://go.dev/dl/`; pro verzi 1.26.10
linux/amd64 je SHA-256 archivu
`ccfe7ae822d2c2f41f4fe7c956199967a4dac22d0ee0d2b2bfdb440aab3b20c5`.
Před rozbalením ověř kontrolní součet.

## Průběh

Dvakrát klikni na `build.bat`. Skript:

1. Stáhne Alpine 3.24.4 minirootfs, ověří jeho SHA-256 a uloží jej do
   `build/.cache/`.
2. Nainstaluje do dočasného Alpine chrootu stejné balíčky jako Dockerfile:
   `tzdata`, `sudo`, `netcat-openbsd`, `libressl-dev`, `openssh` a
   `ca-certificates`. Sestavení tedy vyžaduje síťový přístup k repozitářům
   Alpine a případně ke Go modulům.
3. Sestaví aktuální `src/` včetně vloženého webového rozhraní a původní
   `docker/entrypoint.go` s CGO a musl.
4. Vytvoří Docker archiv s proměnnými prostředí, volume, healthcheckem,
   entrypointem a labelem podle `build/Dockerfile`.

WSL 1 nemusí na svém souborovém systému zachovat setuid bit programu `sudo`;
skript jej kontrolovaně obnovuje ve výsledné vrstvě image. Pokud některý
jiný krok selže, sestavení skončí chybou a předchozí výstup se nepřepíše.
ZeroTier zůstává vynechán a `ZEROTIER` musí být `false`.

## Nasazení

Přenes výsledný tar na cílový počítač a načti ho:

```sh
docker load -i zoraxy-multi.tar
```

V Compose nastav `image: zoraxy-multi:latest` a spusť
`docker compose up -d`. Před nasazením zálohuj konfigurační volume.
`load.bat` a `deploy.sh` jsou pomocné skripty pro cílový počítač.
`push.bat` vyžaduje Docker; před použitím je nutné image načíst do daemonu.
