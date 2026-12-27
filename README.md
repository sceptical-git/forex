# Forex

**Forex** ist ein terminalbasiertes Forensik-Programm für Linux zur Analyse von FAT12-, FAT16- und FAT32-Dateisystemen (Erstveröffentlichung in der Beta-Version `0.9.3b`).

## Funktionen
- Forensisches Durchstöbern der Ordner-Struktur per `cd` und `dir` (inkl. Anzeige von Gelöscht-Einträgen)
- Wiederherstellung gelöschter Dateien über Gelöscht-Einträge
- Anzeige von Klusterketten
- Zugriff auf den Datei-Slack
- Extraktion von Dateien inkl. Slack
- Zugriff auf nicht allokierte Kluster
- Suche nach Daten in Klustern
- Inline-Hilfe für Befehle
- Läuft unter Linux

## Voraussetzungen zur Installation
Für die Kompilierung und Installation werden `git` und der C++-Compiler `g++` benötigt.


## Kompilieren und Installieren
Repository klonen und das Installationsskript ausführen:

```bash
git clone https://github.com/sceptical-git/forex.git
cd forex
chmod +x ./install.sh
./install.sh
```
HINWEIS: Das Programm wird in /usr/local/bin installiert.


## Benutzung

Öffnen von Block-Devices:
```bash
sudo forex -d
```
HINWEIS: Wenn das Öffnen über sudo nicht funktioniert, kann man entweder in /usr/bin einen entsprechenden Symlink hinterlegen oder das Programm direkt über sudo /usr/local/bin/forex aufrufen.


Öffnen von forensischen Disk- oder Drive-Images:
```bash
forex -i /home/USER/images/stick.dat
```

## Mitwirken (Contributing)

Wer Interesse an einer Mitentwicklung hat, kann sich gerne unter `forexproject@freenet.de` melden oder direkt auf GitHub ein Issue bzw. einen Pull Request öffnen. Es gibt hier noch viele Dinge zu tun. Weitere Dateisysteme (exFAT und evtl. NTFS) sind auch geplant.


## Lizenz

Dieses Projekt steht unter der [MIT-Lizenz](LICENSE).
