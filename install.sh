#!/bin/bash
set -e

if ! command -v g++ &> /dev/null; then
    echo "Fehler: Der C++-Compiler 'g++' wurde nicht gefunden."
    echo "Bitte installiere ihn zuerst über den Paketmanager deiner Distribution"
    echo "  - Debian / Ubuntu / Kali:  sudo apt update && sudo apt install -y g++"
    echo "  - Fedora / RHEL:           sudo dnf install -y gcc-c++"
    echo "  - Arch / Manjaro:          sudo pacman -S --needed gcc"
    echo "  - openSUSE:                sudo zypper install -y gcc-c++"
    exit 1
fi

echo "Kompiliere Forex..."
g++ -O2 -std=c++17 -Wall -Wextra -pedantic src/*.cpp -o forex

echo "Installiere Forex nach /usr/local/bin... (root-Rechte erforderlich!)"
sudo install -m 755 forex /usr/local/bin/forex
rm -f forex

echo "Fertig! Du kannst das Programm jetzt mit 'forex' starten."
