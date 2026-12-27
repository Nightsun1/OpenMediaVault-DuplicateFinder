#!/bin/sh
set -e

PKG_NAME="openmediavault-duplicatefinder"
PKG_VER="1.2.3"
OUT_DEB="${PKG_NAME}_${PKG_VER}_all.deb"

echo "=== Build pacchetto ${OUT_DEB} ==="

if command -v dpkg-buildpackage >/dev/null 2>&1 && [ -f /usr/bin/dh ]; then
    echo "Uso dpkg-buildpackage..."
    chmod +x debian/rules debian/postinst debian/postrm usr/bin/omv-duplicatefinder usr/lib/openmediavault-duplicatefinder/omv_dedup_engine.py
    dpkg-buildpackage -us -uc -b
    echo "Pacchetto creato nella directory superiore: ../${OUT_DEB}"
else
    echo "debhelper non presente: uso dpkg-deb diretto..."
    STAGE="$(mktemp -d)"
    trap 'rm -rf "${STAGE}"' EXIT

    mkdir -p "${STAGE}/DEBIAN"
    cat > "${STAGE}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${PKG_VER}
Section: utils
Priority: optional
Architecture: all
Depends: openmediavault (>= 6.0), python3 (>= 3.9), nginx
Maintainer: OpenMediaVault Duplicate Finder Developer <dev@example.com>
Description: OpenMediaVault plugin for finding and removing duplicate files
 Multi-algorithm background duplicate file scanner integrated into OpenMediaVault
 Workbench with progress tracking, completion notifications, manual and
 per-directory selection, freed-space preview, and all-copies deletion guard.
EOF
    cp debian/postinst "${STAGE}/DEBIAN/postinst"
    cp debian/postrm "${STAGE}/DEBIAN/postrm"
    sed -i '/#DEBHELPER#/d' "${STAGE}/DEBIAN/postinst" "${STAGE}/DEBIAN/postrm"
    chmod 0755 "${STAGE}/DEBIAN/postinst" "${STAGE}/DEBIAN/postrm"

    cp -a usr etc var "${STAGE}/"
    chmod 0755 "${STAGE}/usr/bin/omv-duplicatefinder"
    chmod 0755 "${STAGE}/usr/lib/openmediavault-duplicatefinder/omv_dedup_engine.py"

    dpkg-deb --root-owner-group --build "${STAGE}" "${OUT_DEB}"
    echo "Pacchetto creato: ${OUT_DEB}"
fi

echo "Per installare su OpenMediaVault:"
echo "  sudo dpkg -i ${OUT_DEB}"
echo "  sudo apt-get install -f"
