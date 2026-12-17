#!/usr/bin/env bash
# Build a signed APT repository from OnyxMail .deb packages.
#
#   APT_GPG_PRIVATE_KEY="$(cat key.asc)" tools/apt-repo.sh DEB_DIR OUT_DIR
#
# OUT_DIR gets pool/, dists/stable/ (Packages, Release, InRelease,
# Release.gpg) and the public key as onyxmail-archive-keyring.{gpg,asc}.
# The website workflow publishes it at https://yjlion.github.io/OnyxMail/apt/.
# Needs apt-ftparchive (apt-utils) and gpg.
set -euo pipefail

debs=${1:?usage: apt-repo.sh DEB_DIR OUT_DIR}
out=${2:?usage: apt-repo.sh DEB_DIR OUT_DIR}
: "${APT_GPG_PRIVATE_KEY:?APT_GPG_PRIVATE_KEY must hold the armored signing key}"
archs=(amd64 arm64 armhf)

mkdir -p "$out/pool/main/o/onyxmail"
cp "$debs"/*.deb "$out/pool/main/o/onyxmail/"
cd "$out"

for arch in "${archs[@]}"; do
  dir=dists/stable/main/binary-$arch
  mkdir -p "$dir"
  apt-ftparchive --arch "$arch" packages pool >"$dir/Packages"
  gzip -9kf "$dir/Packages"
done

# Written elsewhere first: the Release file must not list itself.
release=$(mktemp)
apt-ftparchive \
  -o APT::FTPArchive::Release::Origin=OnyxMail \
  -o APT::FTPArchive::Release::Label=OnyxMail \
  -o APT::FTPArchive::Release::Suite=stable \
  -o APT::FTPArchive::Release::Codename=stable \
  -o "APT::FTPArchive::Release::Architectures=${archs[*]}" \
  -o APT::FTPArchive::Release::Components=main \
  -o "APT::FTPArchive::Release::Description=OnyxMail self-hosted encrypted mail server" \
  release dists/stable >"$release"
mv "$release" dists/stable/Release

GNUPGHOME=$(mktemp -d)
export GNUPGHOME
trap 'rm -rf "$GNUPGHOME"' EXIT
printf '%s\n' "$APT_GPG_PRIVATE_KEY" | gpg --batch --quiet --import
gpg --batch --yes --armor --detach-sign -o dists/stable/Release.gpg dists/stable/Release
gpg --batch --yes --clearsign -o dists/stable/InRelease dists/stable/Release
gpg --armor --export >onyxmail-archive-keyring.asc
gpg --export >onyxmail-archive-keyring.gpg

cat >index.html <<'EOF'
<!doctype html>
<meta charset="utf-8">
<title>OnyxMail APT repository</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:46rem;margin:3rem auto;padding:0 1rem}pre{background:#f0f0f5;padding:1rem;overflow-x:auto}</style>
<h1>OnyxMail APT repository</h1>
<p>Packages for Debian, Ubuntu and Raspberry Pi OS on amd64, arm64 and armhf.</p>
<pre>sudo curl -fsSLo /usr/share/keyrings/onyxmail-archive-keyring.gpg \
  https://yjlion.github.io/OnyxMail/apt/onyxmail-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/onyxmail-archive-keyring.gpg] https://yjlion.github.io/OnyxMail/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/onyxmail.list
sudo apt update
sudo apt install onyxmail</pre>
<p>See the <a href="../docs/installation.html">installation guide</a>.</p>
EOF

echo "APT repository in $out:"
find dists -type f | sort
ls pool/main/o/onyxmail
