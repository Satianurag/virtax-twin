#!/usr/bin/env bash
# Install the EFI incident-path tools on the boxd host:
#   ~/bin/avml (0.21.0), ~/bin/dwarf2json (0.9.0), yara (apt),
#   ~/tf5/venv (Volatility 3 2.28.2), and the Debian 6.12.122 dbgsym ISF at
#   ~/tf5/isf/6.12.122+deb13-cloud-amd64.json.
# These are the default paths `twin incident` resolves.
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -qq
sudo apt-get install -y -qq yara
mkdir -p "$HOME/bin" "$HOME/tf5/isf" "$HOME/tf5/dbgsym"

fetch() {
  local url=$1 out=$2 sha=$3
  if [ ! -f "$out" ] || [ "$(sha256sum "$out" | cut -d' ' -f1)" != "$sha" ]; then
    curl -fsSL --retry 3 -o "$out" "$url"
  fi
  local got
  got=$(sha256sum "$out" | cut -d' ' -f1)
  if [ "$got" != "$sha" ]; then
    echo "setup-efi-tools: sha256 mismatch for $out: expected $sha got $got" >&2
    exit 1
  fi
}

fetch https://github.com/microsoft/avml/releases/download/v0.21.0/avml \
  "$HOME/bin/avml" e75597dcdcaaa8475fdc61643effb050f72aaa9cff677c7271386a9781bf4460
chmod +x "$HOME/bin/avml"

fetch https://github.com/volatilityfoundation/dwarf2json/releases/download/v0.9.0/dwarf2json-linux-amd64 \
  "$HOME/bin/dwarf2json" e2e75ba5bc9c22bc38a48edffbb050456d089d54998d54f46cb580223d9fbc6b
chmod +x "$HOME/bin/dwarf2json"

if [ ! -x "$HOME/tf5/venv/bin/vol" ]; then
  python3 -m venv "$HOME/tf5/venv"
  "$HOME/tf5/venv/bin/pip" install -q --disable-pip-version-check volatility3==2.28.2
fi

DBG=linux-image-6.12.122+deb13-cloud-amd64-dbg_6.12.122-1_amd64.deb
fetch "https://security.debian.org/debian-security/pool/updates/main/l/linux/$DBG" \
  "$HOME/tf5/$DBG" c357a073cb93061bbfb831f37e0e8f0118ce1a64fb820a416311f414abda45ac
if [ ! -f "$HOME/tf5/dbgsym/usr/lib/debug/boot/vmlinux-6.12.122+deb13-cloud-amd64" ]; then
  dpkg-deb -x "$HOME/tf5/$DBG" "$HOME/tf5/dbgsym"
fi

ISF="$HOME/tf5/isf/6.12.122+deb13-cloud-amd64.json"
if [ ! -f "$ISF" ]; then
  "$HOME/bin/dwarf2json" linux \
    --elf "$HOME/tf5/dbgsym/usr/lib/debug/boot/vmlinux-6.12.122+deb13-cloud-amd64" > "$ISF"
fi
python3 - "$ISF" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
meta = d["metadata"]["linux"]
names = {s["name"] for s in meta["symbols"]}
hashes = {s["hash_value"] for s in meta["symbols"]}
want_name = "vmlinux-6.12.122+deb13-cloud-amd64"
want_hash = "fb7304105e544b2f5512fbe5cb7c33b36f7fdfcdf088aaa9a0f94a2996123c4b"
if want_name not in names or want_hash not in hashes:
    raise SystemExit(f"setup-efi-tools: unexpected ISF metadata: names={names} hashes={hashes}")
PY
got=$(sha256sum "$ISF" | cut -d' ' -f1)
vol_ver=$("$HOME/tf5/venv/bin/pip" show volatility3 2>/dev/null | awk '/^Version:/{print $2}')

echo "setup-efi-tools: ok"
echo "  avml:       $("$HOME/bin/avml" --version | head -1) ($(sha256sum "$HOME/bin/avml" | cut -d' ' -f1))"
echo "  dwarf2json: $("$HOME/bin/dwarf2json" --version | head -1) ($(sha256sum "$HOME/bin/dwarf2json" | cut -d' ' -f1))"
echo "  yara:       $(yara --version)"
echo "  vol:        volatility3 $vol_ver"
echo "  isf:        $ISF ($got)"
