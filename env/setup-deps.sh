#!/bin/bash
# Create the project Python venv and install LiteX + cores (run inside the builder container:
# `env/run.sh env/setup-deps.sh`). The venv uses /usr/bin/python3 (Debian 13, same as the
# build host), so the host can reuse it to drive Vivado builds. Every repository is checked out at
# the revision listed in env/deps.lock (lwIP included).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

if [ ! -x .venv/bin/python3 ]; then
    /usr/bin/python3 -m venv .venv
fi
. .venv/bin/activate
pip install -q --upgrade pip setuptools wheel
pip install -q meson ninja pyserial

mkdir -p deps && cd deps
if [ ! -f litex_setup.py ]; then
    curl -fsSLO https://raw.githubusercontent.com/enjoy-digital/litex/master/litex_setup.py
fi
python3 litex_setup.py --init --config=standard --clone-depth=1

# Pin each repository to the validated revision (shallow fetch of that commit when the server allows
# it, else the full history).
pin() {
    local d="$1" sha="$2" url="$3"
    [ -d "$d/.git" ] || git clone -q --depth 1 "$url" "$d"
    [ "$(git -C "$d" rev-parse HEAD)" = "$sha" ] && return 0
    git -C "$d" fetch -q --depth 1 origin "$sha" 2>/dev/null ||
        git -C "$d" fetch -q --unshallow origin 2>/dev/null || git -C "$d" fetch -q origin
    git -C "$d" checkout -q "$sha"
}
while read -r name sha url; do
    case "$name" in ''|\#*) continue ;; esac
    pin "$name" "$sha" "$url"
done < "${ROOT}/env/deps.lock"

python3 litex_setup.py --install --config=standard
