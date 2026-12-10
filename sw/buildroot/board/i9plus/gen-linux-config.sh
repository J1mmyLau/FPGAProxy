#!/bin/bash
# Regenerate linux.config (a savedefconfig file) from allnoconfig + linux.fragment.
#   gen-linux-config.sh <linux source tree>
# Fails if any option of the fragment did not end up in the resulting configuration.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$1"
OUT="$(mktemp -d)"
trap 'rm -rf "${OUT}"' EXIT

make -C "${SRC}" O="${OUT}" ARCH=riscv allnoconfig >/dev/null
"${SRC}/scripts/kconfig/merge_config.sh" -m -O "${OUT}" "${OUT}/.config" "${HERE}/linux.fragment" >/dev/null
make -C "${SRC}" O="${OUT}" ARCH=riscv olddefconfig >/dev/null

# Check that every requested option is honoured.
status=0
while IFS= read -r line; do
    case "$line" in
        CONFIG_*=*)
            if ! grep -qxF "$line" "${OUT}/.config"; then
                echo "MISSING: $line (got: $(grep -E "^(# )?${line%%=*}[= ]" "${OUT}/.config" || echo unset))"
                status=1
            fi ;;
        "# CONFIG_"*" is not set")
            opt=${line#\# }; opt=${opt%% *}
            if grep -q "^${opt}=" "${OUT}/.config"; then
                echo "FORCED ON: ${opt}"; status=1
            fi ;;
    esac
done < "${HERE}/linux.fragment"

make -C "${SRC}" O="${OUT}" ARCH=riscv savedefconfig >/dev/null
cp "${OUT}/defconfig" "${HERE}/linux.config"
echo "linux.config: $(grep -c . "${HERE}/linux.config") lines"
exit $status
