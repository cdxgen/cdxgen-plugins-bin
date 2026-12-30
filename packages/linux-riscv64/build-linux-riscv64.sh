#!/usr/bin/env bash

set -e

rm -rf plugins/trivy
rm -rf plugins/trustinspector plugins/golem plugins/rusi plugins/cdxui plugins/cdxrs plugins/romi plugins/kosi

# kosi is exempt on riscv64 (no artifact at this phase, best-effort LLVM
# backend; scripts/plugin-platform-support.sh), so it is not staged here.
for plug in trivy trustinspector golem rusi cdxui cdxrs romi
do
    mkdir -p plugins/$plug
    bash ../../scripts/stage-built-plugins.sh "../../plugins/$plug" "plugins/$plug" "linux-riscv64"
    while IFS= read -r -d '' file; do
        if [[ "$file" != *.sha256 ]]; then
            bash ../../scripts/pack-plugin-binary.sh "$file"
            sha256sum "$file" > "${file}.sha256"
        fi
    done < <(find "plugins/$plug" -maxdepth 1 -type f -name '*linux-riscv64*' -print0)
done
node ../../scripts/generate-metadata.js ./plugins
