#!/usr/bin/env bash
# Same as `make build`, for machines without make.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export CGO_ENABLED=0
for c in sdwan-control sdwan-agent netlab; do
    go build -o "bin/$c" "./cmd/$c"
    echo "built bin/$c"
done
