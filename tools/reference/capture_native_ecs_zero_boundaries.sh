#!/usr/bin/env bash
# The former startup-rejection capture is historical; replay the accepted /0 route.
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
exec bash tools/reference/capture_native_ecs_cap_zero.sh
