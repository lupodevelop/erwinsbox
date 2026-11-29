#!/bin/sh
# The release of the beta, the one recipe the gate, the build record and a shipped build all use: the portable page from the web sources,
# then the relay and the desktop app built together (their dependencies' features are unified across both, so the relay is only ever built
# this way), with Cargo.lock frozen, no network, no default features and the build machine's paths kept out. Prints the SHA-256 of the
# three shipped files.
#   sh scripts/release.sh [project root]      (binaries in CARGO_TARGET_DIR, or <root>/target; CARGO and NODE name the tools)
set -eu
CARGO="${CARGO:-cargo}"
NODE="${NODE:-node}"
ROOT=$(cd "${1:-$(dirname "$0")/..}" && pwd -P)
cd "$ROOT"
"$NODE" scripts/build-portable.mjs > /dev/null
RUSTFLAGS="$(sh scripts/remap-flags.sh "$ROOT")" "$CARGO" build --locked --offline --release --no-default-features -p erwinsbox-server -p erwinsbox-app
T=${CARGO_TARGET_DIR:-$ROOT/target}
for f in "$T/release/erwinsbox-server" "$T/release/erwinsbox-app" "$ROOT/web/dist/erwins-box.html"; do
  "$NODE" -e 'const f = process.argv[1]; process.stdout.write(require("crypto").createHash("sha256").update(require("fs").readFileSync(f)).digest("hex") + "  " + require("path").basename(f) + "\n")' "$f"
done
