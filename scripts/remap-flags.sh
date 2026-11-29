#!/bin/sh
# Prints the rustc flags that keep the build machine's paths out of a binary.
#   RUSTFLAGS="$(sh scripts/remap-flags.sh)" cargo build --release
# The folders come from the machine running it (the project root, CARGO_HOME or ~/.cargo, the
# toolchain, the home), never from a fixed path. rustc applies the last matching prefix, so the
# general one (the home) is first and the specific ones follow.
set -eu
ROOT=$(cd "${1:-$(dirname "$0")/..}" && pwd -P)
printf '%s' "--remap-path-prefix=${HOME:?}=/home/builder"
printf ' %s' "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
printf ' %s' "--remap-path-prefix=$(rustc --print sysroot)=/rust"
printf ' %s\n' "--remap-path-prefix=$ROOT=/build"
