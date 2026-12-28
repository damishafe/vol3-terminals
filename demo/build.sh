#!/bin/sh
# Builds the test machines, types into web1 over SSH, and saves its RAM. Needs only Docker.
#
# usage: build.sh <output directory> [kernel version] [package build number]
#
# Writes sample.elf (web1's memory, saved with the machine paused), sample-live.raw (the same, copied
# while it was running), a .truth file for each (every line that was typed, and where Linux should have
# left it) and symbols/ (the kernel symbol table for Volatility).
set -eu

[ $# -ge 1 ] || { echo "usage: build.sh <output directory> [kernel version] [package build number]" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)

# The test machines hold x86-64 programs. Docker warns about that on other hosts, which is expected.
for machine in victim attacker; do
    docker build -q --target $machine -t vol3terminals-$machine "$here"
    container=$(docker create vol3terminals-$machine 2>/dev/null)
    docker export "$container" > "$out/$machine.tar"
    docker rm "$container" > /dev/null
done
docker build -q --target tools -t vol3terminals-tools "$here"

docker run --rm -v "$out:/out" -v "$here:/demo:ro" vol3terminals-tools sh /demo/guest.sh "${2:-6.8.0-31}" "${3:-31}"

echo
echo "Memory images: $out/sample.elf and $out/sample-live.raw"
echo "Ground truth:  $out/sample.elf.truth"
echo "Symbols:       $out/symbols"
