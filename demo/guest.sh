#!/bin/sh
# Runs inside the tools container, started by build.sh. Fetches the kernel, makes the disks,
# saves web1's RAM twice, and makes the kernel symbol table. Everything is written to /out.
#
# usage: guest.sh <kernel, for example 6.8.0-31> <package build number, for example 31>
set -eu

kernel=$1
build=$1.$2
archive=http://archive.ubuntu.com/ubuntu/pool/main/l/linux
debug_archive=http://ddebs.ubuntu.com/pool/main/l/linux
symbols=/out/symbols/linux/ubuntu-$kernel-generic.json.xz

mkdir -p /out/cache /out/symbols/linux

# Downloads are kept in /out/cache, so a second run does not fetch them again.
fetch() {
    if [ ! -s "/out/cache/$1" ]; then
        echo "Downloading $1"
        curl -fsSL -o "/out/cache/$1.part" "$2/$1"
        mv "/out/cache/$1.part" "/out/cache/$1"
    fi
}

# Prints one file from a Debian package.
extract() {
    dpkg-deb --fsys-tarfile "/out/cache/$1" | tar -xO --wildcards "$2"
}

image=linux-image-unsigned-$kernel-generic_${build}_amd64.deb
fetch "$image" "$archive"
extract "$image" "*/vmlinuz-$kernel-generic" > /tmp/vmlinuz

# Before version 6, Ubuntu's kernels keep the network driver in a separate package. Linux 4.18 split it
# into three modules.
modules=
mkdir -p /tmp/modules
case $kernel in [45].*)
    modules=linux-modules-$kernel-generic_${build}_amd64.deb
    fetch "$modules" "$archive"
    dpkg-deb --contents "/out/cache/$modules" > /tmp/contents
    for module in failover net_failover virtio_net; do
        if grep -q "/$module.ko$" /tmp/contents; then
            extract "$modules" "*/$module.ko" > /tmp/modules/$module.ko
        fi
    done
esac

for machine in victim attacker; do
    mkdir -p /tmp/$machine
    cp -R /tmp/modules /tmp/$machine/modules
    tar -xf /out/$machine.tar -C /tmp/$machine
    mke2fs -q -t ext4 -d /tmp/$machine /tmp/$machine.img 1G
done
rm -f /out/victim.tar /out/attacker.tar /out/sample*.elf* /out/sample-live.raw*

echo "Booting both machines and typing"
python3 /demo/capture.py /tmp/vmlinuz /tmp/victim.img /tmp/attacker.img /out/sample.elf
sed -n 's/\r$//; s/^TRUTH //p' /out/sample.elf.attacker.log > /out/sample.elf.truth
cp /out/sample.elf.truth /out/sample-live.raw.truth

if [ ! -s "$symbols" ]; then
    debug=linux-image-unsigned-$kernel-generic-dbgsym_${build}_amd64.ddeb
    fetch "$debug" "$debug_archive"
    echo "Making the symbol table"
    extract "$debug" "*/vmlinux-$kernel-generic" > /tmp/vmlinux
    dwarf2json linux --elf /tmp/vmlinux > /tmp/symbols.json
    xz -T0 -c /tmp/symbols.json > "$symbols.part"
    mv "$symbols.part" "$symbols"
fi
