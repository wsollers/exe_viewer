#!/bin/sh
# Rebuilds the binaries in this folder. Needs GCC for x86-64 Linux, Clang 18 and LLD 18.
set -eu
output=$(cd "$(dirname "$0")" && pwd)
# The debug information keeps the build folder's name, so use one that is the same everywhere.
build=/tmp/peelf_debug_calls
mkdir "$build"
trap 'rm -r "$build"' EXIT
cp "$output/debug_calls.c" "$build"
cd "$build"
gcc -O2 -g -gdwarf-5 -fPIC -shared -nostdlib -fcf-protection=none -Wl,--build-id=sha1 \
    -o "$output/debug_calls-x64.elf" debug_calls.c
for target in x86_64:x64 i686:x86; do
    machine=${target#*:}
    name=debug_calls-$machine
    clang-18 --driver-mode=cl --target="${target%%:*}-pc-windows-msvc" -c /Z7 /O2 /GS- /Brepro \
        "/Fo$name.obj" debug_calls.c
    lld-link-18 /nodefaultlib /debug /Brepro /entry:entry /subsystem:console "/machine:$machine" \
        "/pdbaltpath:$name.pdb" "/pdb:$name.pdb" "/out:$name.exe" "$name.obj"
    cp "$name.exe" "$name.pdb" "$output"
done
