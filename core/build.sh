#!/bin/sh
# Builds and checks the TLH-2 kernel: native tests + KATs, then the WebAssembly module.
set -e
cd "$(dirname "$0")"
mkdir -p build
cc -O2 -Wall -Wextra -o build/kernel_test kernel/kernel_test.c
./build/kernel_test build/kat_native.json
emcc -O3 -Wall kernel/kernel.c -o build/kernel.wasm --no-entry -sSTANDALONE_WASM
ls -l build/kernel.wasm
