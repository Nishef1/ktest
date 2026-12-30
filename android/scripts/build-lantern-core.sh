#!/usr/bin/env bash
set -euo pipefail
abi="${1:?usage: build-lantern-core.sh arm64-v8a|x86_64}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
ndk="${ANDROID_NDK_HOME:?ANDROID_NDK_HOME is required}"
case "$abi" in
  arm64-v8a) arch=arm64; triple=aarch64-linux-android26 ;;
  x86_64) arch=amd64; triple=x86_64-linux-android26 ;;
  *) echo "unsupported ABI: $abi" >&2; exit 2 ;;
esac
tags=novpn,with_gvisor,with_quic,with_wireguard,with_utls
output="$root/android/app/src/main/jniLibs/$abi/liblantern.so"
notices="$root/android/app/src/main/assets/third_party/lantern"
mkdir -p "$(dirname "$output")" "$notices"
cd "$root/lantern-core"
export CGO_ENABLED=1 GOOS=android GOARCH="$arch"
export CC="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/$triple-clang"
export CXX="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/$triple-clang++"
go build -mod=readonly -tags "$tags" -trimpath -buildmode=pie \
  -ldflags "-s -w -checklinkname=0 '-extldflags=-static-libstdc++ -Wl,-z,max-page-size=16384'" -o "$output" .
needed="$("$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf" -d "$output" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' | sort -u)"
printf 'needed: %s\n' $needed
if grep -vxE 'lib(c|m|dl|log)\.so' <<<"$needed"; then
  echo "liblantern.so needs a library that Android does not provide" >&2
  exit 1
fi
python3 - "$root" "$abi" "$output" <<'PY'
import importlib.util
import pathlib
import sys

root, abi, output = sys.argv[1:]
spec = importlib.util.spec_from_file_location("cores", f"{root}/android/scripts/prepare-native-cores.py")
cores = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cores)
machine = {"arm64-v8a": 183, "x86_64": 62}[abi]
data = pathlib.Path(output).read_bytes()
cores.check_elf(data, {"bits": 64, "machine": machine, "min_load_alignment": 16384})
print(f"liblantern.so {abi}: {len(data):,} bytes, sha256 {cores.digest(data)}")
PY
cp LICENSE SOURCE.txt "$notices/"
go list -mod=readonly -tags "$tags" -deps -f '{{with .Module}}{{.Path}} {{.Version}}{{"\t"}}{{if .Replace}}{{.Replace.Dir}}{{else}}{{.Dir}}{{end}}{{end}}' . |
  sort -u | while IFS=$'\t' read -r name dir; do
    [[ -n "$dir" && "$dir" != "$root/lantern-core" ]] || continue
    printf '\n===== %s =====\n' "$name"
    find "$dir" -maxdepth 1 -type f \( -iname 'LICENSE*' -o -iname 'COPYING*' -o -iname 'NOTICE*' \) -print0 | sort -z | xargs -0 -r cat
  done > "$notices/DEPENDENCIES.txt"
test -s "$notices/DEPENDENCIES.txt"
