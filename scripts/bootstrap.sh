#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) arch=amd64 ;;
  Linux-aarch64) arch=arm64 ;;
  *) echo 'Supported bootstrap platforms: Linux amd64/arm64' >&2; exit 1 ;;
esac
mkdir -p .tools
kind_version=v0.31.0
kube_version=v1.35.0
# Download checksums over HTTPS from each official release publisher.
for name in kind kubectl; do
  if [[ $name == kind ]]; then
    url="https://github.com/kubernetes-sigs/kind/releases/download/${kind_version}/kind-linux-${arch}"
    checksum_url="${url}.sha256sum"
  else
    url="https://dl.k8s.io/release/${kube_version}/bin/linux/${arch}/kubectl"
    checksum_url="${url}.sha256"
  fi
  curl --fail --location --retry 3 "$url" -o ".tools/${name}.download"
  curl --fail --location --retry 3 "$checksum_url" -o ".tools/${name}.checksum"
  expected=$(awk '{print $1}' ".tools/${name}.checksum")
  actual=$(sha256sum ".tools/${name}.download" | awk '{print $1}')
  [[ $expected == "$actual" ]] || { echo "Checksum mismatch: $name" >&2; exit 1; }
  chmod 0755 ".tools/${name}.download"
  mv ".tools/${name}.download" ".tools/${name}"
done
.tools/kind version
.tools/kubectl version --client
