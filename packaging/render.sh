#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
  echo "usage: packaging/render.sh <tag> <owner/repo> <dist-dir>" >&2
  exit 2
fi

tag="$1"
repository="$2"
dist="$3"
version="${tag#v}"

case "$version" in
  *[!0-9A-Za-z.+-]*|"") echo "invalid tag: $tag" >&2; exit 2 ;;
esac
case "$repository" in
  */*) ;;
  *) echo "invalid repository: $repository" >&2; exit 2 ;;
esac

digest() {
  file="$dist/findjector-$tag-$1.tar.gz.sha256"
  if [ ! -f "$file" ]; then
    echo "missing checksum: $file" >&2
    exit 1
  fi
  value=$(cut -d ' ' -f 1 "$file")
  case "$value" in
    *[!0-9a-f]*|"") echo "invalid checksum in $file" >&2; exit 1 ;;
  esac
  if [ "${#value}" -ne 64 ]; then
    echo "invalid checksum in $file" >&2
    exit 1
  fi
  printf '%s' "$value"
}

base="https://github.com/$repository/releases/download/$tag"
mac_arm=$(digest aarch64-apple-darwin)
mac_intel=$(digest x86_64-apple-darwin)
linux_arm=$(digest aarch64-unknown-linux-musl)
linux_intel=$(digest x86_64-unknown-linux-musl)
description="Authorized web reconnaissance: subdomains, content, versions and CVE mapping"

cat > "$dist/findjector.rb" <<FORMULA
class Findjector < Formula
  desc "$description"
  homepage "https://github.com/$repository"
  version "$version"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "$base/findjector-$tag-aarch64-apple-darwin.tar.gz"
      sha256 "$mac_arm"
    end
    on_intel do
      url "$base/findjector-$tag-x86_64-apple-darwin.tar.gz"
      sha256 "$mac_intel"
    end
  end

  on_linux do
    on_arm do
      url "$base/findjector-$tag-aarch64-unknown-linux-musl.tar.gz"
      sha256 "$linux_arm"
    end
    on_intel do
      url "$base/findjector-$tag-x86_64-unknown-linux-musl.tar.gz"
      sha256 "$linux_intel"
    end
  end

  def install
    bin.install "findjector"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/findjector --version")
  end
end
FORMULA

cat > "$dist/PKGBUILD" <<PKGBUILD
pkgname=findjector-bin
pkgver=$version
pkgrel=1
pkgdesc="$description"
arch=('x86_64' 'aarch64')
url="https://github.com/$repository"
license=('MIT' 'Apache-2.0')
provides=('findjector')
conflicts=('findjector')
source_x86_64=("$base/findjector-$tag-x86_64-unknown-linux-musl.tar.gz")
source_aarch64=("$base/findjector-$tag-aarch64-unknown-linux-musl.tar.gz")
sha256sums_x86_64=('$linux_intel')
sha256sums_aarch64=('$linux_arm')

package() {
  cd "findjector-$tag-\${CARCH}-unknown-linux-musl"
  install -Dm755 findjector "\${pkgdir}/usr/bin/findjector"
  install -Dm644 LICENSE-MIT "\${pkgdir}/usr/share/licenses/\${pkgname}/LICENSE-MIT"
  install -Dm644 LICENSE-APACHE "\${pkgdir}/usr/share/licenses/\${pkgname}/LICENSE-APACHE"
}
PKGBUILD
