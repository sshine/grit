#!/usr/bin/env bash
# Build release artifacts and publish them as a Grit release on grit.shine.town.
set -euo pipefail

die() {
  printf 'release: %s\n' "$*" >&2
  exit 1
}

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

server="${GRIT_RELEASE_SERVER:-https://grit.shine.town}"
org="${GRIT_RELEASE_ORG:-grit}"
repo="${GRIT_RELEASE_REPO:-grit}"

version="$(sed -n 's/^version = "\([^"]*\)"$/\1/p' Cargo.toml | head -n1)"
[ -n "$version" ] || die "could not read [workspace.package] version from Cargo.toml"
tag="v${version}"

chart_version="$(sed -n 's/^version: *//p' charts/grit/Chart.yaml | head -n1)"
chart_app_version="$(sed -n 's/^appVersion: *"\(.*\)"/\1/p' charts/grit/Chart.yaml | head -n1)"
[ "$chart_version" = "$version" ] ||
  die "Chart.yaml version $chart_version does not match Cargo.toml version $version"
[ "$chart_app_version" = "$version" ] ||
  die "Chart.yaml appVersion $chart_app_version does not match Cargo.toml version $version"
whittle_chart_version="$(sed -n 's/^version: *//p' charts/whittle/Chart.yaml | head -n1)"
whittle_chart_app_version="$(sed -n 's/^appVersion: *"\(.*\)"/\1/p' charts/whittle/Chart.yaml | head -n1)"
[ "$whittle_chart_version" = "$version" ] ||
  die "whittle Chart.yaml version $whittle_chart_version does not match Cargo.toml version $version"
[ "$whittle_chart_app_version" = "$version" ] ||
  die "whittle Chart.yaml appVersion $whittle_chart_app_version does not match Cargo.toml version $version"
nix_version="$(nix eval --raw .#packages.x86_64-linux.grit.version)"
[ "$nix_version" = "$version" ] ||
  die "nix package version $nix_version does not match Cargo.toml version $version"

# Check for an existing release before building or tagging anything.
existing_status="$(curl -sS -o /dev/null -w '%{http_code}' \
  "$server/api/v1/orgs/$org/repos/$repo/releases/tags/$tag")" ||
  die "could not check for an existing release of $tag at $server/$org/$repo"
case "$existing_status" in
  404) ;;
  200) die "release $tag already exists at $server/$org/$repo" ;;
  *) die "unexpected HTTP $existing_status checking release $tag at $server/$org/$repo" ;;
esac

if [ -n "$(git status --porcelain)" ]; then
  die "working tree is not clean; commit or stash changes before releasing"
fi
if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
  die "git tag $tag already exists locally; delete it first if you intend to replace it"
fi
if ! git remote get-url origin >/dev/null 2>&1 && ! git remote get-url grit >/dev/null 2>&1; then
  die "no origin or grit git remote configured to receive tag $tag"
fi

dist="$(mktemp -d "${TMPDIR:-/tmp}/grit-release-${version}.XXXXXX")"
trap 'rm -rf "$dist"' EXIT

nix_build() {
  nix build --no-link --print-out-paths "$1"
}

stage_cli() {
  local out="$1"
  local arch="$2"
  local name="grit-${version}-${arch}"
  local stage="$dist/stage-${arch}"
  mkdir -p "$stage/$name"
  cp "$out/bin/grit" "$stage/$name/grit"
  cp LICENSE "$stage/$name/LICENSE"
  tar -C "$stage" -czf "$dist/$name.tar.gz" "$name"
  rm -rf "$stage"
}

echo "==> building grit CLI for x86_64-linux"
x86_out="$(nix_build .#packages.x86_64-linux.grit)"
grit_bin="$x86_out/bin/grit"
[ -x "$grit_bin" ] || die "expected executable at $grit_bin"
stage_cli "$x86_out" x86_64-linux

echo "==> building grit CLI for aarch64-linux (cross)"
arm_out="$(nix_build .#packages.x86_64-linux.grit-aarch64-linux)"
stage_cli "$arm_out" aarch64-linux

echo "==> packaging Grit Helm chart"
helm package charts/grit --destination "$dist" >/dev/null
chart_src="$dist/grit-${version}.tgz"
[ -f "$chart_src" ] || die "helm package did not create grit-${version}.tgz"
mv "$chart_src" "$dist/grit-${version}-chart.tgz"

echo "==> packaging Whittle Helm chart"
helm package charts/whittle --destination "$dist" >/dev/null
whittle_chart_src="$dist/whittle-${version}.tgz"
[ -f "$whittle_chart_src" ] || die "helm package did not create whittle-${version}.tgz"
mv "$whittle_chart_src" "$dist/whittle-${version}-chart.tgz"

echo "==> building container image archive for x86_64-linux"
x86_image_out="$(nix_build .#packages.x86_64-linux.grit-image)"
[ -f "$x86_image_out" ] || die "image build did not produce a tar.gz file at $x86_image_out"
cp "$x86_image_out" "$dist/grit-${version}-x86_64-linux-image.tar.gz"

echo "==> building container image archive for aarch64-linux (cross)"
arm_image_out="$(nix_build .#packages.x86_64-linux.grit-image-aarch64-linux)"
[ -f "$arm_image_out" ] || die "image build did not produce a tar.gz file at $arm_image_out"
cp "$arm_image_out" "$dist/grit-${version}-aarch64-linux-image.tar.gz"

artifacts=(
  "$dist/grit-${version}-x86_64-linux.tar.gz"
  "$dist/grit-${version}-aarch64-linux.tar.gz"
  "$dist/grit-${version}-chart.tgz"
  "$dist/whittle-${version}-chart.tgz"
  "$dist/grit-${version}-x86_64-linux-image.tar.gz"
  "$dist/grit-${version}-aarch64-linux-image.tar.gz"
)
for artifact in "${artifacts[@]}"; do
  [ -s "$artifact" ] || die "missing release artifact $artifact"
done

echo "==> tagging $tag"
git tag -a "$tag" -m "Release $tag"
credential_helper="!${grit_bin} git-credential"
push_tag() {
  local remote="$1"
  git \
    -c credential.https://grit.shine.town.helper= \
    -c credential.https://grit.shine.town.helper="$credential_helper" \
    push "$remote" "$tag"
}
if git remote get-url grit >/dev/null 2>&1; then
  echo "==> pushing tag $tag to grit"
  push_tag grit
fi
if git remote get-url origin >/dev/null 2>&1; then
  echo "==> pushing tag $tag to origin"
  push_tag origin
fi

echo "==> creating release $tag on $server/$org/$repo"
"$grit_bin" --server "$server" release create \
  --org "$org" \
  --repo "$repo" \
  --title "$tag" \
  --notes "Release artifacts for grit ${version}." \
  --generate-notes \
  "$tag" \
  "${artifacts[@]}"
