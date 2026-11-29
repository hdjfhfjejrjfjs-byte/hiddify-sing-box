#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"

MODE="${1:-all}"

build_target() {
	local triple="$1"
	shift
	echo "==> Building libhiddify_rs.a for ${triple}..."
	env "$@" cargo build --manifest-path "${SCRIPT_DIR}/Cargo.toml" --release --target "${triple}" -p hiddify-ffi
}

build_macos() {
	local macos_min="${MACOSX_DEPLOYMENT_TARGET:-13.0}"
	build_target aarch64-apple-darwin "MACOSX_DEPLOYMENT_TARGET=${macos_min}"
	if rustup target list --installed | grep -qx "x86_64-apple-darwin"; then
		build_target x86_64-apple-darwin "MACOSX_DEPLOYMENT_TARGET=${macos_min}"
	fi
}

build_ios() {
	local ios_min="${IPHONEOS_DEPLOYMENT_TARGET:-15.0}"
	build_target aarch64-apple-ios "IPHONEOS_DEPLOYMENT_TARGET=${ios_min}"
	build_target aarch64-apple-ios-sim "IPHONEOS_DEPLOYMENT_TARGET=${ios_min}"
	if rustup target list --installed | grep -qx "x86_64-apple-ios"; then
		build_target x86_64-apple-ios "IPHONEOS_DEPLOYMENT_TARGET=${ios_min}"
	fi
}

build_host() {
	local host_triple
	host_triple="$(rustc -vV | sed -n 's/^host: //p')"
	case "${host_triple}" in
		*-apple-darwin)
			build_target "${host_triple}" "MACOSX_DEPLOYMENT_TARGET=${MACOSX_DEPLOYMENT_TARGET:-13.0}"
			;;
		*)
			build_target "${host_triple}"
			;;
	esac
}

case "${MODE}" in
	host)
		build_host
		;;
	macos)
		build_macos
		;;
	ios)
		build_ios
		;;
	all)
		if [[ "$(uname -s)" == "Darwin" ]]; then
			build_macos
			build_ios
		else
			build_host
		fi
		;;
	*)
		build_target "${MODE}"
		;;
esac
