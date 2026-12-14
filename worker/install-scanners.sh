#!/bin/sh
set -eu

# Each release asset is pinned to its publisher's GitHub SHA-256 digest.
work_dir=$(mktemp -d)
trap 'rm -rf "$work_dir"' EXIT

install_scanner() {
    name=$1
    url=$2
    digest=$3
    curl --fail --silent --show-error --location --retry 3 "$url" --output "$work_dir/download"
    printf '%s  %s\n' "$digest" "$work_dir/download" | sha256sum --check --status
    case "$url" in
        *.tar.gz)
            tar -xzf "$work_dir/download" -C "$work_dir" "$name"
            install -m 0755 "$work_dir/$name" "/usr/local/bin/$name"
            ;;
        *) install -m 0755 "$work_dir/download" "/usr/local/bin/$name" ;;
    esac
}

case "$(dpkg --print-architecture)" in
    amd64)
        install_scanner syft \
            https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_amd64.tar.gz \
            ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
        install_scanner trivy \
            https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz \
            c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
        install_scanner grype \
            https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_linux_amd64.tar.gz \
            f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538
        install_scanner gitleaks \
            https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
            551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
        install_scanner osv-scanner \
            https://github.com/google/osv-scanner/releases/download/v1.9.2/osv-scanner_linux_amd64 \
            d6af4b67fa5de658598bd2d445efb99e90d1734b3146962418719c4350ecb74b
        ;;
    arm64)
        install_scanner syft \
            https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_arm64.tar.gz \
            8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6
        install_scanner trivy \
            https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-ARM64.tar.gz \
            fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
        install_scanner grype \
            https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_linux_arm64.tar.gz \
            819e5be3d9516432fedb7b6b56df7306c3a16607606dfc05826eefbb00e471da
        install_scanner gitleaks \
            https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_arm64.tar.gz \
            e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
        install_scanner osv-scanner \
            https://github.com/google/osv-scanner/releases/download/v1.9.2/osv-scanner_linux_arm64 \
            9c6160afb26c79449a1f1b667323b989a57dda8fc19f22936c9ff920fd97ddfa
        ;;
    *)
        echo "Unsupported scanner architecture" >&2
        exit 1
        ;;
esac
