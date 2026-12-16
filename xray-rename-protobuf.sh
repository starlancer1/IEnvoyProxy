#!/bin/bash
###
# Path: xray-rename-protobuf.sh
# Renames all Xray protobuf files to avoid conflicts with V2Ray
# This script adds xray_ prefix to .proto files and regenerates .pb.go files
# Usage: Called by build.sh after patching
###

# exit on error
set -e

# Function to install protoc and plugins if missing
install_protoc() {
    # go install puts plugins in GOPATH/bin (or GOBIN); protoc looks them up via PATH.
    local go_bin
    go_bin="$(go env GOBIN 2>/dev/null)"
    if [ -z "$go_bin" ]; then
        go_bin="$(go env GOPATH)/bin"
    fi
    export PATH="${go_bin}:${PATH}"

    # Ensure protoc is installed
    if ! command -v protoc &>/dev/null; then
        echo "Installing protoc..."
        case "$(uname -s)" in
            Darwin)
                brew install protobuf || { echo "Error: Install Homebrew first"; exit 1; }
                ;;
            Linux)
                sudo apt update && sudo apt install -y protobuf-compiler || { echo "Error: Failed to install protoc"; exit 1; }
                ;;
            *)
                echo "Error: Unsupported OS. Install protoc from: https://github.com/protocolbuffers/protobuf/releases"
                exit 1
                ;;
        esac
    fi
    
    # Install Go protoc plugins if missing
    if ! command -v protoc-gen-go &>/dev/null; then
        echo "Installing protoc-gen-go..."
        go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
    fi
    
    if ! command -v protoc-gen-go-grpc &>/dev/null; then
        echo "Installing protoc-gen-go-grpc..."
        go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest
    fi
    
    echo "✓ protoc ready (version: $(protoc --version | cut -d' ' -f2); plugins in ${go_bin})"
}

# Install protoc and plugins if needed
install_protoc

echo "Renaming Xray protobuf files to avoid conflicts with V2Ray..."

# Navigate to Xray-core directory
pushd "$TMPDIR/Xray-core"

# Find all .proto files and rename them by adding xray_ prefix
find . -name "*.proto" -type f | while read proto_file; do
    dir=$(dirname "$proto_file")
    base=$(basename "$proto_file")
    
    # Skip if already has xray_ prefix
    if [[ "$base" == xray_* ]]; then
        continue
    fi
    
    new_name="xray_${base}"
    new_path="${dir}/${new_name}"
    
    echo "Renaming: $proto_file -> $new_path"
    mv "$proto_file" "$new_path"
    
    # Update all imports in .proto files that reference this file
    old_import=$(echo "$proto_file" | sed 's|^\./||')
    new_import=$(echo "$new_path" | sed 's|^\./||')
    
    # Cross-platform sed: use -i.bak then remove backup files (works on both Linux and macOS)
    find . -name "*.proto" -type f -exec sed -i.bak "s|import \"${old_import}\"|import \"${new_import}\"|g" {} \; -exec rm {}.bak \;
done

echo "Done renaming proto files"
echo "Now regenerating all .pb.go files..."

# Xray's protos use proto3 optional. protoc before 3.15 rejects that unless
# this flag is set. Later protoc still accepts the flag and ignores it.
# pipefail so a protoc error stops the script; the while loop is in a pipeline.
set -o pipefail
find . -name "xray_*.proto" -type f | while read proto_file; do
    echo "Generating: $proto_file"
    protoc --experimental_allow_proto3_optional --go_out=paths=source_relative:. --go-grpc_out=paths=source_relative:. "$proto_file"
done
set +o pipefail

echo "Renaming .pb.go files back to original names..."

# Rename all xray_*.pb.go files back to *.pb.go to maintain Go package structure
find . -name "xray_*.pb.go" -type f | while read file; do
    dir=$(dirname "$file")
    base=$(basename "$file" | sed 's/^xray_//')
    new_path="${dir}/${base}"
    echo "Renaming: $file -> $new_path"
    mv "$file" "$new_path"
done

popd

echo "Xray protobuf renaming complete!"

