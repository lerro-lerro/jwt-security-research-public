#!/bin/bash
#
# verify_and_install_deps.sh - Ensure all Python dependencies are installed
# This runs inside the Docker container to verify/fix missing packages
#

set -e

echo "[*] Verifying Python dependencies..."

# Check if each critical package can be imported
check_package() {
    local package="$1"
    local import_name="${2:-$package}"
    
    if python3 -c "import $import_name" 2>/dev/null; then
        echo "  ✓ $package is installed"
        return 0
    else
        echo "  ✗ $package is NOT installed"
        return 1
    fi
}

# List of critical dependencies
MISSING=0

check_package "pycryptodomex" "Cryptodome" || MISSING=1
check_package "playwright" "playwright" || MISSING=1
check_package "pymongo" "pymongo" || MISSING=1
check_package "requests" "requests" || MISSING=1
check_package "termcolor" "termcolor" || MISSING=1
check_package "ratelimit" "ratelimit" || MISSING=1
check_package "PyJWT" "jwt" || MISSING=1
check_package "cryptography" "cryptography" || MISSING=1

if [ $MISSING -eq 1 ]; then
    echo ""
    echo "[!] Missing dependencies detected. Installing from requirements.txt..."
    pip install --no-cache-dir -r /app/requirements.txt
    echo "[✓] Dependencies installed successfully"
else
    echo ""
    echo "[✓] All dependencies are installed"
fi

echo ""
echo "[*] Dependency verification complete"
