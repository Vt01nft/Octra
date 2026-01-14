#!/bin/bash
# Build script for Bounty3 analysis tools

set -e  # Exit on error

echo "==================================="
echo "Bounty3 Challenge Build Script"
echo "==================================="

# Create build directory
mkdir -p build

# Compiler flags
CXX="g++"
CXXFLAGS="-std=c++17 -O2 -march=native -I./include"

echo ""
echo "Building decode_ct..."
$CXX $CXXFLAGS -o build/decode_ct tests/decode_ct.cpp
echo "✓ decode_ct compiled successfully"

echo ""
echo "Building analyze_bounty..."
$CXX $CXXFLAGS -o build/analyze_bounty tests/analyze_bounty.cpp
echo "✓ analyze_bounty compiled successfully"

echo ""
echo "Building bounty3_test..."
$CXX $CXXFLAGS -o build/bounty3_test tests/bounty3_test.cpp
echo "✓ bounty3_test compiled successfully"

echo ""
echo "==================================="
echo "Build completed successfully!"
echo "==================================="
echo ""
echo "Available tools:"
echo "  ./build/decode_ct bounty3_data        - Decode ciphertext (requires sk.bin)"
echo "  ./build/analyze_bounty bounty3_data   - Analyze challenge structure"
echo "  ./build/bounty3_test                  - Test encryption/decryption"
echo ""
