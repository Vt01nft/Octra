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
echo "Building pattern_analysis..."
$CXX $CXXFLAGS -o build/pattern_analysis tests/pattern_analysis.cpp
echo "✓ pattern_analysis compiled successfully"

echo ""
echo "Building h_matrix_analyzer..."
$CXX $CXXFLAGS -o build/h_matrix_analyzer tests/h_matrix_analyzer.cpp
echo "✓ h_matrix_analyzer compiled successfully"

echo ""
echo "Building verify_h_sparse..."
$CXX $CXXFLAGS -o build/verify_h_sparse tests/verify_h_sparse.cpp
echo "✓ verify_h_sparse compiled successfully"

echo ""
echo "==================================="
echo "Build completed successfully!"
echo "==================================="
echo ""
echo "Available tools:"
echo "  ./build/decode_ct bounty3_data        - Decode ciphertext (requires sk.bin)"
echo "  ./build/analyze_bounty bounty3_data   - Analyze challenge structure"
echo "  ./build/pattern_analysis bounty3_data - Deep pattern analysis"
echo "  ./build/h_matrix_analyzer bounty3_data - H matrix analysis (exports sample)"
echo "  ./build/verify_h_sparse bounty3_data  - Verify H matrix sparsity"
echo "  ./build/bounty3_test                  - Test encryption/decryption"
echo ""
