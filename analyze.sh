#!/bin/bash
# Quick analysis script for Bounty3 challenge

set -e

echo "==================================="
echo "Bounty3 Challenge Quick Analysis"
echo "==================================="

# Check if build exists
if [ ! -f "./build/analyze_bounty" ]; then
    echo "Tools not built. Running build script..."
    ./build.sh
fi

echo ""
echo "Running detailed analysis..."
echo ""

./build/analyze_bounty bounty3_data

echo ""
echo "==================================="
echo "Additional Information"
echo "==================================="
echo ""
echo "File sizes:"
ls -lh bounty3_data/ | grep -E '\.(json|bin|ct|md)$'

echo ""
echo "Checksums (verification):"
cd bounty3_data
sha256sum params.json pk.bin seed.ct
cd ..

echo ""
echo "==================================="
echo "Next Steps"
echo "==================================="
echo ""
echo "1. Review TECHNICAL_ANALYSIS.md for detailed cryptanalysis"
echo "2. Study the PVAC library implementation in include/pvac/"
echo "3. Implement LPN solvers or look for implementation vulnerabilities"
echo "4. Run ./build/decode_ct bounty3_data when you have the secret key"
echo ""
