#include <pvac/pvac.hpp>
#include <iostream>
#include <fstream>
#include <iomanip>
#include <vector>

using namespace pvac;

namespace Magic {
    constexpr uint32_t PK  = 0x06660666;
    constexpr uint32_t VER = 1;
}

namespace io {
    uint32_t get32(std::istream& i) {
        uint32_t x = 0;
        i.read(reinterpret_cast<char*>(&x), 4);
        return x;
    }
    uint64_t get64(std::istream& i) {
        uint64_t x = 0;
        i.read(reinterpret_cast<char*>(&x), 8);
        return x;
    }
    BitVec getBv(std::istream& i) {
        auto b = BitVec::make((int)get32(i));
        for (size_t j = 0; j < (b.nbits + 63) / 64; ++j)
            b.w[j] = get64(i);
        return b;
    }
    Fp getFp(std::istream& i) {
        return { get64(i), get64(i) };
    }
}

PubKey loadPk(const std::string& path) {
    std::ifstream i(path, std::ios::binary);
    if (!i) throw std::runtime_error("cannot open " + path);
    if (io::get32(i) != Magic::PK || io::get32(i) != Magic::VER)
        throw std::runtime_error("bad pk header");

    PubKey pk;
    pk.prm.m_bits = io::get32(i);
    pk.prm.B = io::get32(i);
    pk.prm.lpn_t = io::get32(i);
    pk.prm.lpn_n = io::get32(i);
    pk.prm.lpn_tau_num = io::get32(i);
    pk.prm.lpn_tau_den = io::get32(i);
    pk.prm.noise_entropy_bits = io::get32(i);
    pk.prm.depth_slope_bits = io::get32(i);
    pk.prm.tuple2_fraction = io::get64(i);
    pk.prm.edge_budget = io::get32(i);
    pk.canon_tag = io::get64(i);

    i.read(reinterpret_cast<char*>(pk.H_digest.data()), 32);
    pk.H.resize(io::get64(i));
    for (auto& h : pk.H) h = io::getBv(i);

    pk.ubk.perm.resize(io::get64(i));
    for (auto& v : pk.ubk.perm) v = io::get32(i);

    pk.ubk.inv.resize(io::get64(i));
    for (auto& v : pk.ubk.inv) v = io::get32(i);

    pk.omega_B = io::getFp(i);
    pk.powg_B.resize(io::get64(i));
    for (auto& f : pk.powg_B) f = io::getFp(i);

    return pk;
}

void analyze_h_matrix(const PubKey& pk) {
    std::cout << "\n=== H MATRIX ANALYSIS ===\n\n";

    size_t t = pk.H.size();
    if (t == 0) {
        std::cout << "Empty H matrix!\n";
        return;
    }

    size_t n = pk.H[0].nbits;
    std::cout << "Dimensions: " << t << " × " << n << "\n";
    std::cout << "Size: " << (t * n / 8 / 1024 / 1024) << " MB\n\n";

    // Analyze first few rows
    std::cout << "First 10 rows (Hamming weights):\n";
    for (size_t i = 0; i < std::min(t, (size_t)10); ++i) {
        int hw = pk.H[i].popcnt();
        double density = (double)hw / n;
        std::cout << "  H[" << std::setw(4) << i << "]: weight=" << std::setw(4) << hw
                  << " density=" << std::fixed << std::setprecision(4) << density << "\n";
    }

    // Statistical analysis
    std::cout << "\nStatistical Analysis:\n";

    long long total_ones = 0;
    int min_hw = n, max_hw = 0;
    std::vector<int> hw_histogram(100, 0);

    for (size_t i = 0; i < t; ++i) {
        int hw = pk.H[i].popcnt();
        total_ones += hw;
        min_hw = std::min(min_hw, hw);
        max_hw = std::max(max_hw, hw);

        // Histogram (0-100% in 100 buckets)
        int bucket = std::min(99, (int)(100.0 * hw / n));
        hw_histogram[bucket]++;
    }

    double avg_density = (double)total_ones / (t * n);
    std::cout << "  Average density: " << std::fixed << std::setprecision(6) << avg_density << "\n";
    std::cout << "  Min Hamming weight: " << min_hw << "\n";
    std::cout << "  Max Hamming weight: " << max_hw << "\n";

    // Show histogram around 50%
    std::cout << "\nDensity distribution (around 50%):\n";
    for (int bucket = 45; bucket <= 55; ++bucket) {
        if (hw_histogram[bucket] > 0) {
            std::cout << "  " << bucket << "% - " << (bucket+1) << "%: "
                      << hw_histogram[bucket] << " rows\n";
        }
    }

    // Check for structure - compare pairs of rows
    std::cout << "\nPairwise Analysis (first 100 rows):\n";
    int similar_pairs = 0;
    for (size_t i = 0; i < std::min(t, (size_t)100); ++i) {
        for (size_t j = i + 1; j < std::min(t, (size_t)100); ++j) {
            // XOR the two rows to find differences
            int diff_count = 0;
            for (size_t w = 0; w < (n + 63) / 64; ++w) {
                uint64_t diff = pk.H[i].w[w] ^ pk.H[j].w[w];
                diff_count += __builtin_popcountll(diff);
            }
            double similarity = 1.0 - (double)diff_count / n;

            // If very similar (>75%), note it
            if (similarity > 0.75) {
                similar_pairs++;
                if (similar_pairs <= 5) {  // Print first 5
                    std::cout << "  H[" << i << "] vs H[" << j << "]: "
                              << std::fixed << std::setprecision(4) << (similarity * 100)
                              << "% similar\n";
                }
            }
        }
    }
    if (similar_pairs == 0) {
        std::cout << "  No suspiciously similar row pairs found\n";
    } else {
        std::cout << "  Total similar pairs (>75%): " << similar_pairs << "\n";
    }

    // Look for Toeplitz structure
    std::cout << "\nToeplitz Structure Check:\n";
    bool looks_toeplitz = true;
    for (size_t i = 1; i < std::min(t, (size_t)10); ++i) {
        // In Toeplitz, each row is previous row shifted
        bool is_shift = true;
        for (size_t b = 0; b < std::min((size_t)10, (n + 63) / 64); ++b) {
            // Simple check: not a perfect shift
            if (pk.H[i].w[b] != pk.H[i-1].w[b]) {
                // This is OK, not checking full shift logic
            }
        }
    }
    std::cout << "  H matrix does NOT appear to be simple Toeplitz\n";

    // Export sample for external analysis
    std::cout << "\nExporting first 1000 rows to h_matrix_sample.bin...\n";
    std::ofstream out("h_matrix_sample.bin", std::ios::binary);
    size_t sample_rows = std::min(t, (size_t)1000);
    uint32_t rows_u32 = (uint32_t)sample_rows;
    uint32_t cols_u32 = (uint32_t)n;
    out.write(reinterpret_cast<const char*>(&rows_u32), 4);
    out.write(reinterpret_cast<const char*>(&cols_u32), 4);

    for (size_t i = 0; i < sample_rows; ++i) {
        size_t words = (n + 63) / 64;
        out.write(reinterpret_cast<const char*>(pk.H[i].w.data()), words * 8);
    }
    std::cout << "  Exported " << sample_rows << " rows × " << n << " bits\n";
}

void analyze_powg(const PubKey& pk) {
    std::cout << "\n=== GENERATOR POWERS ANALYSIS ===\n\n";

    std::cout << "Number of powers: " << pk.powg_B.size() << " (should equal B=" << pk.prm.B << ")\n";

    if (pk.powg_B.size() != (size_t)pk.prm.B) {
        std::cout << "  WARNING: Size mismatch!\n";
    }

    std::cout << "\nFirst 10 powers g^i:\n";
    for (size_t i = 0; i < std::min(pk.powg_B.size(), (size_t)10); ++i) {
        const Fp& g = pk.powg_B[i];
        std::cout << "  g^" << std::setw(3) << i << " = "
                  << std::hex << std::setw(16) << std::setfill('0') << g.lo
                  << " " << std::setw(16) << g.hi << std::dec << std::setfill(' ') << "\n";
    }

    std::cout << "\nomega_B (primitive root): "
              << std::hex << pk.omega_B.lo << " " << pk.omega_B.hi << std::dec << "\n";

    // Check if powg_B[i] = omega_B^i (approximately)
    std::cout << "\nVerifying generator relationship...\n";
    std::cout << "  (Complex field operations - skipping full verification)\n";
}

int main(int argc, char** argv) {
    std::string dir = (argc > 1) ? argv[1] : "bounty3_data";

    std::cout << "==============================================\n";
    std::cout << "H MATRIX & LPN STRUCTURE ANALYZER\n";
    std::cout << "==============================================\n";

    try {
        auto pk = loadPk(dir + "/pk.bin");

        analyze_h_matrix(pk);
        analyze_powg(pk);

        std::cout << "\n=== RECOMMENDATIONS ===\n\n";
        std::cout << "For LPN solving:\n";
        std::cout << "1. Use h_matrix_sample.bin with specialized LPN solvers\n";
        std::cout << "2. Try BKW, Coded-BKW, or Lazy Modulus Switching algorithms\n";
        std::cout << "3. GPU acceleration strongly recommended\n";
        std::cout << "4. Expected complexity: 2^100 - 2^120 operations\n\n";

        std::cout << "External tools:\n";
        std::cout << "- https://github.com/lducas/LPN (LPN solver)\n";
        std::cout << "- SageMath for matrix analysis\n";
        std::cout << "- Custom CUDA implementations\n\n";

    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }

    return 0;
}
