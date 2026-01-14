#include <pvac/pvac.hpp>
#include <iostream>
#include <fstream>
#include <vector>
#include <map>
#include <algorithm>
#include <cmath>

using namespace pvac;

namespace Magic {
    constexpr uint32_t PK  = 0x06660666;
    constexpr uint32_t CT  = 0x66699666;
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

namespace ser {
    Layer getLayer(std::istream& i) {
        Layer L{};
        L.rule = (RRule)i.get();
        if (L.rule == RRule::BASE) {
            L.seed.ztag = io::get64(i);
            L.seed.nonce.lo = io::get64(i);
            L.seed.nonce.hi = io::get64(i);
        } else if (L.rule == RRule::PROD) {
            L.pa = io::get32(i);
            L.pb = io::get32(i);
        }
        return L;
    }
    Edge getEdge(std::istream& i) {
        Edge e{};
        e.layer_id = io::get32(i);
        i.read(reinterpret_cast<char*>(&e.idx), 2);
        e.ch = i.get();
        i.get();
        e.w = io::getFp(i);
        e.s = io::getBv(i);
        return e;
    }
    Cipher getCipher(std::istream& i) {
        Cipher C;
        auto nL = io::get32(i), nE = io::get32(i);
        C.L.resize(nL);
        C.E.resize(nE);
        for (auto& L : C.L) L = getLayer(i);
        for (auto& e : C.E) e = getEdge(i);
        return C;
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

std::vector<Cipher> loadCts(const std::string& path) {
    std::ifstream i(path, std::ios::binary);
    if (!i) throw std::runtime_error("cannot open " + path);
    if (io::get32(i) != Magic::CT || io::get32(i) != Magic::VER)
        throw std::runtime_error("bad ct header");
    std::vector<Cipher> cts(io::get64(i));
    for (auto& c : cts) c = ser::getCipher(i);
    return cts;
}

// Sparse LPN representation - only store positions of 1s
struct SparseRow {
    std::vector<uint16_t> ones_positions;  // Indices where bit is 1

    void from_bitvec(const BitVec& bv) {
        ones_positions.clear();
        for (int bit = 0; bit < (int)bv.nbits; ++bit) {
            uint64_t word = bv.w[bit / 64];
            if ((word >> (bit % 64)) & 1) {
                ones_positions.push_back(bit);
            }
        }
    }

    int dot_product(const std::vector<uint8_t>& secret) const {
        int result = 0;
        for (uint16_t pos : ones_positions) {
            if (pos < secret.size()) {
                result ^= secret[pos];
            }
        }
        return result;
    }
};

// Build sparse representation of H matrix
std::vector<SparseRow> build_sparse_h(const PubKey& pk) {
    std::cout << "Building sparse H matrix representation...\n";
    std::vector<SparseRow> sparse_h(pk.H.size());

    for (size_t i = 0; i < pk.H.size(); ++i) {
        sparse_h[i].from_bitvec(pk.H[i]);
        if (i < 5) {
            std::cout << "Row " << i << ": " << sparse_h[i].ones_positions.size()
                      << " ones at positions: ";
            for (size_t j = 0; j < std::min((size_t)10, sparse_h[i].ones_positions.size()); ++j) {
                std::cout << sparse_h[i].ones_positions[j] << " ";
            }
            std::cout << "...\n";
        }
    }

    return sparse_h;
}

// Analyze patterns in H matrix that might help
void analyze_h_patterns(const std::vector<SparseRow>& sparse_h) {
    std::cout << "\n=== ANALYZING H MATRIX PATTERNS ===\n\n";

    // Check if there are any repeated patterns in the ones positions
    std::map<int, int> position_frequency;

    for (const auto& row : sparse_h) {
        for (uint16_t pos : row.ones_positions) {
            position_frequency[pos]++;
        }
    }

    // Find most common positions
    std::vector<std::pair<int, int>> freq_vec(position_frequency.begin(), position_frequency.end());
    std::sort(freq_vec.begin(), freq_vec.end(),
              [](const auto& a, const auto& b) { return a.second > b.second; });

    std::cout << "Top 20 most frequent bit positions:\n";
    for (size_t i = 0; i < std::min((size_t)20, freq_vec.size()); ++i) {
        std::cout << "  Position " << freq_vec[i].first << ": appears in "
                  << freq_vec[i].second << " rows ("
                  << (100.0 * freq_vec[i].second / sparse_h.size()) << "%)\n";
    }

    // Calculate expected frequency for random sparse matrix
    double expected_freq = 192.0 * sparse_h.size() / 8192.0;
    std::cout << "\nExpected frequency for random sparse matrix: "
              << expected_freq << " (" << (100.0 * expected_freq / sparse_h.size()) << "%)\n";

    // Check variance
    double sum_sq_diff = 0;
    for (const auto& [pos, freq] : position_frequency) {
        double diff = freq - expected_freq;
        sum_sq_diff += diff * diff;
    }
    double variance = sum_sq_diff / position_frequency.size();
    double stddev = std::sqrt(variance);

    std::cout << "Standard deviation: " << stddev << "\n";
    std::cout << "Coefficient of variation: " << (stddev / expected_freq) << "\n";

    if (stddev / expected_freq > 0.1) {
        std::cout << "\n⚠️  HIGH VARIANCE DETECTED!\n";
        std::cout << "The H matrix has non-uniform bit distributions.\n";
        std::cout << "This could be exploited for faster LPN solving!\n";
    } else {
        std::cout << "\nBit positions appear uniformly distributed (random-like).\n";
    }
}

// Check for linear dependencies in first few rows (cheap test)
void check_linear_dependencies(const std::vector<SparseRow>& sparse_h, int n_rows = 1000) {
    std::cout << "\n=== CHECKING FOR LINEAR DEPENDENCIES ===\n\n";
    std::cout << "Testing first " << n_rows << " rows...\n";

    // This is a simplified check - full Gaussian elimination would be needed
    // for thorough analysis, but we can look for obvious dependencies

    int suspicious_pairs = 0;
    for (int i = 0; i < std::min(n_rows, (int)sparse_h.size()); ++i) {
        for (int j = i + 1; j < std::min(n_rows, (int)sparse_h.size()); ++j) {
            // Count overlap
            std::vector<uint16_t> intersection;
            std::set_intersection(
                sparse_h[i].ones_positions.begin(), sparse_h[i].ones_positions.end(),
                sparse_h[j].ones_positions.begin(), sparse_h[j].ones_positions.end(),
                std::back_inserter(intersection)
            );

            // High overlap might indicate dependency
            if (intersection.size() > 100) {  // More than half of 192
                suspicious_pairs++;
                if (suspicious_pairs <= 5) {
                    std::cout << "Rows " << i << " and " << j << " have "
                              << intersection.size() << " bits in common\n";
                }
            }
        }
    }

    std::cout << "\nFound " << suspicious_pairs << " row pairs with >100 common bits\n";

    // Expected overlap for random sparse rows
    double expected_overlap = 192.0 * 192.0 / 8192.0;
    std::cout << "Expected overlap for random sparse rows: ~" << expected_overlap << " bits\n";
}

int main(int argc, char** argv) {
    std::string dir = (argc > 1) ? argv[1] : "bounty3_data";

    std::cout << "==============================================\n";
    std::cout << "SPARSE LPN ATTACK FRAMEWORK\n";
    std::cout << "==============================================\n\n";

    try {
        auto pk = loadPk(dir + "/pk.bin");
        auto cts = loadCts(dir + "/seed.ct");

        std::cout << "Loaded:\n";
        std::cout << "  H matrix: " << pk.H.size() << " × " << pk.H[0].nbits << "\n";
        std::cout << "  Ciphertexts: " << cts.size() << "\n";
        std::cout << "  LPN parameters: t=" << pk.prm.lpn_t << ", n=" << pk.prm.lpn_n
                  << ", τ=" << pk.prm.lpn_tau_num << "/" << pk.prm.lpn_tau_den << "\n\n";

        // Build sparse representation
        auto sparse_h = build_sparse_h(pk);

        // Analyze for patterns
        analyze_h_patterns(sparse_h);

        // Check for dependencies
        check_linear_dependencies(sparse_h);

        std::cout << "\n=== ATTACK FEASIBILITY ===\n\n";

        // Estimate complexity
        double sparse_factor = 192.0 / 8192.0;  // 2.34%
        double complexity_reduction = std::log2(1.0 / sparse_factor);

        std::cout << "Sparsity factor: " << sparse_factor << "\n";
        std::cout << "Complexity reduction: ~2^" << complexity_reduction << "\n";
        std::cout << "Estimated complexity: 2^" << (120 - complexity_reduction) << " to 2^" << (120 - complexity_reduction/2) << "\n\n";

        std::cout << "NEXT STEPS:\n";
        std::cout << "1. Implement BKW algorithm optimized for 192-weight rows\n";
        std::cout << "2. Use pattern analysis to guide secret bit guessing\n";
        std::cout << "3. Parallelize across GPUs\n";
        std::cout << "4. Alternative: Try SAT/SMT solver approach\n\n";

    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }

    return 0;
}
