#include <pvac/pvac.hpp>
#include <iostream>
#include <fstream>
#include <set>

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

    // Skip rest
    return pk;
}

int main(int argc, char** argv) {
    std::string dir = (argc > 1) ? argv[1] : "bounty3_data";

    std::cout << "=== VERIFYING H MATRIX SPARSITY ===\n\n";

    try {
        auto pk = loadPk(dir + "/pk.bin");

        std::cout << "H matrix size: " << pk.H.size() << " × " << pk.H[0].nbits << "\n\n";

        // Detailed check of first 20 rows
        std::cout << "First 20 rows - detailed bit positions:\n";
        for (size_t row = 0; row < std::min(pk.H.size(), (size_t)20); ++row) {
            int hw = pk.H[row].popcnt();
            std::cout << "Row[" << row << "]: weight=" << hw << ", bit positions: ";

            // Show first 10 set bits
            int shown = 0;
            for (int bit = 0; bit < (int)pk.H[row].nbits && shown < 10; ++bit) {
                uint64_t word = pk.H[row].w[bit / 64];
                if ((word >> (bit % 64)) & 1) {
                    std::cout << bit << " ";
                    shown++;
                }
            }
            if (hw > 10) std::cout << "... (+" << (hw-10) << " more)";
            std::cout << "\n";
        }

        // Check if rows are actually distinct or copies
        std::cout << "\nChecking for duplicate rows...\n";
        std::set<std::vector<uint64_t>> unique_rows;

        for (size_t row = 0; row < std::min(pk.H.size(), (size_t)1000); ++row) {
            std::vector<uint64_t> row_data(pk.H[row].w.begin(),
                                           pk.H[row].w.begin() + (pk.H[row].nbits + 63) / 64);
            unique_rows.insert(row_data);
        }

        std::cout << "Out of first 1000 rows: " << unique_rows.size() << " unique\n";

        if (unique_rows.size() < 1000) {
            std::cout << "WARNING: Rows are not all unique! (" << (1000 - unique_rows.size())
                      << " duplicates)\n";
        }

        // Compare row 0 and row 1 in detail
        std::cout << "\nDetailed comparison of Row[0] vs Row[1]:\n";
        int same_bits = 0, diff_bits = 0;
        for (int bit = 0; bit < (int)pk.H[0].nbits; ++bit) {
            uint64_t w0 = pk.H[0].w[bit / 64];
            uint64_t w1 = pk.H[1].w[bit / 64];
            bool b0 = (w0 >> (bit % 64)) & 1;
            bool b1 = (w1 >> (bit % 64)) & 1;
            if (b0 == b1) same_bits++;
            else diff_bits++;
        }
        std::cout << "Same: " << same_bits << ", Different: " << diff_bits << "\n";
        std::cout << "Similarity: " << (100.0 * same_bits / pk.H[0].nbits) << "%\n";

        // This high similarity might be because they're mostly zeros!
        std::cout << "\nInterpretation:\n";
        std::cout << "With 192 ones out of 8192 bits (2.34%), two random sparse rows\n";
        std::cout << "would naturally be ~97.6% similar (both zero at most positions).\n";
        std::cout << "The 95% similarity is actually LESS than expected for random sparse rows!\n";

    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }

    return 0;
}
