#include <pvac/pvac.hpp>
#include <iostream>
#include <fstream>
#include <iomanip>
#include <filesystem>

using namespace pvac;
namespace fs = std::filesystem;

namespace Magic {
    constexpr uint32_t CT  = 0x66699666;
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

namespace ser {
    using namespace io;

    Layer getLayer(std::istream& i) {
        Layer L{};
        L.rule = (RRule)i.get();
        if (L.rule == RRule::BASE) {
            L.seed.ztag = get64(i);
            L.seed.nonce.lo = get64(i);
            L.seed.nonce.hi = get64(i);
        } else if (L.rule == RRule::PROD) {
            L.pa = get32(i);
            L.pb = get32(i);
        }
        return L;
    }

    Edge getEdge(std::istream& i) {
        Edge e{};
        e.layer_id = get32(i);
        i.read(reinterpret_cast<char*>(&e.idx), 2);
        e.ch = i.get();
        i.get();
        e.w = getFp(i);
        e.s = getBv(i);
        return e;
    }

    Cipher getCipher(std::istream& i) {
        Cipher C;
        auto nL = get32(i), nE = get32(i);
        C.L.resize(nL);
        C.E.resize(nE);
        for (auto& L : C.L) L = getLayer(i);
        for (auto& e : C.E) e = getEdge(i);
        return C;
    }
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

void print_separator() {
    std::cout << std::string(70, '=') << "\n";
}

void analyze_params(const Params& prm) {
    print_separator();
    std::cout << "CRYPTOGRAPHIC PARAMETERS ANALYSIS\n";
    print_separator();

    std::cout << "\n[LPN Configuration]\n";
    std::cout << "  m_bits:            " << prm.m_bits << " (message dimension)\n";
    std::cout << "  B:                 " << prm.B << " (modulus)\n";
    std::cout << "  lpn_t:             " << prm.lpn_t << " (LPN parameter t)\n";
    std::cout << "  lpn_n:             " << prm.lpn_n << " (LPN parameter n)\n";
    std::cout << "  lpn_tau:           " << prm.lpn_tau_num << "/" << prm.lpn_tau_den
              << " = " << (double)prm.lpn_tau_num/prm.lpn_tau_den << " (noise rate)\n";

    std::cout << "\n[Security Parameters]\n";
    std::cout << "  noise_entropy:     " << prm.noise_entropy_bits << " bits\n";
    std::cout << "  depth_slope:       " << prm.depth_slope_bits << " bits\n";

    std::cout << "\n[Performance Settings]\n";
    std::cout << "  tuple2_fraction:   " << prm.tuple2_fraction << "\n";
    std::cout << "  edge_budget:       " << prm.edge_budget << "\n";

    // Security analysis
    std::cout << "\n[Security Estimation]\n";
    double expected_noise = prm.lpn_t * ((double)prm.lpn_tau_num / prm.lpn_tau_den);
    std::cout << "  Expected noise:    ~" << (int)expected_noise << " bits\n";
    std::cout << "  LPN hardness:      Based on t=" << prm.lpn_t << ", n=" << prm.lpn_n
              << ", tau=" << (double)prm.lpn_tau_num/prm.lpn_tau_den << "\n";
}

void analyze_ciphertexts(const std::vector<Cipher>& cts) {
    print_separator();
    std::cout << "CIPHERTEXT STRUCTURE ANALYSIS\n";
    print_separator();

    std::cout << "\nTotal ciphertexts: " << cts.size() << "\n\n";

    int total_layers = 0;
    int total_edges = 0;
    int base_layers = 0;
    int prod_layers = 0;

    for (size_t i = 0; i < cts.size(); ++i) {
        const auto& ct = cts[i];
        std::cout << "CT[" << i << "]:\n";
        std::cout << "  Layers: " << ct.L.size() << "\n";
        std::cout << "  Edges:  " << ct.E.size() << "\n";

        // Analyze layers
        for (size_t j = 0; j < std::min(ct.L.size(), (size_t)3); ++j) {
            std::cout << "    Layer[" << j << "]: ";
            if (ct.L[j].rule == RRule::BASE) {
                std::cout << "BASE (ztag=" << std::hex << ct.L[j].seed.ztag << std::dec << ")\n";
                base_layers++;
            } else if (ct.L[j].rule == RRule::PROD) {
                std::cout << "PROD (pa=" << ct.L[j].pa << ", pb=" << ct.L[j].pb << ")\n";
                prod_layers++;
            }
        }

        // Analyze edges
        if (ct.E.size() > 0) {
            std::cout << "    First edge: layer_id=" << ct.E[0].layer_id
                      << ", idx=" << ct.E[0].idx << ", ch=" << (int)ct.E[0].ch << "\n";
        }

        total_layers += ct.L.size();
        total_edges += ct.E.size();
        std::cout << "\n";
    }

    std::cout << "Summary:\n";
    std::cout << "  Total layers: " << total_layers << " (BASE: " << base_layers
              << ", PROD: " << prod_layers << ")\n";
    std::cout << "  Total edges:  " << total_edges << "\n";
    std::cout << "  Avg edges/CT: " << (total_edges / (double)cts.size()) << "\n";
}

void analyze_pubkey(const PubKey& pk) {
    print_separator();
    std::cout << "PUBLIC KEY ANALYSIS\n";
    print_separator();

    std::cout << "\n[Key Metadata]\n";
    std::cout << "  Canon tag:         0x" << std::hex << pk.canon_tag << std::dec << "\n";
    std::cout << "  H_digest:          ";
    for (int i = 0; i < 8; ++i)
        std::cout << std::hex << std::setw(2) << std::setfill('0')
                  << (int)pk.H_digest[i];
    std::cout << "..." << std::dec << "\n";

    std::cout << "\n[Matrix Dimensions]\n";
    std::cout << "  H vectors:         " << pk.H.size() << "\n";
    if (!pk.H.empty())
        std::cout << "  H[0] bits:         " << pk.H[0].nbits << "\n";

    std::cout << "\n[Permutation Data]\n";
    std::cout << "  ubk.perm size:     " << pk.ubk.perm.size() << "\n";
    std::cout << "  ubk.inv size:      " << pk.ubk.inv.size() << "\n";

    std::cout << "\n[Field Elements]\n";
    std::cout << "  omega_B:           (lo=" << pk.omega_B.lo << ", hi=" << pk.omega_B.hi << ")\n";
    std::cout << "  powg_B elements:   " << pk.powg_B.size() << "\n";

    // File sizes
    std::cout << "\n[Storage Info]\n";
    std::cout << "  Estimated size:    ~" << (pk.H.size() * pk.H[0].nbits / 8 / 1024 / 1024)
              << " MB (H matrix)\n";
}

int main(int argc, char** argv) {
    std::string dir = (argc > 1) ? argv[1] : "bounty3_data";

    std::cout << "\n";
    print_separator();
    std::cout << "BOUNTY3 CRYPTOGRAPHIC CHALLENGE ANALYZER\n";
    print_separator();
    std::cout << "\nDirectory: " << dir << "\n\n";

    if (!fs::exists(dir)) {
        std::cerr << "Error: Directory not found\n";
        return 1;
    }

    try {
        // Load and analyze public key
        auto pk = loadPk(dir + "/pk.bin");
        analyze_params(pk.prm);
        analyze_pubkey(pk);

        // Load and analyze ciphertexts
        auto cts = loadCts(dir + "/seed.ct");
        analyze_ciphertexts(cts);

        print_separator();
        std::cout << "CHALLENGE NOTES\n";
        print_separator();
        std::cout << "\nThis is an LPN-based homomorphic encryption challenge.\n";
        std::cout << "To decrypt, you need to either:\n";
        std::cout << "  1. Recover the secret key (sk.bin) - NOT PROVIDED\n";
        std::cout << "  2. Break the LPN problem\n";
        std::cout << "  3. Find vulnerabilities in the implementation\n\n";

        std::cout << "The ciphertext contains:\n";
        std::cout << "  - A 12-word mnemonic phrase\n";
        std::cout << "  - A numeric value for transaction message\n\n";

        std::cout << "Expected plaintext length: ~15 bytes per CT (after first CT)\n";
        std::cout << "First CT encodes the length of the message\n\n";

        print_separator();

    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }

    return 0;
}
