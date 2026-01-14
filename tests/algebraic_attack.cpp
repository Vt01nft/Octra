#include <pvac/pvac.hpp>
#include <iostream>
#include <fstream>
#include <vector>
#include <map>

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
    pk.ubk.perm.resize(io::get32(i));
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

void analyze_edge_equations(const PubKey& pk, const std::vector<Cipher>& cts) {
    std::cout << "\n=== ALGEBRAIC STRUCTURE ANALYSIS ===\n\n";

    std::cout << "Decryption formula for CT[i]:\n";
    std::cout << "  plaintext = Σ sign(e.ch) × e.w × g^(e.idx) × R_layer^(-1)\n\n";

    std::cout << "Problem: R_layer depends on secret key via PRF\n";
    std::cout << "  R = prf_R(pk, sk, layer.seed)\n";
    std::cout << "  where sk = {prf_k[4], lpn_s_bits}\n\n";

    // Analyze CT[0] special structure
    std::cout << "CT[0] SPECIAL CASE (2 layers):\n";
    const auto& ct0 = cts[0];
    std::cout << "  Layer 0: " << ct0.L[0].seed.ztag << " (hex), "
              << ct0.E.size() << " total edges\n";
    std::cout << "  Layer 1: " << ct0.L[1].seed.ztag << " (hex)\n\n";

    // Count edges per layer
    std::map<uint32_t, int> edges_per_layer;
    for (const auto& e : ct0.E) {
        edges_per_layer[e.layer_id]++;
    }

    std::cout << "Edge distribution:\n";
    for (const auto& [lid, count] : edges_per_layer) {
        std::cout << "  Layer " << lid << ": " << count << " edges\n";
    }

    std::cout << "\nHypothesis: CT[0] = value_from_layer0/R0 + value_from_layer1/R1\n";
    std::cout << "If we knew CT[0] ≈ message_length (100-150), could we constrain R0, R1?\n\n";

    // Analyze ratios
    std::cout << "=== EDGE WEIGHT ANALYSIS ===\n\n";

    for (size_t ct_idx = 0; ct_idx < std::min(cts.size(), (size_t)3); ++ct_idx) {
        const auto& ct = cts[ct_idx];
        std::cout << "CT[" << ct_idx << "]:\n";

        // Group edges by (layer_id, idx)
        std::map<std::pair<uint32_t, uint16_t>, std::vector<size_t>> edge_groups;
        for (size_t i = 0; i < ct.E.size(); ++i) {
            edge_groups[{ct.E[i].layer_id, ct.E[i].idx}].push_back(i);
        }

        int num_duplicate_idx = 0;
        for (const auto& [key, indices] : edge_groups) {
            if (indices.size() > 1) {
                num_duplicate_idx++;
                if (num_duplicate_idx <= 3) {
                    std::cout << "  (layer=" << key.first << ", idx=" << key.second
                              << ") used " << indices.size() << " times:\n";
                    for (size_t idx : indices) {
                        const auto& e = ct.E[idx];
                        std::cout << "    ch=" << (int)e.ch
                                  << " w=" << std::hex << e.w.lo << std::dec << "\n";
                    }
                }
            }
        }

        if (num_duplicate_idx > 0) {
            std::cout << "  Total duplicate (layer, idx) pairs: " << num_duplicate_idx << "\n";
            std::cout << "  ⚠️  Same generator power used multiple times!\n";
            std::cout << "  This creates linear dependencies!\n\n";
        } else {
            std::cout << "  All (layer, idx) pairs are unique\n\n";
        }
    }

    // Check if we can create ratios that eliminate R
    std::cout << "=== SEARCHING FOR R-INDEPENDENT RELATIONS ===\n\n";

    std::cout << "For edges e1, e2 from same layer with same idx:\n";
    std::cout << "  contribution_1 = sign_1 × w_1 × g^idx × R^(-1)\n";
    std::cout << "  contribution_2 = sign_2 × w_2 × g^idx × R^(-1)\n";
    std::cout << "  ratio = (sign_1 × w_1) / (sign_2 × w_2)\n";
    std::cout << "  This ratio is independent of R!\n\n";

    std::cout << "However, we don't know the individual contributions, only the sum.\n";
    std::cout << "Dead end for this approach.\n\n";
}

void known_plaintext_attack(const PubKey& pk, const std::vector<Cipher>& cts) {
    std::cout << "\n=== KNOWN PLAINTEXT STRUCTURE ATTACK ===\n\n";

    std::cout << "We know the plaintext format:\n";
    std::cout << "  \"mnemonic: word1 word2 ... word12, number: NNNNNN\"\n\n";

    std::cout << "CT[0] should decrypt to message length:\n";
    std::cout << "  Estimated: 100-150 bytes\n\n";

    std::cout << "CT[1-8] encode the actual message:\n";
    std::cout << "  15 bytes per CT = 120 bytes total\n";
    std::cout << "  Sufficient for the message\n\n";

    std::cout << "Constraints we have:\n";
    std::cout << "1. CT[0] ∈ [100, 150] (small range!)\n";
    std::cout << "2. CT[1-8] decode to mostly printable ASCII\n";
    std::cout << "3. BIP39 wordlist (2048 words)\n";
    std::cout << "4. Specific format with known substrings\n\n";

    std::cout << "IDEA: Brute force small space\n";
    std::cout << "  If we could guess R values, we could verify against constraints\n";
    std::cout << "  But R is in large field (337-bit), infeasible to brute force\n\n";

    std::cout << "IDEA: SAT/SMT encoding\n";
    std::cout << "  Encode all constraints as Boolean/bitvector formulas\n";
    std::cout << "  Let solver find satisfying assignment\n";
    std::cout << "  Variables: prf_k (256 bits) + lpn_s (4096 bits) = 4352 bits\n";
    std::cout << "  This might be tractable!\n\n";
}

int main(int argc, char** argv) {
    std::string dir = (argc > 1) ? argv[1] : "bounty3_data";

    std::cout << "==============================================\n";
    std::cout << "ALGEBRAIC & KNOWN-PLAINTEXT ATTACK ANALYSIS\n";
    std::cout << "==============================================\n";

    try {
        auto pk = loadPk(dir + "/pk.bin");
        auto cts = loadCts(dir + "/seed.ct");

        analyze_edge_equations(pk, cts);
        known_plaintext_attack(pk, cts);

        std::cout << "\n=== CONCLUSIONS ===\n\n";

        std::cout << "Direct algebraic attacks appear blocked:\n";
        std::cout << "  - No way to eliminate R without knowing secret key\n";
        std::cout << "  - Edge duplicates exist but don't help\n";
        std::cout << "  - Linear dependencies require solving LPN anyway\n\n";

        std::cout << "Most promising approaches:\n";
        std::cout << "  1. SAT/SMT solver (encode everything as constraints)\n";
        std::cout << "  2. Sparse LPN solver (exploit 2.34% density)\n";
        std::cout << "  3. Hybrid: Use known plaintext to prune search space\n\n";

        std::cout << "Implementing SAT/SMT approach next...\n";

    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }

    return 0;
}
