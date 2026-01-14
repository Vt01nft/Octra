#include <pvac/pvac.hpp>
#include <iostream>
#include <fstream>
#include <iomanip>
#include <vector>
#include <map>

using namespace pvac;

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

void analyze_edge_patterns(const PubKey& pk, const std::vector<Cipher>& cts) {
    std::cout << "\n=== EDGE PATTERN ANALYSIS ===\n\n";

    for (size_t ct_idx = 0; ct_idx < cts.size(); ++ct_idx) {
        const auto& ct = cts[ct_idx];
        std::cout << "CT[" << ct_idx << "]:\n";

        // Analyze idx distribution
        std::map<uint16_t, int> idx_count;
        std::map<uint8_t, int> ch_count;
        std::map<uint32_t, int> layer_count;

        for (const auto& e : ct.E) {
            idx_count[e.idx]++;
            ch_count[e.ch]++;
            layer_count[e.layer_id]++;
        }

        std::cout << "  Index usage:\n";
        for (const auto& [idx, count] : idx_count) {
            if (count > 1) {
                std::cout << "    idx=" << idx << " used " << count << " times\n";
            }
        }

        std::cout << "  Sign distribution: + = " << ch_count[0] << ", - = " << ch_count[1] << "\n";
        std::cout << "  Layer distribution:\n";
        for (const auto& [lid, count] : layer_count) {
            std::cout << "    layer " << lid << ": " << count << " edges\n";
        }

        // Analyze selector bits
        std::cout << "  Selector bit statistics:\n";
        for (size_t e_idx = 0; e_idx < ct.E.size(); ++e_idx) {
            const auto& e = ct.E[e_idx];
            int popcount = e.s.popcnt();
            double density = (double)popcount / pk.prm.m_bits;

            if (e_idx < 5) {  // First 5 edges
                std::cout << "    edge[" << e_idx << "]: popcount=" << popcount
                          << " density=" << std::fixed << std::setprecision(4) << density
                          << " idx=" << e.idx << " ch=" << (int)e.ch << "\n";
            }
        }

        // Analyze weights
        std::cout << "  Weight analysis:\n";
        for (size_t e_idx = 0; e_idx < std::min(ct.E.size(), (size_t)5); ++e_idx) {
            const auto& e = ct.E[e_idx];
            std::cout << "    edge[" << e_idx << "]: w=(lo=" << std::hex << e.w.lo
                      << ", hi=" << e.w.hi << ")" << std::dec << "\n";
        }

        std::cout << "\n";
    }
}

void analyze_layer_seeds(const std::vector<Cipher>& cts) {
    std::cout << "\n=== LAYER SEED ANALYSIS ===\n\n";

    for (size_t ct_idx = 0; ct_idx < cts.size(); ++ct_idx) {
        const auto& ct = cts[ct_idx];
        std::cout << "CT[" << ct_idx << "] layers:\n";

        for (size_t l_idx = 0; l_idx < ct.L.size(); ++l_idx) {
            const auto& layer = ct.L[l_idx];

            if (layer.rule == RRule::BASE) {
                std::cout << "  Layer[" << l_idx << "] BASE:\n";
                std::cout << "    ztag:     0x" << std::hex << layer.seed.ztag << std::dec << "\n";
                std::cout << "    nonce.lo: 0x" << std::hex << layer.seed.nonce.lo << std::dec << "\n";
                std::cout << "    nonce.hi: 0x" << std::hex << layer.seed.nonce.hi << std::dec << "\n";
            } else if (layer.rule == RRule::PROD) {
                std::cout << "  Layer[" << l_idx << "] PROD: pa=" << layer.pa
                          << ", pb=" << layer.pb << "\n";
            }
        }
        std::cout << "\n";
    }
}

void analyze_special_ct0(const PubKey& pk, const std::vector<Cipher>& cts) {
    std::cout << "\n=== CT[0] SPECIAL ANALYSIS ===\n\n";

    if (cts.empty()) return;

    const auto& ct0 = cts[0];
    std::cout << "CT[0] has " << ct0.L.size() << " layers (unusual!)\n\n";

    // CT[0] likely encodes the length
    // With 2 layers, this might be a multiplication or special encoding

    std::cout << "Layer details:\n";
    for (size_t i = 0; i < ct0.L.size(); ++i) {
        const auto& L = ct0.L[i];
        std::cout << "Layer[" << i << "]: ";
        if (L.rule == RRule::BASE) {
            std::cout << "BASE (ztag=" << std::hex << L.seed.ztag << std::dec << ")\n";
        } else {
            std::cout << "PROD (pa=" << L.pa << ", pb=" << L.pb << ")\n";
        }
    }

    std::cout << "\nEdge distribution by layer:\n";
    std::map<uint32_t, std::vector<size_t>> edges_by_layer;
    for (size_t i = 0; i < ct0.E.size(); ++i) {
        edges_by_layer[ct0.E[i].layer_id].push_back(i);
    }

    for (const auto& [lid, edge_indices] : edges_by_layer) {
        std::cout << "  Layer " << lid << ": " << edge_indices.size() << " edges\n";
        std::cout << "    Indices: ";
        for (size_t i = 0; i < std::min(edge_indices.size(), (size_t)10); ++i) {
            size_t e_idx = edge_indices[i];
            std::cout << (int)ct0.E[e_idx].idx << " ";
        }
        if (edge_indices.size() > 10) std::cout << "...";
        std::cout << "\n";
    }
}

int main(int argc, char** argv) {
    std::string dir = (argc > 1) ? argv[1] : "bounty3_data";

    std::cout << "==============================================\n";
    std::cout << "BOUNTY3 DEEP PATTERN ANALYSIS\n";
    std::cout << "==============================================\n";

    try {
        auto pk = loadPk(dir + "/pk.bin");
        auto cts = loadCts(dir + "/seed.ct");

        analyze_layer_seeds(cts);
        analyze_special_ct0(pk, cts);
        analyze_edge_patterns(pk, cts);

        std::cout << "\n=== SUMMARY ===\n\n";
        std::cout << "Total ciphertexts: " << cts.size() << "\n";
        std::cout << "Public key modulus B: " << pk.prm.B << "\n";
        std::cout << "Generator powers available: " << pk.powg_B.size() << "\n";

    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }

    return 0;
}
