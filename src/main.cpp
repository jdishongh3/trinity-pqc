#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>

#include "trinity/chaos.hpp"

static void usage() {
    std::cout << "trinity-pqc v" << trinity::chaos::kVersion
              << " — 100% Pure C++20 Zero-Dep NIST Post-Quantum Trinity (FIPS 202/203/204/205)\n\n"
              << "Commands:\n"
              << "  chaos [--report <path>]  Run 16-attack PQ Trinity, PKI, PQ-TLS 1.3 & Dudect suite\n"
              << "  bench                    Run high-precision FIPS 203/204/205 & PQ-TLS 1.3 benchmarks\n"
              << "  openssl-interop          Run live 4-way bilateral OpenSSL 3.5+/3.6+ oracle proofs\n"
              << "  mint-pki [--out <dir>]   Mint live SLH-DSA-128f Root CA + ML-DSA-65 Leaf PEM certs\n"
              << "  dudect                   Run hardware rdtscp Dudect constant-time Welch t-tests\n"
              << "  version                  Print build version\n";
}

int main(int argc, char** argv) {
    if (argc < 2) {
        usage();
        return 0;
    }
    std::string cmd = argv[1];

    if (cmd == "version") {
        std::cout << "trinity-pqc " << trinity::chaos::kVersion
                  << " (C++20 zero-dependency FIPS 202/203/204/205 + PQ-X.509 + PQ-TLS 1.3)\n";
        return 0;
    }

    if (cmd == "openssl-interop") {
        auto rep = trinity::chaos::run_openssl_interop();
        std::cout << "OpenSSL PQC Supported: " << (rep.supported ? "true" : "false") << "\n"
                  << "Summary: " << rep.summary << "\n";
        if (rep.supported && !(rep.mlkem_ok && rep.mldsa_ok && rep.slhdsa_ok && rep.x509_ok)) {
            return 1;
        }
        return 0;
    }

    if (cmd == "dudect") {
        auto r1 = trinity::dudect::audit_mlkem768_fo_constant_time(2000);
        auto r2 = trinity::dudect::audit_x25519_constant_time(1500);
        for (const auto& r : {r1, r2}) {
            std::cout << "[" << (r.passed ? "PASS" : "FAIL") << "] " << r.target
                      << " | Welch |t|=" << std::fixed << std::setprecision(2) << r.welch_t
                      << " (n=" << r.samples_per_class << "/class, c0=" << std::setprecision(0)
                      << r.mean_class0 << " cyc, c1=" << r.mean_class1 << " cyc)\n";
        }
        return (r1.passed && r2.passed) ? 0 : 1;
    }

    if (cmd == "mint-pki") {
        std::string out_dir = ".";
        for (int i = 2; i + 1 < argc; ++i) {
            if (std::string(argv[i]) == "--out") out_dir = argv[i + 1];
        }
        std::filesystem::create_directories(out_dir);
        auto pki = trinity::pqtls::create_pq_pki();
        auto root_pem = trinity::encode_pem("CERTIFICATE", pki.root_cert_der);
        auto srv_pem  = trinity::encode_pem("CERTIFICATE", pki.server_cert_der);
        std::ofstream(out_dir + "/trinity_root_slhdsa128f.pem") << root_pem;
        std::ofstream(out_dir + "/trinity_leaf_mldsa65.pem") << srv_pem;
        std::cout << "Minted Post-Quantum X.509v3 PKI Chain:\n"
                  << "  Root CA (SLH-DSA-SHAKE-128f): " << out_dir << "/trinity_root_slhdsa128f.pem ("
                  << pki.root_cert_der.size() << " B DER)\n"
                  << "  Leaf Cert (ML-DSA-65):        " << out_dir << "/trinity_leaf_mldsa65.pem ("
                  << pki.server_cert_der.size() << " B DER)\n"
                  << "Verify with OpenSSL 3.5+: openssl verify -CAfile " << out_dir
                  << "/trinity_root_slhdsa128f.pem " << out_dir << "/trinity_leaf_mldsa65.pem\n";
        return 0;
    }

    if (cmd == "bench") {
        auto rows = trinity::chaos::run_benchmarks();
        std::cout << "=== trinity-pqc NIST Post-Quantum Trinity & PQ-TLS 1.3 Benchmarks ===\n";
        for (const auto& b : rows) {
            std::cout << "  " << std::left << std::setw(34) << b.op
                      << " | " << std::right << std::setw(9) << std::fixed << std::setprecision(1) << b.ops_sec << " ops/s"
                      << " | " << std::setw(9) << std::setprecision(1) << b.avg_us << " us/op"
                      << " (" << b.iters << " iters)\n";
        }
        return 0;
    }

    if (cmd == "chaos") {
        std::string report_path;
        for (int i = 2; i + 1 < argc; ++i) {
            if (std::string(argv[i]) == "--report") report_path = argv[i + 1];
        }
        auto sum = trinity::chaos::run_chaos_suite();
        std::cout << "=== trinity-pqc 16-Attack Post-Quantum Trinity, PKI & PQ-TLS 1.3 Suite ===\n";
        for (const auto& c : sum.cases) {
            std::cout << "  [" << (c.passed ? "VERIFIED" : "FAILED  ") << "] " << c.id << " "
                      << std::left << std::setw(50) << c.name << " | " << c.detail
                      << " | sha3=" << c.proof_hex << "\n";
        }
        std::cout << "Summary: " << sum.passed_count << "/" << sum.cases.size()
                  << " VERIFIED | OpenSSL: " << sum.openssl.summary
                  << " | AuditSeal=" << sum.aggregate_hex << "\n";
        if (!report_path.empty()) {
            std::filesystem::path rp(report_path);
            if (rp.has_parent_path()) std::filesystem::create_directories(rp.parent_path());
            std::ofstream f(rp, std::ios::binary);
            f << trinity::chaos::render_html_report(sum);
            std::cout << "HTML/SVG executive report written to: " << report_path << "\n";
        }
        return (sum.passed_count == sum.cases.size()) ? 0 : 1;
    }

    usage();
    return 1;
}
