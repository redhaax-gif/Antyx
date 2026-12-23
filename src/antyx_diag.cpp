#include <iostream>
#include <string>
#include <string_view>

namespace antyx {

constexpr const char* kVersion = "0.1.0";
constexpr int kExitOk = 0;
constexpr int kExitUsage = 64;
constexpr int kExitProtectionsUnavailable = 69;

constexpr const char* DetectPlatformName() noexcept {
#if defined(_WIN32)
    return "Windows";
#elif defined(__linux__)
    return "Linux";
#elif defined(__APPLE__)
    return "macOS";
#else
    return "Inconnue";
#endif
}

constexpr const char* DetectArchitecture() noexcept {
#if defined(__x86_64__) || defined(_M_X64)
    return "x86_64";
#elif defined(__aarch64__) || defined(_M_ARM64)
    return "arm64";
#elif defined(__i386__) || defined(_M_IX86)
    return "x86";
#else
    return "inconnue";
#endif
}

constexpr const char* DetectCompiler() noexcept {
#if defined(_MSC_VER)
    return "MSVC";
#elif defined(__clang__)
    return "Clang";
#elif defined(__GNUC__)
    return "GCC";
#else
    return "Inconnu";
#endif
}

void PrintUsage(std::ostream& out, const char* prog) {
    out << "Antyx CLI diagnostic v" << kVersion << "\n"
        << "Usage:\n"
        << "  " << prog << " [--check]            Affiche la plateforme, les protections indisponibles et quitte (code "
        << kExitProtectionsUnavailable << ")\n"
        << "  " << prog << " --run <cible> [...]  Refus strict: n'execute aucune cible (code "
        << kExitProtectionsUnavailable << ")\n"
        << "  " << prog << " --help | -h          Affiche cette aide (code " << kExitOk << ")\n"
        << "  " << prog << " --version | -V       Affiche la version (code " << kExitOk << ")\n"
        << "\nCodes de sortie:\n"
        << "  " << kExitOk << "  : aide ou version\n"
        << "  " << kExitUsage << " : erreur d'utilisation (arguments invalides)\n"
        << "  " << kExitProtectionsUnavailable
        << " : protections d'isolation indisponibles (refus strict, aucun lancement effectue)\n";
}

void PrintDiagnosticReport(std::ostream& out) {
    out << "Antyx diagnostic v" << kVersion << "\n";
    out << "Plateforme          : " << DetectPlatformName() << "\n";
    out << "Architecture        : " << DetectArchitecture() << "\n";
    out << "Compilateur         : " << DetectCompiler() << "\n";
    out << "Politique           : refus strict (fail-closed), aucune evasion ni spoofing\n";
    out << "Protections         :\n";
#if defined(_WIN32)
    out << "  - Fork Sandboxie Windows (pilote/service) : INDISPONIBLE (import distant prevu separement)\n";
    out << "  - Isolation processus/fichiers/registre   : INDISPONIBLE\n";
#elif defined(__linux__)
    out << "  - Isolation Linux distincte (namespaces)  : INDISPONIBLE (non implementee dans ce lot)\n";
    out << "  - Filtres seccomp / Landlock              : INDISPONIBLE\n";
#else
    out << "  - Moteur d'isolation plateforme           : INDISPONIBLE (plateforme non prise en charge)\n";
#endif
    out << "Etat global         : PROTECTIONS INDISPONIBLES\n";
}

}  // namespace antyx

int main(int argc, char* argv[]) {
    const char* prog = (argc > 0 && argv[0] != nullptr) ? argv[0] : "antyx-diag";

    if (argc == 1) {
        antyx::PrintDiagnosticReport(std::cout);
        std::cerr << "REFUS STRICT (code " << antyx::kExitProtectionsUnavailable
                  << "): protections d'isolation indisponibles sur cette plateforme. "
                  << "Aucun lancement effectue.\n";
        return antyx::kExitProtectionsUnavailable;
    }

    const std::string_view arg1(argv[1]);

    if (arg1 == "--help" || arg1 == "-h") {
        antyx::PrintUsage(std::cout, prog);
        return antyx::kExitOk;
    }

    if (arg1 == "--version" || arg1 == "-V") {
        std::cout << "antyx-diag " << antyx::kVersion << "\n";
        return antyx::kExitOk;
    }

    if (arg1 == "--check") {
        if (argc > 2) {
            std::cerr << "Erreur: option --check n'accepte pas d'argument supplementaire.\n";
            return antyx::kExitUsage;
        }
        antyx::PrintDiagnosticReport(std::cout);
        std::cerr << "REFUS STRICT (code " << antyx::kExitProtectionsUnavailable
                  << "): protections d'isolation indisponibles sur cette plateforme. "
                  << "Aucun lancement effectue.\n";
        return antyx::kExitProtectionsUnavailable;
    }

    if (arg1 == "--run") {
        if (argc < 3 || std::string_view(argv[2]).empty()) {
            std::cerr << "Erreur: --run requiert une cible.\n";
            return antyx::kExitUsage;
        }
        const std::string target(argv[2]);
        antyx::PrintDiagnosticReport(std::cout);
        // Refus strict: aucune primitive de lancement de processus n'est invoquee.
        std::cerr << "REFUS STRICT (code " << antyx::kExitProtectionsUnavailable
                  << "): protections d'isolation indisponibles. Lancement refuse pour '"
                  << target << "' (aucun lancement effectue).\n";
        return antyx::kExitProtectionsUnavailable;
    }

    std::cerr << "Erreur: option inconnue '" << arg1 << "'. Utilisez --help.\n";
    return antyx::kExitUsage;
}
