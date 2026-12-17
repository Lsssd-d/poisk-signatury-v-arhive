#include "scanner.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

#ifdef _WIN32
#include <windows.h>
#endif

namespace fs = std::filesystem;

namespace {

    void printUsage() {
        std::cout
                << "Usage: sigscan <path> [--sig STRING] [--depth N] [--report file.csv]\n\n"
                << "Options:\n"
                << "  <path>            Regular file, directory, or ZIP archive\n"
                << "  --sig STRING      Signature to search for (default: TMP{VIRUS})\n"
                << "  --depth N         Maximum archive nesting depth (default: 3)\n"
                << "  --report file.csv Save report to CSV file (path;offsets)\n"
                << "  -h, --help        Show this help message\n";
    }

    bool writeCsvReport(const fs::path& reportPath, const std::vector<ScanMatch>& matches) {
        std::ofstream out(reportPath);
        if (!out) {
            std::cerr << "Error: cannot open report file: " << reportPath.generic_string() << '\n';
            return false;
        }

        out << "path;offsets\n";
        for (const auto& match : matches) {
            out << match.path << ';';
            for (std::size_t i = 0; i < match.offsets.size(); ++i) {
                if (i > 0) out << ' ';
                out << match.offsets[i];
            }
            out << '\n';
        }
        return true;
    }

} // namespace

int main(int argc, char* argv[]) {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
#endif

    std::string targetPath;
    std::string signature = "TMP{VIRUS}";
    int maxDepth = 3;
    std::string reportFile;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            printUsage();
            return 0;
        } else if (arg == "--sig") {
            if (i + 1 >= argc) {
                std::cerr << "Error: --sig requires a value\n";
                return 2;
            }
            signature = argv[++i];
        } else if (arg == "--depth") {
            if (i + 1 >= argc) {
                std::cerr << "Error: --depth requires a number\n";
                return 2;
            }
            try {
                maxDepth = std::stoi(argv[++i]);
                if (maxDepth < 1) {
                    std::cerr << "Error: --depth must be >= 1\n";
                    return 2;
                }
            } catch (const std::exception&) {
                std::cerr << "Error: invalid value for --depth\n";
                return 2;
            }
        } else if (arg == "--report") {
            if (i + 1 >= argc) {
                std::cerr << "Error: --report requires a file path\n";
                return 2;
            }
            reportFile = argv[++i];
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "Error: unknown option " << arg << '\n';
            return 2;
        } else {
            if (!targetPath.empty()) {
                std::cerr << "Error: multiple paths provided\n";
                return 2;
            }
            targetPath = arg;
        }
    }

    if (targetPath.empty()) {
        printUsage();
        return 2;
    }


    if (signature.empty()) {
        std::cerr << "Error: signature must not be empty\n";
        return 2;
    }

    fs::path root(targetPath);
    std::error_code ec;
    if (!fs::exists(root, ec) || ec) {
        std::cerr << "Error: path not found: " << targetPath << '\n';
        return 2;
    }

    auto startTime = std::chrono::steady_clock::now();
    Scanner scanner(signature, maxDepth);
    ScanResult result = scanner.scanPath(root);
    auto endTime = std::chrono::steady_clock::now();

    auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            endTime - startTime).count();

    for (const auto& match : result.matches) {
        std::cout << match.path << " (" << match.offsets.size() << "): ";
        for (std::size_t i = 0; i < match.offsets.size(); ++i) {
            std::cout << (i ? ", " : "") << match.offsets[i];
        }
        std::cout << '\n';
    }

    std::cout << "\nSummary:\n"
              << "  Checked files:     " << result.filesChecked << '\n'
              << "  Infected files:    " << result.matches.size() << '\n'
              << "  Total occurrences: " << result.totalOccurrences << '\n'
              << "  Errors:            " << result.errors << '\n'
              << "  Elapsed time:      " << elapsedMs << " ms\n";

    if (!reportFile.empty()) {
        if (!writeCsvReport(reportFile, result.matches)) {
            return 2;
        }
    }

    if (result.rootArchiveFailed) {
        return 2;
    }
    if (!result.matches.empty()) {
        return 1;
    }
    if (result.errors > 0) {
        return 2;
    }
    return 0;
}
