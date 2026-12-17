#pragma once
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

struct ScanMatch {
    std::string path;
    std::vector<std::uint64_t> offsets;
};

struct ScanResult {
    std::vector<ScanMatch> matches;
    std::uint64_t filesChecked = 0;
    std::uint64_t totalOccurrences = 0;
    std::uint64_t errors = 0;
    bool rootArchiveFailed = false;
};

class Scanner {
public:
    explicit Scanner(std::string signature = "TMP{VIRUS}",
                     int maxDepth = 3,
                     std::uint64_t maxEntrySize = 256ULL * 1024 * 1024);

    ScanResult scanPath(const std::filesystem::path& root);

private:
    std::string sig_;
    int maxDepth_;
    std::uint64_t maxEntrySize_;
    ScanResult result_;

    void scanFile(const std::filesystem::path& filePath,
                  const std::string& displayPath,
                  bool isDirectRoot);
    void scanZipFile(const std::filesystem::path& archivePath,
                     const std::string& displayPath,
                     int depth,
                     bool isDirectRoot);
    void scanZipMemory(const void* ptr,
                       std::size_t size,
                       const std::string& displayPath,
                       int depth);

    static bool isZipSignature(const void* ptr, std::size_t size);
    static bool isZipFileOnDisk(const std::filesystem::path& filePath, bool& readError);
};
