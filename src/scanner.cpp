#include "scanner.hpp"
#include "search.hpp"

#include <fstream>
#include <iostream>
#include <miniz.h>
#include <utility>

namespace fs = std::filesystem;

Scanner::Scanner(std::string signature, int maxDepth, std::uint64_t maxEntrySize)
        : sig_(std::move(signature)), maxDepth_(maxDepth), maxEntrySize_(maxEntrySize) {}

bool Scanner::isZipSignature(const void* ptr, std::size_t size) {
    if (!ptr || size < 4) return false;
    const auto* b = static_cast<const unsigned char*>(ptr);
    return b[0] == 'P' && b[1] == 'K' && b[2] == 0x03 && b[3] == 0x04;
}

bool Scanner::isZipFileOnDisk(const fs::path& filePath, bool& readError) {
    readError = false;
    std::ifstream in(filePath, std::ios::binary);
    if (!in) {
        readError = true;
        return false;
    }
    unsigned char header[4]{};
    in.read(reinterpret_cast<char*>(header), 4);
    if (in.bad()) {
        readError = true;
        return false;
    }
    return in.gcount() == 4 && isZipSignature(header, 4);
}

ScanResult Scanner::scanPath(const fs::path& root) {
    result_ = ScanResult{};
    std::error_code ec;

    if (fs::is_regular_file(root, ec)) {
        scanFile(root, root.filename().generic_string(), true);
        return result_;
    }

    fs::recursive_directory_iterator it(
            root, fs::directory_options::skip_permission_denied, ec);
    if (ec) {
        std::cerr << "Error accessing directory " << root.generic_string()
                  << ": " << ec.message() << '\n';
        ++result_.errors;
        return result_;
    }

    for (fs::recursive_directory_iterator end; it != end; it.increment(ec)) {
        if (ec) {
            std::cerr << "Directory traversal error: " << ec.message() << '\n';
            ++result_.errors;
            ec.clear();
            continue;
        }

        if (!it->is_regular_file(ec)) {
            if (ec) {
                ++result_.errors;
                ec.clear();
            }
            continue;
        }

        fs::path rel = fs::relative(it->path(), root, ec);
        std::string displayPath = ec ? it->path().generic_string() : rel.generic_string();

        scanFile(it->path(), displayPath, false);
    }

    return result_;
}

void Scanner::scanFile(const fs::path& filePath,
                       const std::string& displayPath,
                       bool isDirectRoot) {
    try {
        bool readError = false;
        bool isZip = isZipFileOnDisk(filePath, readError);
        if (readError) {
            std::cerr << "Error opening file: " << displayPath << '\n';
            ++result_.errors;
            return;
        }

        if (isZip) {
            scanZipFile(filePath, displayPath, 1, isDirectRoot);
        } else {
            ++result_.filesChecked;
            auto offsets = findInFile(filePath, sig_);
            if (!offsets.empty()) {
                result_.totalOccurrences += offsets.size();
                result_.matches.push_back({displayPath, std::move(offsets)});
            }
        }
    } catch (const std::exception& e) {
        std::cerr << "Error scanning " << displayPath << ": " << e.what() << '\n';
        ++result_.errors;
    }
}

void Scanner::scanZipFile(const fs::path& archivePath,
                          const std::string& displayPath,
                          int depth,
                          bool isDirectRoot) {
    if (depth > maxDepth_) {
        std::cerr << "Max recursion depth exceeded: " << displayPath << '\n';
        return;
    }

    mz_zip_archive zip{};
    if (!mz_zip_reader_init_file(&zip, archivePath.string().c_str(), 0)) {
        std::cerr << "Cannot open archive " << displayPath << ": "
                  << mz_zip_get_error_string(mz_zip_get_last_error(&zip)) << '\n';
        ++result_.errors;
        if (isDirectRoot) {
            result_.rootArchiveFailed = true;
        }
        return;
    }

    mz_uint n = mz_zip_reader_get_num_files(&zip);
    for (mz_uint i = 0; i < n; ++i) {
        mz_zip_archive_file_stat st{};
        if (!mz_zip_reader_file_stat(&zip, i, &st)) {
            std::cerr << "Error reading entry stat [" << i << "] in " << displayPath << '\n';
            ++result_.errors;
            continue;
        }
        if (st.m_is_directory) continue;

        std::string entryPath = displayPath + "!" + st.m_filename;

        if (st.m_uncomp_size > maxEntrySize_) {
            std::cerr << "Entry exceeds size limit (" << st.m_uncomp_size << " bytes): "
                      << entryPath << '\n';
            ++result_.errors;
            continue;
        }

        if (st.m_uncomp_size == 0) {
            ++result_.filesChecked;
            continue;
        }

        std::size_t size = 0;
        void* ptr = mz_zip_reader_extract_to_heap(&zip, i, &size, 0);
        if (!ptr) {
            std::cerr << "Extract error in " << entryPath << ": "
                      << mz_zip_get_error_string(mz_zip_get_last_error(&zip)) << '\n';
            ++result_.errors;
            continue;
        }

        const auto* begin = static_cast<const unsigned char*>(ptr);
        Bytes data(begin, begin + size);
        mz_free(ptr);

        if (isZipSignature(data.data(), data.size())) {
            scanZipMemory(data.data(), data.size(), entryPath, depth + 1);
        } else {
            ++result_.filesChecked;
            auto offsets = findAll(data, sig_);
            if (!offsets.empty()) {
                result_.totalOccurrences += offsets.size();
                result_.matches.push_back({entryPath, std::move(offsets)});
            }
        }
    }

    mz_zip_reader_end(&zip);
}

void Scanner::scanZipMemory(const void* ptr,
                            std::size_t size,
                            const std::string& displayPath,
                            int depth) {
    if (depth > maxDepth_) {
        std::cerr << "Max recursion depth exceeded: " << displayPath << '\n';
        return;
    }

    mz_zip_archive zip{};
    if (!mz_zip_reader_init_mem(&zip, ptr, size, 0)) {
        std::cerr << "Cannot open nested archive " << displayPath << ": "
                  << mz_zip_get_error_string(mz_zip_get_last_error(&zip)) << '\n';
        ++result_.errors;
        return;
    }

    mz_uint n = mz_zip_reader_get_num_files(&zip);
    for (mz_uint i = 0; i < n; ++i) {
        mz_zip_archive_file_stat st{};
        if (!mz_zip_reader_file_stat(&zip, i, &st)) {
            std::cerr << "Error reading entry stat [" << i << "] in " << displayPath << '\n';
            ++result_.errors;
            continue;
        }
        if (st.m_is_directory) continue;

        std::string entryPath = displayPath + "!" + st.m_filename;

        if (st.m_uncomp_size > maxEntrySize_) {
            std::cerr << "Entry exceeds size limit (" << st.m_uncomp_size << " bytes): "
                      << entryPath << '\n';
            ++result_.errors;
            continue;
        }

        if (st.m_uncomp_size == 0) {
            ++result_.filesChecked;
            continue;
        }

        std::size_t uncompSize = 0;
        void* entryPtr = mz_zip_reader_extract_to_heap(&zip, i, &uncompSize, 0);
        if (!entryPtr) {
            std::cerr << "Extract error in " << entryPath << ": "
                      << mz_zip_get_error_string(mz_zip_get_last_error(&zip)) << '\n';
            ++result_.errors;
            continue;
        }

        const auto* begin = static_cast<const unsigned char*>(entryPtr);
        Bytes data(begin, begin + uncompSize);
        mz_free(entryPtr);

        if (isZipSignature(data.data(), data.size())) {
            scanZipMemory(data.data(), data.size(), entryPath, depth + 1);
        } else {
            ++result_.filesChecked;
            auto offsets = findAll(data, sig_);
            if (!offsets.empty()) {
                result_.totalOccurrences += offsets.size();
                result_.matches.push_back({entryPath, std::move(offsets)});
            }
        }
    }

    mz_zip_reader_end(&zip);
}
