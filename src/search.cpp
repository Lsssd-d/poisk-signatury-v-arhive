#include "search.hpp"
#include <algorithm>
#include <fstream>
#include <functional>
#include <stdexcept>

std::vector<std::uint64_t> findAll(const Bytes& data, const std::string& sig) {
    std::vector<std::uint64_t> result;
    if (sig.empty() || data.size() < sig.size()) return result;

    std::boyer_moore_horspool_searcher searcher(sig.begin(), sig.end());
    auto it = data.begin();

    while ((it = std::search(it, data.end(), searcher)) != data.end()) {
        result.push_back(static_cast<std::uint64_t>(it - data.begin()));
        ++it;
    }
    return result;
}

std::vector<std::uint64_t> findInFile(const std::filesystem::path& file,
                                      const std::string& sig,
                                      std::size_t blockSize) {
    std::vector<std::uint64_t> result;
    if (sig.empty() || blockSize == 0) return result;

    std::ifstream in(file, std::ios::binary);
    if (!in) {
        throw std::runtime_error("Cannot open file: " + file.string());
    }

    const std::size_t overlap = sig.size() - 1;
    Bytes buf;
    Bytes chunk(blockSize);
    std::uint64_t bufStart = 0;

    while (true) {
        in.read(reinterpret_cast<char*>(chunk.data()),
                static_cast<std::streamsize>(blockSize));
        const auto bytesRead = static_cast<std::size_t>(in.gcount());
        if (bytesRead == 0) break;

        buf.insert(buf.end(), chunk.begin(), chunk.begin() + bytesRead);

        for (std::uint64_t pos : findAll(buf, sig)) {
            std::uint64_t globalPos = bufStart + pos;
            if (result.empty() || globalPos > result.back()) {
                result.push_back(globalPos);
            }
        }

        if (buf.size() > overlap) {
            std::size_t toErase = buf.size() - overlap;
            buf.erase(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(toErase));
            bufStart += toErase;
        }
    }

    return result;
}
