#pragma once
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

using Bytes = std::vector<unsigned char>;

// Возвращает смещения всех вхождений sig в data
std::vector<std::uint64_t> findAll(const Bytes& data, const std::string& sig);

// Поиск всех вхождений sig в файле с чтением блоками и перекрытием
std::vector<std::uint64_t> findInFile(const std::filesystem::path& file,
                                      const std::string& sig,
                                      std::size_t blockSize = 64 * 1024);

