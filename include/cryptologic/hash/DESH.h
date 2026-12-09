#ifndef DESH_H
#define DESH_H
#include "cryptologic/hash/hash.h"
#include <string_view>
#include <filesystem>
#include <cstdint>
#include <vector>

class DESH : public hash{
private:
	uint64_t total_len;
	std::size_t key_len;

	void do_hash(std::vector<uint8_t> input, std::vector<uint8_t>& output, bool eof) override;
public:
	DESH(const crypto::crypto_logic cLog, const block key);

	void do_hash(std::string_view str, std::vector<uint8_t>& output) override;
	void do_hash(std::filesystem::path p, std::vector<uint8_t>& output) override;
};

#endif
