#ifndef HASH_H
#define HASH_H
#include "cryptologic/crypto.h"
#include <vector>
#include <cstdint>
#include <string_view>
#include <filesystem>

class hash{
private:
	crypto* crypto_ptr;
	std::size_t block_bit;
	block IV;
public:
	//key input must vec.data()
	hash(const crypto::crypto_logic, const block);
	virtual ~hash();

	virtual void do_hash(std::vector<uint8_t>, std::vector<uint8_t>&, bool) = 0;
	virtual void do_hash(std::string_view, std::vector<uint8_t>&) = 0;
	virtual void do_hash(std::filesystem::path, std::vector<uint8_t>&) = 0;

	//before input, check size
	void merkle(block input, block& output);
};
#endif
