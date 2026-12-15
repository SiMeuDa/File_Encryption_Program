#include "cryptologic/hash/DESH.h"
#include "cryptologic/hash/hash.h"
#include "cryptologic/crypto.h"
#include <vector>
#include <cstdint>
#include <string_view>
#include <filesystem>
#include <fstream>

DESH::DESH(const crypto::crypto_logic cLog, const block key) : hash(cLog, key), total_len(0) 
{
	if(cLog == crypto::crypto_logic::DES)
		key_len = 8;
	else if(cLog == crypto::crypto_logic::Triple_DES)
		key_len = 16;
}

void DESH::do_hash(std::vector<uint8_t> input, std::vector<uint8_t>& output, bool eof)
{
	std::size_t input_sz = input.size();
	block raw_output = output.data();

	if(!eof){
		for(std::size_t i = 0; i < input_sz; i+= key_len)
			merkle(input.data() + i, raw_output);
	}else{

		//padding for hash function
		if((input[input_sz - 1] & 0x01) != 0x01){
			for(std::size_t i = 0; i < 8; i++)
				if(input[input_sz - 1] && (0x01 << i))
					input[input_sz - 1] |= (0x01 << (i - 1));
		}else{
			input.insert(input.end(), 0xA0);
			++input_sz;
		}

		crypto::store<uint64_t>(total_len, raw_output);
		input.insert(input.end(), raw_output, raw_output + 8);
		input_sz = input.size();

		input.insert(input.end() - 8, key_len - (input_sz % key_len), 0x00);

		for(std::size_t i = 0; i < input_sz; i += key_len)
			merkle(input.data() + i, raw_output);
	}
}

void DESH::do_hash(std::string_view str, std::vector<uint8_t>& output)
{
	total_len = 0;

	const auto* ptr = reinterpret_cast<const uint8_t*>(str.data());
	std::vector<uint8_t> input(ptr, ptr + str.size());
	total_len += str.size();
	output.assign(8, 0);

	do_hash(input, output, true);
}

void DESH::do_hash(std::filesystem::path p, std::vector<uint8_t>& output)
{
	total_len = 0;
	std::size_t buffer_size = 1024;
	std::vector<uint8_t> input(buffer_size);
	bool eof = false;
	output.resize(8);

	std::ifstream fin(p, std::ios::binary);

	if(!fin.is_open())
		throw std::runtime_error("");

	do{
		fin.read(reinterpret_cast<char*>(input.data()), buffer_size);

		input.resize(fin.gcount());

		total_len += fin.gcount();

		eof = (fin.peek() == std::ifstream::traits_type::eof());

		do_hash(input, output, eof);
	}while(!eof);

}
