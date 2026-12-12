#include "cryptologic/mode/op_mode/ECB.h"
#include "cryptologic/mode/mode.h"
#include "cryptologic/crypto.h"

ECB::ECB(crypto::crypto_logic cl, block key) : mode(cl, key), isFirst(true){}

ECB::~ECB() {}

void ECB::encrypt_mode(
	std::vector<uint8_t> input,
	std::vector<uint8_t>& output,
       	bool eof
){
	if(input.empty())
	{
		input.assign(static_cast<uint8_t>(block_len), block_len);
		output.resize(block_len);
		crypto_ptr->cipher(input.data(), output.data());

		return;
	}

	if(eof)
		mode::padding(input);

	std::size_t in_size = input.size();

	if(output.size() != in_size)
		output.resize(in_size);

	uint8_t* raw_input = input.data(),* raw_output = output.data();

	for(std::size_t i = 0; i < in_size; i+= block_len)
		crypto_ptr->cipher(raw_input + i, raw_output + i);
       	
}

void ECB::decrypt_mode(
	std::vector<uint8_t> input,
	std::vector<uint8_t>& output,
	bool eof
){
	std::size_t in_size = input.size();

	if((in_size % block_len != 0) || in_size == 0)
		throw std::invalid_argument("invalid vector");

	size_t start = 0;

	if(output.size() != in_size)
		output.resize(in_size);

	uint8_t* raw_input = input.data(),* raw_output = output.data();

	for(start = 0; start < in_size; start += block_len)
		crypto_ptr->decipher(raw_input + start, raw_output + start);

	if(eof)
		mode::unpadding(output);
}

