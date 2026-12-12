//crypto API
#include "cryptologic/mode/op_mode/OFB.h"
#include "cryptologic/mode/mode.h"
#include "cryptologic/crypto.h"

#include <cstdint>
#include <cstring>
#include <stdexcept>

OFB::OFB(crypto::crypto_logic cl, block key) : mode(cl, key), isFirst(true), IV(nullptr), init_IV(nullptr)
{
	IV = new uint8_t[block_len];

	init_IV = new(std::nothrow) uint8_t[block_len];
	if(init_IV == nullptr)
	{
		delete[] IV;
		IV = nullptr;

		throw std::bad_alloc();
	}
}

OFB::~OFB()
{
	if(IV != nullptr)
	{
		delete[] IV;
		IV = nullptr;
	}

	if(init_IV != nullptr)
	{
		delete[] init_IV;
		init_IV = nullptr;
	}
}

//initialize IV
void OFB::set_IV(void)
{ 
	std::vector<uint8_t> vec;
	random(vec); 

	std::memcpy(IV, vec.data(), block_len);
	std::memcpy(init_IV, IV, block_len);

}


void OFB::encrypt_mode(
	std::vector<uint8_t> input,
	std::vector<uint8_t>& output,
	bool eof
){
	std::size_t in_size = input.size();

	//set IV
	if(isFirst)
		set_IV();
	
	//isempty
	if(in_size == 0)
	{
		output.assign(IV, IV + block_len);
		return;
	}

	std::size_t buf_size = (in_size + block_len - 1) / block_len * block_len;

	if(output.size() != buf_size)
		output.resize(buf_size);

	uint8_t* raw_input = input.data(),
		* raw_output = output.data();

	//do encryption
	for(std::size_t i = 0; i < buf_size; i += block_len)
	{
		crypto_ptr->cipher(IV, raw_output + i);
		
		std::memcpy(IV, raw_output + i, block_len);
	
		std::size_t real_size = (in_size - i > block_len) ? block_len : in_size - i;

		for(size_t j = 0; j < real_size; j++)
			raw_output[i + j] ^= raw_input[i + j];
	}

	output.resize(in_size);

	//set IV in front of output
	if(isFirst)
	{
		output.insert(output.begin(), init_IV, init_IV + block_len);

		isFirst = false;
	}

	if(eof)
	{

		isFirst = true;
	}
}

void OFB::decrypt_mode(
	std::vector<uint8_t> input,
	std::vector<uint8_t>& output,
	bool eof
){
	std::size_t in_size = input.size();

	if(in_size == 0 || (in_size < block_len && isFirst))
		throw std::invalid_argument("invalid vector input");

	//set initialize vector
	if(isFirst)
	{
		std::memcpy(IV, input.data(), block_len);

		input.erase(input.begin(), input.begin() + block_len);
		
		in_size -= block_len;
		
		if(!eof)
			isFirst = false;

		if(in_size == 0){
			output.clear();
			return;
		}

	}

	//for ensure cipher logic well
	std::size_t buf_size = (in_size + block_len - 1) / block_len * block_len;

	if(output.size() != buf_size)
		output.resize(buf_size);
	
	uint8_t* raw_input = input.data(),
		* raw_output = output.data();

	//do decryption
	for(std::size_t i = 0; i < buf_size; i += block_len)
	{
		crypto_ptr->cipher(IV, raw_output + i);
		
		std::memcpy(IV, raw_output + i, block_len);

		std::size_t real_size = (in_size - i > block_len) ? block_len : in_size - i;

		for(size_t j = 0; j < block_len; j++)
			raw_output[i + j] ^= raw_input[i + j];
	}

	output.resize(in_size);

	if(eof)
	{
		isFirst = true;
	}
}
