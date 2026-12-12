//crypto API
#include "cryptologic/mode/op_mode/CFB.h"
#include "cryptologic/mode/mode.h"
#include "cryptologic/crypto.h"

#include <cstdint>
#include <cstring>
#include <stdexcept>

CFB::CFB(crypto::crypto_logic cl, block key) : mode(cl, key), isFirst(true), IV(nullptr), init_IV(nullptr)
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

CFB::~CFB()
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
void CFB::set_IV(void)
{ 
	std::vector<uint8_t> temp;
	
	random(temp); 
	
	std::memcpy(IV, temp.data(), block_len);
	std::memcpy(init_IV, temp.data(), block_len);	
}


void CFB::encrypt_mode(
	std::vector<uint8_t> input,
	std::vector<uint8_t>& output,
	bool eof
){
	std::size_t in_size = input.size();

	//set IV
	if(isFirst)
		set_IV();

	if(in_size == 0)
	{
		output.assign(IV, IV + block_len);
		return;
	}

	std::size_t buf_size = (in_size + block_len - 1) / block_len * block_len;

	if(output.size() != buf_size)
		output.resize(buf_size);

	uint8_t* raw_input = input.data(),* raw_output = output.data();
	
	//do encryption
	for(size_t i = 0; i < buf_size; i += block_len)
	{
		crypto_ptr->cipher(IV, raw_output + i);
		
		std::size_t real_size = (in_size - i > block_len) ? block_len : in_size - i;
		
		for(size_t j = 0; j < real_size; j++)
			raw_output[i + j] ^= raw_input[i + j];

		std::memcpy(IV, raw_output + i, block_len);
	}

	//erase trash value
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

void CFB::decrypt_mode(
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
		set_IV();
		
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

	std::size_t buf_size = (in_size + block_len - 1) / block_len * block_len;

	if(output.size() != buf_size)
		output.resize(buf_size);

	uint8_t* raw_input = input.data(),
		* raw_output = output.data();
	
	//do decryption
	for(size_t i = 0; i < buf_size; i += block_len)
	{
		crypto_ptr->cipher(IV, raw_output + i);
		
		std::size_t real_size = (in_size - i > block_len) ? block_len : in_size - i;

		for(size_t j = 0; j < real_size; j++)
			raw_output[i + j] ^= raw_input[i + j];

		std::memcpy(IV, raw_input + i, block_len);
	}
	
	output.resize(in_size);

	if(eof)
	{
		isFirst = true;
	}
}
