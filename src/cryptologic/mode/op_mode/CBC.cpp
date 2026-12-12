//crypto API
#include "cryptologic/mode/op_mode/CBC.h"
#include "cryptologic/mode/mode.h"
#include "cryptologic/crypto.h"

#include <cstdint>
#include <cstring>
#include <stdexcept>
//multi-threading
#include <thread>
#include <chrono>
#include <atomic>

CBC::CBC(crypto::crypto_logic cl, block key) : mode(cl, key), isFirst(true), IV(nullptr), init_IV(nullptr) 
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

CBC::~CBC() 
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
void CBC::set_IV(void)
{ 
	std::vector<uint8_t> ran;

	mode::random(ran);
	
	if((IV == nullptr) || (init_IV == nullptr))
		throw std::bad_alloc();

	std::memcpy(IV, ran.data(), block_len);
	std::memcpy(init_IV, ran.data(), block_len);
}


void CBC::encrypt_mode(
	std::vector<uint8_t> input,
	std::vector<uint8_t>& output,
       	bool eof
){
	//setting initialize vector
	if(isFirst)
		set_IV();
		
	//padding logic
	if(eof)
		mode::padding(input);

	if(input.empty())
	{
		output.resize(block_len * 2);
		//insert IV
		output.insert(output.begin(), IV, IV + block_len);

		//insert IV ^ padding value
		for(std::size_t i = 0; i < block_len; i++)
			output[i + block_len] = input[i] ^ IV[i];

		return;
	}

	std::size_t in_size = input.size();
	
	if(output.size() != in_size)
		output.resize(in_size);


	uint8_t* raw_input = input.data(),
		* raw_output = output.data();

	//do encryption
	for(std::size_t i = 0; i < in_size; i += block_len)
	{
		for(std::size_t j = 0; j < block_len; j++)
			IV[j] ^= raw_input[i + j];
		
		crypto_ptr->cipher(IV, raw_output + i);
		
		std::memcpy(IV, raw_output + i, block_len);
	}

	//set IV in front of output
	if(isFirst)
	{
		output.insert(output.begin(), init_IV, init_IV + block_len);
		isFirst = false;
	}

	if(eof)
		isFirst = true;
}

void CBC::decrypt_mode(
	std::vector<uint8_t> input,
	std::vector<uint8_t>& output,
	bool eof
){ 
	std::size_t in_size = input.size();
	
	if(in_size == 0 || 
	(in_size < block_len && isFirst) ||
	(in_size % block_len))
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

	if(output.size() != in_size)
		output.resize(in_size);

	uint8_t* raw_input = input.data(),
		* raw_output = output.data();
	
	//do decryption
	for(size_t i = 0; i < in_size; i += block_len)
	{
		crypto_ptr->decipher(raw_input + i, raw_output + i);

		for(std::size_t j = 0; j < block_len; j++)
			raw_output[i + j] ^= IV[j];

		std::memcpy(IV, raw_input + i, block_len);
	}

	if(eof)
	{
		mode::unpadding(output);

		isFirst = true;
	}
}
