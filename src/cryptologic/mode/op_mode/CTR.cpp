//crypto API
#include "cryptologic/mode/op_mode/CTR.h"
#include "cryptologic/mode/mode.h"
#include "cryptologic/crypto.h"

#include <vector>
#include <cstdint>
#include <cstring>
#include <stdexcept>
//multi-threading
#include <thread>
#include <chrono>
#include <atomic>

CTR::CTR(crypto::crypto_logic cl, block key) : 
mode(cl, key), isFirst(true), counter(nullptr), result_counter(nullptr), init_counter(nullptr) 
{
	counter = new uint8_t[block_len]();
	result_counter = new(std::nothrow) uint8_t[block_len]();
	if(result_counter == nullptr)
	{
		delete[] counter;
		counter = nullptr;

		throw std::bad_alloc();
	}
	init_counter = new(std::nothrow) uint8_t[block_len]();
	if(init_counter == nullptr)
	{
		delete[] counter;
		counter = nullptr;

		delete[] result_counter;
		result_counter = nullptr;

		throw std::bad_alloc();
	}
}

CTR::~CTR()
{ 
	if(counter != nullptr)
	{
		delete[] counter;
		counter = nullptr;
	}
	if(result_counter != nullptr)
	{
		delete[] result_counter;
		result_counter = nullptr;
	}
	if(init_counter != nullptr)
	{
		delete[] init_counter;
		init_counter = nullptr;
	}
} 

void CTR::set_counter(void)
{
	std::vector<uint8_t> temp;

	//initialize counter
	mode::random(temp);

	std::memcpy(counter, temp.data(), block_len);

	for(size_t i = block_len - (block_len / 2); i < block_len; i++)
		counter[i] = 0x00;

	std::memcpy(init_counter, counter, block_len);
}


void CTR::increment(block value)
{
	if(value == nullptr)
		return;

	if(value[block_len - 1] != 0xFF)
	{
		++value[block_len - 1];
		return;
	}
	
	for(size_t i = 0; i < block_len; i++)
	{
		if(value[block_len - 1 - i] != 0xFF)
		{
			++value[block_len - 1 - i];
			break;
		}
		else
			value[block_len - 1 - i] = 0;
	}
}

void CTR::encrypt_mode(
	std::vector<uint8_t> input,
	std::vector<uint8_t>& output,
       	bool eof
){
	std::size_t in_size = input.size();

	if(isFirst)
		set_counter();

	if(in_size == 0){
		output.assign(counter, counter + block_len);
		return;
	}

	if(output.size() != in_size)
		output.resize(in_size);


	uint8_t* raw_input = input.data(),* raw_output = output.data();


	for(std::size_t i = 0; i < in_size; i += block_len)
	{
		//do cipher
		crypto_ptr->cipher(counter, result_counter);
		
		//check real size (CTR don't padding)
		size_t real_size = (block_len > in_size - i) ? in_size - i : block_len;

		//do xor
		for(size_t j = 0; j < real_size; j++)
			raw_output[i + j] = raw_input[i + j] ^ result_counter[j];

		//increase counter
		increment(counter);
	}

	if(isFirst)
	{
		output.insert(output.begin(), init_counter, init_counter + block_len);

		isFirst = false;
	}

	if(eof)
	{ 
		isFirst = true;
	}
}

void CTR::decrypt_mode(
	std::vector<uint8_t> input,
	std::vector<uint8_t>& output,
	bool eof
){ 
	std::size_t in_size = input.size();

	if((in_size == 0) || (in_size < block_len && isFirst))
		throw std::invalid_argument("invalid vector input");
	
	if(isFirst)
	{
		set_counter();
		
		std::memcpy(counter, input.data(), block_len);

		input.erase(input.begin(), input.begin() + block_len);
		
		in_size -= block_len;

		if(in_size == 0){
			output.clear();
			return;
		}

		isFirst = false;
	}

	if(output.size() != in_size + (in_size % block_len))
		output.resize(in_size + (in_size % block_len));

	uint8_t* raw_input = input.data(),* raw_output = output.data();

	for(size_t i = 0; i < in_size; i += block_len)
	{
		//do cipher
		crypto_ptr->cipher(counter, result_counter);

		size_t real_size = (block_len > in_size - i) ? in_size - i : block_len;

		//do xor
		for(size_t j = 0; j < real_size; j++)
			raw_output[i + j] = raw_input[i + j] ^ result_counter[j];

		//increase counter
		increment(counter);
	}

	if(eof)
	{
		isFirst = true;
	}
}
