#include "cryptologic/hash/hash.h"
#include "cryptologic/crypto.h"
#include "cryptologic/DES/DES.h"
#include "cryptologic/DES/Triple_DES.h"
#include <cstring>
#include <vector>
#include <cstdint>

hash::hash(const crypto::crypto_logic cLog, const block key)
{
	std::size_t repeat = 0;

	if(cLog == crypto::crypto_logic::DES){
		crypto_ptr = new DES(key);
		repeat = 1;
	}else if(cLog == crypto::crypto_logic::Triple_DES){
		repeat = 2;
		crypto_ptr = new Triple_DES(key);
	}else
		throw std::invalid_argument("invalid crypto logic");

	block_bit = repeat * crypto_ptr->get_block_size();

	IV = new(std::nothrow) uint8_t[block_bit]();
	if(IV == nullptr)
	{
		delete crypto_ptr;
		crypto_ptr = nullptr;
	}

	for(std::size_t i = 0; i < repeat; i++)
		IV[i] = (i % 8) * 0x22 + 1;

}

hash::~hash()
{
	if(crypto_ptr != nullptr)
	{
		delete crypto_ptr;
		crypto_ptr = nullptr;
	}
	if(IV != nullptr)
	{
		delete[] IV;
		IV = nullptr;
	}
}

void hash::merkle(block key, block& output)
{
	crypto_ptr->chg_key(key);
	
	crypto_ptr->cipher(IV, output);

	for(std::size_t i = 0; i < block_bit; i++)
		output[i] ^= key[i];

	std::memcpy(IV, output, block_bit);
}
