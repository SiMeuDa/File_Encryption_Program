#include "cryptologic/DES/Triple_DES.h"
#include "cryptologic/DES/DES.h"
#include <cstdint>
#include <stdexcept>

Triple_DES::Triple_DES(const block key)
{
	des_ptr[0] = new DES(key);

	des_ptr[1] = new(std::nothrow) DES(key + des_ptr[0]->get_block_size());
	if(des_ptr[1] == nullptr)
	{
		delete des_ptr[0];

		throw std::bad_alloc();
	}
}

Triple_DES::~Triple_DES()
{
	if(des_ptr[1] != nullptr)
	{
		delete des_ptr[1];
		des_ptr[1] = nullptr;
	}
	if(des_ptr[0] != nullptr)
	{
		delete des_ptr[0];
		des_ptr[0] = nullptr;
	}
}

void Triple_DES::cipher(const block msg, block output)
{
	if(msg == nullptr ||
	output == nullptr)
		return;

	uint8_t temp[8];
       
	des_ptr[0]->cipher(msg, temp);
	des_ptr[1]->decipher(temp, temp);
	des_ptr[0]->cipher(temp, output);
}

void Triple_DES::decipher(const block msg, block output)
{
	if(msg == nullptr ||
	output == nullptr)
		return;
	
	uint8_t temp[8];
       	
	des_ptr[0]->decipher(msg, temp);
	des_ptr[1]->cipher(temp, temp);
	des_ptr[0]->decipher(temp, output);
	
}

void Triple_DES::chg_key(const block key)
{
	if(key == nullptr)
		throw std::bad_alloc();
	
	des_ptr[0]->chg_key(key);
	des_ptr[1]->chg_key(key + des_ptr[0]->get_block_size());

}

bool Triple_DES::chkParity(const block key)
{
	for(size_t i = 0; i < 8; i++)
	{
		uint8_t group = key[i];

		group ^= group >> 4;
		group ^= group >> 2;
		group ^= group >> 1;

		if((group & 0x01) == 0x00)
        		return false;
	}

	return true;
}

void Triple_DES::setParity(block key)
{
	for(size_t i = 0; i < 8; i++)
        {
                uint8_t group = key[i];

                group ^= group >> 4;
                group ^= group >> 2;
                group ^= group >> 1;

                if((group & 0x01) == 0x00)
                                key[i] ^= 0x01;
        }
}

size_t Triple_DES::get_block_size(void) const noexcept { return block_size; }
