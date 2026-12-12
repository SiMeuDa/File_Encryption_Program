#include "cryptologic/mode/mode.h"
#include "cryptologic/DES/DES.h"
#include "cryptologic/DES/Triple_DES.h"
#include <cstdint>
#include <random>
#include <stdexcept>

mode::mode(crypto::crypto_logic cl, block key)
{
	if(cl == crypto::crypto_logic::DES)
		crypto_ptr = new DES(key);
	else if(cl == crypto::crypto_logic::Triple_DES)
		crypto_ptr = new Triple_DES(key);
	else
		throw std::invalid_argument("Invalid Crypto Logic");

	//set block len
	block_len = crypto_ptr->get_block_size();
}

void mode::padding(std::vector<uint8_t>& msg)
{	
	//copy msg
	//take padding number(PKCS#7 Standard)
	uint8_t padding_num = block_len - (msg.size() % block_len);
	
	if(msg.empty())
	{
		msg.assign(padding_num, block_len);
		return;
	}
	
	//do padding(PKCS#7 Standard)
	msg.insert(msg.end(), padding_num, padding_num);

}

void mode::unpadding(std::vector<uint8_t>& msg)
{
	if((msg.empty()) || (msg.size() % block_len != 0))
		throw std::invalid_argument("Invalid message");

	//take padding number(PKCS#7 Standard)
	uint8_t padding_num = msg[msg.size() - 1];
	
	//check padding number validation
	if(padding_num == 0 || padding_num > block_len || padding_num > msg.size())
		throw std::invalid_argument("Invalid padding");

	//check padding byte and msg string
	for(size_t i = msg.size() - padding_num; i < msg.size(); i++)
		if(msg[i] != padding_num)
			throw std::invalid_argument("Invalid padding");

	msg.erase(msg.end() - padding_num, msg.end());
}

void mode::random(std::vector<uint8_t>& output)
{
	output.resize(block_len);

	std::random_device rd;
	
	for(size_t i = 0; i < block_len; i++)
		output[i] = rd() & 0xFF;

}
