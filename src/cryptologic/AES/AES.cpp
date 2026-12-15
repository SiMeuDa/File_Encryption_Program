#include "cryptologic/crypto.h"
#include "cryptologic/GF256.h"
#include "cryptologic/AES/AES.h"
#include <cstdint>

//AES_128 = 2, AES_192 = 3, AES_256 = 4
AES::AES(block key, crypto::crypto_logic cLog) : key_size(static_cast<size_t>(cLog) * 8) 
{ 
	word.resize(28 + key_size);
	chg_key(key); 
}

void AES::set_table(void)
{

}
	
void AES::keySchedule(const block key)
{
	std::size_t Nk = (key_size / 4), word_size = word.size();
	std::vector<std::array<uint8_t, 4>> Rcon(word_size / Nk);
	
	//initalize round constant array
	Rcon[0][0] = 0x01;
	for(std::size_t i = 1; i < word_size / Nk - 1; i++)
		Rcon[i][0] = GF256::multiply(Rcon[i - 1], 0x02);

	std:::array<uint8_t, 4> temp{};

	//inialize Init word
	for(std::size_t i = 0; i < Nk; i++)
		for(std::size_t j = 0; j < 4; j++)
			word[i][j] = key[Nk * i + j];

	//W_{i} =  W_{i-Nk} ^ T(W_{i-1}) i mod Nk = 0
	//	   W_{i-Nk} ^ W_{i-1}    otherwise
	for(std::size_t i = Nk; i < word_size; i++)
	{
		if(!(i % Nk)){
			rotWord(word[i - 1], temp);
			subWord(temp);
			for(std::size_t j = 0; j < Nk; j++)
				temp[j] ^= Rcon[i / Nk][j];
		}else
			temp = word[i - 1];

		for(std::size_t j = 0; j < 4; j++)
			word[i][j] = word[i - Nk][j] ^ temp[j];
	}

}

void AES::cipher(const block input, output)
{
	for(std::size_t i = 0; i < 4; i++)
		for(std::size_t j = 0; j < 4; j++)
			state[i][j] = input[4 * j + i];
	
}
