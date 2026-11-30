//Base Header
#include "cryptologic/crypto.h" 
//Crypto Logic
#include "cryptologic/DES/DES.h"
#include "cryptologic/DES/Triple_DES.h"
//#incldue "cryptologic/AES/AES_128.h"
//operation modes
#include "cryptologic/mode/mode.h"
#include "cryptologic/mode/op_mode/CTR.h"
#include "cryptologic/mode/op_mode/CBC.h"
#include "cryptologic/mode/op_mode/CFB.h"
#include "cryptologic/mode/op_mode/ECB.h"
#include "cryptologic/mode/op_mode/OFB.h"
//time check
#include <chrono>
//data manipulate class(for API input)
#include <cstdint>
//STDIO
#include <iostream>
#include <limits>
//exception handling
#include <stdexcept>
#include <string>
#include <cstring>
using ck = std::chrono::steady_clock;

size_t ptr_strlen(block ptr);
bool mode_select(mode* m);
bool KAT();
bool round_trip();
void ptr_erase(block& ptr);

int main(void)
{
	std::string str;
	bool flag = true;

	while(flag)
	{
		try{
			std::clog << "===== Known Answer Test =====" << std::endl;
			if(KAT())
				throw std::runtime_error("KAT");
			std::clog << "===== SUCCESS TO KAT ======" << std::endl;

			std::clog << "===== Round Trip Test ======" << std::endl;
			if(round_trip())
				throw std::runtime_error("round_trip");
			std::clog << "====== SUCCESS TO RTT =====" << std::endl;

		}catch(std::exception& e){
			std::clog << "[ERROR]: Failed to DES std( " << e.what() << " )" << std::endl;
			return -1;
		}

		//End section
		do{
			std::clog << "Try Again..? (y/n)" << std::endl;
			std::cin >> str;

			if(str.compare("n") == 0 ||
			str.compare("N") == 0)
				flag = false;

		}while((str.compare("n") != 0) && (str.compare("y") != 0));

	}

	return 0;
}

bool mode_select(mode* m, block key)
{
	int select = 0;
	crypto::crypto_logic cl = crypto::crypto_logic::DES;

	std::clog << "ECB(1), CBC(2), CFB(3), OFB(4), CTR(5)" << std::endl;
	std::cin >> select;

	if(std::cin.fail())
	{
		std::cin.clear();
		std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
		return false;
	}

	switch(select)
	{
	case 1:
		m = new ECB(cl, key);
		break;
	case 2:
		m = new CBC(cl, key);
		break;
	case 3:
		m = new CFB(cl, key);
		break;
	case 4:
		m = new OFB(cl, key);
		break;
	case 5:
		m = new CTR(cl, key);
		break;
	default:
		return false;
	}

	return true;
}


bool KAT(void)
{
	uint8_t key[8] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
	uint8_t pt[8] = { 0x4E, 0x6F, 0x77, 0x20, 0x69, 0x73, 0x20, 0x74};
	uint8_t* result = new uint8_t[8];
	size_t res_size = 0;
	uint8_t ct[8] = { 0x3F, 0xA4, 0x0E, 0x8A, 0x98, 0x4D, 0x48, 0x15};

	mode* m = new ECB(crypto::crypto_logic::DES, key);

	m->encrypt_mode(pt, sizeof(pt), result, res_size, true);

	for(int i = 0 ; i < 8; i++){
		if(result[i] != ct[i]){
			ptr_erase(result);
			return false;
	}}

	delete m;
	ptr_erase(result);
	return true;
}

bool round_trip(void)
{

	uint8_t key[8] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
	uint8_t pt[8] = { 0x4E, 0x6F, 0x77, 0x20, 0x69, 0x73, 0x20, 0x74};
	uint8_t* result = new uint8_t[8];
	size_t res_size = 0;
	uint8_t temp[8] = {};

	mode* m = new ECB(crypto::crypto_logic::DES, key);

	m->encrypt_mode(pt, sizeof(pt), result, res_size, true);
	std::memcpy(temp, result, res_size);
	m->decrypt_mode(temp, sizeof(temp), result, res_size, true);

	for(int i = 0 ; i < 8; i++){
		if(result[i] != pt[i]){
			delete[] result;
			return false;
	}}

	delete m;
	ptr_erase(result);
	return true;
}

void ptr_erase(block& ptr)
{
	if(ptr == nullptr)
		return;

	uint8_t** pptr = &ptr;
		
	for(int i = 0; *pptr != nullptr; i++)
	{
		ptr[i] ^= ptr[i];
		pptr += 1;
	}
	
	delete[] ptr;
	ptr = nullptr;

	pptr = nullptr;
}
