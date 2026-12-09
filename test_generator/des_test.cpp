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

bool mode_select(mode* m);
bool KAT();
bool round_trip();

int main(void)
{
	std::string str;
	bool flag = true;

	while(flag)
	{
		try{
			std::clog << "===== Known Answer Test =====\n" << std::endl;
			if(!KAT())
				throw std::runtime_error("KAT");
			std::clog << "===== SUCCESS TO KAT ======\n\n" << std::endl;

			std::clog << "===== Round Trip Test ======\n" << std::endl;
			if(!round_trip())
				throw std::runtime_error("round_trip");
			std::clog << "====== SUCCESS TO RTT =====\n\n" << std::endl;

		}catch(std::exception& e){
			std::clog << "[ERROR]: Failed to DES std( " << e.what() << " )" << std::endl;
			return -1;
		}

		//End section
		do{
			std::clog << "Try Again..? (y/n)\n" << std::endl;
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
	std::vector<uint8_t> key = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
	std::vector<uint8_t> pt = { 0x4E, 0x6F, 0x77, 0x20, 0x69, 0x73, 0x20, 0x74};
	std::vector<uint8_t> result;
	size_t res_size = 0;
	std::vector<uint8_t> ct = { 0x3F, 0xA4, 0x0E, 0x8A, 0x98, 0x4D, 0x48, 0x15};

	mode* m = new ECB(crypto::crypto_logic::DES, key.data());

	m->encrypt_mode(pt, result, true);

	for(int i = 0 ; i < 8; i++){
		if(result[i] != ct[i]){
			crypto::secure_erase<uint8_t>(result.data(), result.size());
			return false;
	}}

	delete m;
	crypto::secure_erase<uint8_t>(result.data(), result.size());

	return true;
}

bool round_trip(void)
{
	std::vector<uint8_t> key = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
	std::vector<uint8_t> pt = { 0x4E, 0x6F, 0x77, 0x20, 0x69, 0x73, 0x20, 0x74};
	std::vector<uint8_t> result, temp;

	mode* m = new ECB(crypto::crypto_logic::DES, key.data());

	m->encrypt_mode(pt, temp, true);
	m->decrypt_mode(temp, result, true);

	for(int i = 0 ; i < 8; i++){
		if(result[i] != pt[i]){
			crypto::secure_erase<uint8_t>(result.data(), result.size());
			return false;
	}}

	delete m;
	crypto::secure_erase<uint8_t>(result.data(), result.size());
	return true;
}

