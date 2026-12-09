#ifndef MODE_H
#define MODE_H
#include "cryptologic/crypto.h"
#include "cryptologic/DES/DES.h"
#include "cryptologic/DES/Triple_DES.h"
#include <vector>

class mode{
protected:
	crypto* crypto_ptr;

	size_t block_len;
	//padding: PKCS#7 Standard
	//need to free memory
	void padding(std::vector<uint8_t>& vec);
	//need to free memory
	void unpadding(std::vector<uint8_t>& vec);

	void random(std::vector<uint8_t>& vec);
public:
	mode() { block_len = 0; }
	//set crypto logic
	mode(crypto::crypto_logic cl, block key);
	virtual ~mode() { delete crypto_ptr; }

	virtual void encrypt_mode(
			std::vector<uint8_t> input,
			std::vector<uint8_t>& output,
			bool eof
	) = 0;

	virtual void decrypt_mode(
			std::vector<uint8_t> input,
			std::vector<uint8_t>& output,
			bool eof
	) = 0;

/*
	//Electric CodeBook mode
	//Cipher Block Chaining mode
	//Cipher FeedBack mode
	//Output FeedBack mode
	//CounTeR
*/
};
#endif
