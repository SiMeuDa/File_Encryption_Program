#ifndef ECB_H
#define ECB_H
#include "cryptologic/mode/mode.h"
#include "cryptologic/crypto.h"
#include <vector>
#include <cstdint>

class ECB : public mode{
private:
	bool isFirst;
public:
	ECB(crypto::crypto_logic cl, block key);
	~ECB();

	void encrypt_mode(
		std::vector<uint8_t>,
		std::vector<uint8_t>&,
		bool
	) override;

	void decrypt_mode(
		std::vector<uint8_t>,
		std::vector<uint8_t>&,
		bool
	) override;
};
#endif
