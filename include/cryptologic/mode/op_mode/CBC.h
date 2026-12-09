#ifndef CBC_H
#define CBC_H
#include "cryptologic/mode/mode.h"
#include "cryptologic/crypto.h"
#include <vector>
#include <cstdint>

class CBC : public mode{
private:
	bool isFirst;

	block IV, init_IV;

	void set_IV(void);
public:
	CBC(crypto::crypto_logic cl, block key);
	~CBC();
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
