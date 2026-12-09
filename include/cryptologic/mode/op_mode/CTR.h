#ifndef CTR_H
#define CTR_H
#include "cryptologic/mode/mode.h"
#include "cryptologic/crypto.h"
#include <vector>
#include <cstdint>

class CTR : public mode{
private:
	bool isFirst;
	block counter, result_counter, init_counter;
	void set_counter(void);
	void increment(block);
public:
	CTR(crypto::crypto_logic cl, block key);
	~CTR();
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
