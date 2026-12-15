#ifndef AES_H
#define AES_H
#include "cryptologic/crypto.h"
#include <array>
#include <cstdint>

class AES{
private:
	static constexpr size_t block_size = 16;
	const size_t key_size;
	std::array<std::array<uint8_t, 4>, 4> state{};
	std::vector<std::array<uint8_t, 4>> word;
	static inline std::array<std::array<uint8_t, 16>, 16> S_table{};
	static inline bool init_table = true;

	void keySchedule(const block);
	
	bool chkParity(const block) override;
public:
	AES(){if(init_table) set_table();}

	AES(block, crypto::crypto_logic cLog = crypto::crypto_logic::AES_128);
	
	void cipher(const block, block) override;
	
	void decipher(const block, block) override;
	
	void chg_key(const block) override;
	
	void setParity(block) override;
	
	size_t get_block_size(void) const noexcept override;

private://key Schedule
	void rotWord(const std::array<uint8_t>&, std::array<uint8_t>&);
	void subWord(std::array<uint8_t>&);
};

#endif
