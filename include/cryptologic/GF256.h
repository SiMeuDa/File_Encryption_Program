#ifndef GF_256
#define GF_256
#include <cstdint>

class GF_256{
private:
	static constexpr uint16_t C = 0x011B;
	uint16_t multiply(uint16_t, uint16_t) const noexcept;

public:
	static uint8_t multiply(uint8_t, uint8_t) const noexcept;
	static uint8_t inverse(uint8_t) const noexcept;
};

#endif
