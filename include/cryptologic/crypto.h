#ifndef CRYPTO_H
#define CRYPTO_H
#include <memory>
#include <cstdint>
#include <vector>
#include <type_traits>
using block = uint8_t*;

template <typename UINT>
constexpr bool is_allowed_type_v = 
	std::is_same_v<UINT, uint8_t> ||
	std::is_same_v<UINT, uint16_t> ||
	std::is_same_v<UINT, uint32_t> ||
	std::is_same_v<UINT, uint64_t>;

template <typename UINT>
using uint_t = std::enable_if_t<is_allowed_type_v<UINT>, int>;


class crypto {
public:
	virtual ~crypto() = default;

	virtual void cipher(const block, block) = 0;
	virtual void decipher(const block, block) = 0;
	virtual size_t get_block_size(void) const noexcept = 0;
	virtual void chg_key(const block) = 0;
	//check key's parity bits
	virtual bool chkParity(const block) = 0;
	virtual void setParity(block) = 0;
	
	template <typename UINT, uint_t<UINT> = 0>
	static void secure_erase(UINT*, std::size_t);

	template <typename UINT, uint_t<UINT> = 0>
	static UINT load(const block);

	template <typename UINT, uint_t<UINT> = 0>
	static void store(UINT, block&);
	
	enum class crypto_logic {
		DES 		= 0,
		Triple_DES 	= 1,
		AES_128		= 2,
		AES_192		= 3,
		AES_256		= 4
	};


};

template <typename UINT, uint_t<UINT>>
void crypto::secure_erase(UINT* ptr, std::size_t size)
{
	if(ptr == nullptr || size == 0)
		return;

	volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(ptr);
	for(std::size_t idx = 0; idx < size; idx++)
		p[idx] ^= p[idx];
}

template <typename UINT, uint_t<UINT>>
UINT crypto::load(block blo)
{
	UINT result = UINT{0};
	std::size_t type_sz = sizeof(UINT);

	for(std::size_t i = 0; i < type_sz; i++)
		result = static_cast<UINT>(blo[i]) | (result << 8);

	return result;
}

template <typename UINT, uint_t<UINT>>
void crypto::store(UINT input, block& output)
{
	std::size_t type_sz = sizeof(UINT);

	for(std::size_t i = 0; i < type_sz; i++)
		output[i] = static_cast<uint8_t>(input >> 8 * (type_sz - 1 - i)) & 0xFF;
}

#endif
