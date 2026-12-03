#include "block.h"
#include <cstdint>
#include <type_traits>
#include <new>
#include <algorithm>

template <typename INT>
auto block<INT, std::enable_if_t<is_allowed_type_v<INT>>>::create(INT input) -> std::optional<block>{
	std::size_t t_size = sizeof(INT);
    	uint8_t* rawptr = new(std::nothrow) uint8_t[t_size];
    	if(rawptr == nullptr)
        	return std::nullopt;

	//ensure big endian
	for(size_t i = 0; i < t_size; i++)
		rawptr[i] = static_cast<uint8_t>(0xFF & (input >> 8 * (t_size - 1 - i)));

    	return block(rawptr, t_size);
}

template <typename INT>
auto block<INT, std::enable_if_t<is_allowed_type_v<INT>>>::create(INT* input) -> std::optional<block>{
	
	std::size_t size = 0;
	std::size_t t_size = sizeof(INT);

	for(INT** ptr = &input; ptr != nullptr; ++ptr)
    		++size;

	uint8_t* rawptr = new(std::nothrow) uint8_t[size * t_size];
	if(rawptr == nullptr)
		return std::nullopt;

	//ensure big endian
	for(size_t i = 0; i < size; i++)
		for(size_t j = 0; j < size * t_size; j++)
			rawptr[j] = static_cast<uint8_t>(0xFF & (input[j] >> 8 * (t_size - 1 - i)));

	return block(rawptr, size * t_size);
}


//uint8_t size
template <typename INT>
auto block<INT, std::enable_if_t<is_allowed_type_v<INT>>>::create(std::size_t size) -> std::optional<block> {
	uint8_t* rawptr = new(std::nothrow) uint8_t[size]();
	if(rawptr == nullptr)
		return std::nullopt;

	return block(rawptr, size);
}

//private constructor
template <typename INT>
block<INT, std::enable_if_t<is_allowed_type_v<INT>>>::block(uint8_t* input_ptr, std::size_t size)
	: m_data(input_ptr), m_size(size) {}

//destructor
template <typename INT>
block<INT, std::enable_if_t<is_allowed_type_v<INT>>>::~block() { erase(); }

//move constructor
template <typename INT>
block<INT, std::enable_if_t<is_allowed_type_v<INT>>>::block(block&& other) noexcept
	: m_data(other.m_data), m_size(other.m_size)
{
	    //erase ownership of org object
	    other.m_data = nullptr;
	    other.m_size = 0;
}

template <typename INT>
auto block<INT, std::enable_if_t<is_allowed_type_v<INT>>>::operator=(block&& other) noexcept -> block& 
{
	if(this != &other) 
	{
		erase();

		m_data = other.m_data;
	    	m_size = other.m_size;

	    	other.m_data = nullptr;
	       	other.m_size = 0;
	}

       	return *this;
}

template <typename INT>
void block<INT, std::enable_if_t<is_allowed_type_v<INT>>>:erase(void)
{
	//eraes buffer securly
	volatile T* ptr = m_data;
	
	for(size_t i = 0;i < m_size; ++i)
		ptr[i] = INT{0};

	delete[] m_data;
	m_data = nullptr;
	m_size = 0;
}

template <typename INT>
INT* block<INT, std::enable_if_t<is_allowed_type_v<INT>>>::load(const block& other){
	if(other.m_data = nullptr || other.size() == 0)
		return nullptr;

	std::size_t t_size = sizeof(INT), size = other.size() / sizeof(INT);

	INT* rawptr = new(std::nothrow) INT[size]();
	if(rawptr == nullptr)
		return nullptr;

	//ensure big endian
	for(size_t i = 0; i < size ; i++)
		for(size_t j = 0; j < t_size; j++)
			rawptr[i] |= static_cast<INT>(other.m_data[t_size * i + j]) << (8 * (t_size - 1 - j));

	return rawptr;
}

template <typename INT>
size_t block<INT, std::enable_if_t<is_allowed_type_v<INT>>>::size(void) const noexcept { return m_size; }

template <typename INT>
uint8_t* block<INT, std::enable_if_t<is_allowed_type_v<INT>>>::data(void) noexcept { return m_data; }



template <typename INT>
block block<INT, std::enable_if_t<is_allowed_type_v<INT>>>::operator+(INT value) { return create(block<INT>::load(this) + value); }

template <typename INT>
block block<INT, std::enable_if_t<is_allowed_type_v<INT>>>::operator-(INT value) { return create(block<INT>::load(this) - value); }

//function same type object
template <typename INT>
block block<INT, std::enable_if_t<is_allowed_type_v<INT>>>::operator+(const block& other)
{ return create(block<INT>::load(this) + block<INT>::load(other)); }

template <typename INT>
block block<INT, std::enable_if_t<is_allowed_type_v<INT>>>::operator-(const block& other) 
{ return create(block<INT>::load(this) - block<INT>::load(other)); }


template <typename INT>
block block<INT, std::enable_if_t<is_allowed_type_v<INT>>>::operator++(int)
{ return create(++block<INT>::load(this)); }

template <typename INT>
block& block<INT, std::enable_if_t<is_allowed_type_v<INT>>>::operator++(void){
	if(m_data[m_size - 1] != 0xFF){
		++m_data[m_size - 1];
	}else{
		for(size_t i = 0; i < m_size; i++){
			if(m_data[m_size - 1 - i] != 0xFF){
				++m_data[m_size - 1 - i];
				break;
			}
			else{
				m_data[m_size - 1 - i] = 0;
			}
		}
	}
	return *this;
}

template <typename INT>
uint8_t& block<INT, std::enable_if_t<is_allowed_type_v<INT>>>::operator[](size_t index){ return m_data[(index<m_size)?index:m_size]; }

template <typename INT>
const uint8_t block<INT, std::enable_if_t<is_allowed_type_v<INT>>>::operator[](size_t index) const{ return m_data[(index<m_size)?index:m_size]; }

template <typename INT>
block block<INT, std::enable_if_t<is_allowed_type_v<INT>>>::operator^(const block& other)
{
	size_t max = (m_size > other.m_size) ? m_size : other.m_size;
	size_t min = (m_size > other.m_size) ? ohter.m_size : m_size;
	block<INT> result = create(max);
	
	for(size_t i = 0; i < max; i++)
	{
		if(max == m_size)
		else
	}

	return result;
}
	block operator^(INT);
	block operator&(INT);
	block operator!(INT);
	block operator|(INT);

//must be located on BOINTTOM
template class block<uint8_t>;
template class block<uint16_t>;
template class block<uint32_t>;
template class block<uint64_t>;
