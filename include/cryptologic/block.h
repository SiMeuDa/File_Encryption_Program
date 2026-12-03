#ifndef BLOCK_H
#define BLOCK_H
#include <cstdint>
#include <type_traits>
#include <optional>

template <typename INT>
constexpr bool is_allowed_type_v = 
    std::is_same_v<INT, int> ||
    std::is_same_v<INT, uint8_t> ||
    std::is_same_v<INT, uint16_t> ||
    std::is_same_v<INT, uint32_t> ||
    std::is_same_v<INT, uint64_t>;

template <typename T, typename Enable = void>
class block;

template <typename INT>
class block<INT , std::enable_if_t<is_allowed_type_v<INT>>>{
private:
	uint8_t* m_data;
	size_t m_size;

	block(INT);
	block(INT*);
	std::optional<block> create(std::size_t);

	//secure buffer value erase with delete m_data
	void erase(void);
public:
	//constructor
	static std::optional<block> create(INT);
	static std::optinoal<block> create(INT*);
	~block();
    	block(const block&) = delete;                
    	block& operator=(const block&) = delete;     
    	block(block&&) noexcept;               
	block& operator=(block&&) noexcept;  

	static INT* load(const block&);

	size_t size(void) const noexcept;
	uint8_t* data(void) noexcept;

//operator section
	//default operator
	block operator+(INT);
	block operator-(INT);
	block operator+(const block&);
	block operator-(const block&);

	//increment operator
	block operator++(int);
	block& operator++(void);
	
	//array index
	uint8_t& operator[](size_t);
	const uint8_t operator[](size_t) const;

	//bit logic operator
	block operator^(const block&);
	block operator^(INT);
	block operator&(INT);
	block operator!(INT);
	block operator|(INT);

	//compound assignment operator
	block operator+=(INT);
	block operator-=(INT);
	block operator^=(INT);
	block operator&=(INT);
	block operator|=(INT);
	block operator+=(const block&);
	block operator-=(const block&);
	block operator^=(const block&);
	block operator&=(const block&);
	block operator|=(const block&);

	//relational operator
	block operator==(INT);
	block operator!=(INT);
	block operator==(const block&);
	block operator!=(const block&);
};
#endif
