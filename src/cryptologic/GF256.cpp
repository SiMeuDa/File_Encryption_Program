#include "cryptologic/GF256.h"
#include <cstdint>

uint8_t GF256::multiply(uint8_t A, uint8_t B)
{
	uint16_t AB = 0;
	uint16_t a = static_cast<uint16_t>(A), b = static_cast<uint16_t>(B);

	//polynomial multiply
	for(std::size_t i = 0; i < 8; i++)
	{
		if(b & 0x01u)
			AB ^= a;

		a <<= 1;
		b >>= 1;
	}

	//polynomial divide with C(GF(2^8) standard polynomial)
	for(std::size_t i = 0; i < 8; i++)
		if(AB & (0x0100u << (7 - i)))
			AB ^= static_cast<uint16_t>(C << (7 - i));
	
	return static_cast<uint8_t>(AB);
}


uint16_t GF256::multiply(uint16_t A, uint16_t B)
{
	uint32_t AB = 0, a = static_cast<uint32_t>(A), b = static_cast<uint32_t>(B);
	uint32_t c = static_cast<uint32_t>(C);

	for(std::size_t i = 0; i < 16; i++)
	{
		if(b & 0x01u)
			AB ^= a;
		a <<= 1;
		b >>= 1;
	}

	for(std::size_t i = 0; i < 24; i++)
		if(AB & (0x00000100u << (23 - i)))
			AB ^= static_cast<uint32_t>(c << (23 - i));

	return static_cast<uint16_t>(AB);
}


uint8_t GF256::inverse(uint8_t A)
{
	if(A == 0)
		return 0;
    	
	// r[0] = m(x), r[1] = a(x)
	// t[0] = 0, t[1] = 1
	uint16_t r[3] = {C, static_cast<uint16_t>(A), 0};
       	uint16_t t[3] = {0, 1, 0};
	uint16_t p = 0;

	uint8_t shift[3] = {0, 0, 0};

    
	// Extended Euclidean Algorithm
	while(r[1] != 0)
    	{
	    	// r[2] = r[0] mod r[1]
		r[2] = r[0];
		p = 0;

		// Polynomial division
		while(r[2] != 0)
	       	{
			int degree[2] = {-1, -1};

		       	// Calculate degree of r[2]
	    		for(int i = 15; i >= 0; i--)
			   	if(r[2] & (1u << i)){
					degree[0] = i;
		     			break;
			       	}

	    		// Calculate degree of r[1]
	    		for(int i = 15; i >= 0; i--)
				if(r[1] & (1u << i)){
		    			degree[1] = i;
		    			break;
				}
        
		    	// Stop if degree(r[2]) < degree(r[1])
	    		if(degree[0] < degree[1])
				break;

	    		shift[2] = degree[0] - degree[1];


	    		// Update remainder and quotient
	    		r[2] ^= (r[1] << shift[2]);
	    		p ^= (1u << shift[2]);
		}


		// t[2] = t[0] + p(x) * t[1]
		t[2] = t[0] ^ multiply(p, t[1]);

        
		// Update values
		t[0] = t[1];
		t[1] = t[2];
	
		r[0] = r[1];
		r[1] = r[2];
	}


    
	// Check GCD
	if(r[0] != 0x01)
    	    return 0;

	return static_cast<uint8_t>(t[0]);
}
