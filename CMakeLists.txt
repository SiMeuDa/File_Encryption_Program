cmake_minimum_required(VERSION 3.20)

project(File_Encryption_Program
    VERSION 1.0
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)


option(LOG "Enable logging features" OFF)

# ============================================================
# Main Program
# ============================================================

#if(LOG)
#	add_compile_options(-fsanitize=address)
#	add_link_options(-fsanitize=address)
#endif()

add_executable(File_Encryption_Program

    main.cpp

    # DES
    src/cryptologic/DES/DES.cpp
    src/cryptologic/DES/Triple_DES.cpp
    src/cryptologic/DES/feistel.cpp

    # Operation Modes
    src/cryptologic/mode/mode.cpp

    src/cryptologic/mode/op_mode/ECB.cpp
    src/cryptologic/mode/op_mode/CTR.cpp
    src/cryptologic/mode/op_mode/CBC.cpp
    src/cryptologic/mode/op_mode/CFB.cpp
    src/cryptologic/mode/op_mode/OFB.cpp

    # hash
    src/cryptologic/HASH/HASH.cpp
    src/cryptologic/HASH/HES/HES.cpp

    # interface
    src/interface/menu.cpp

)

if(LOG)
	target_compile_definitions(File_Encryption_Program PRIVATE LOG)
	target_compile_options(File_Encryption_Program PRIVATE -O0 -g) 
# -fsanitize=address)
else()
	target_compile_options(File_Encryption_Program PRIVATE -O3 -march=native)
endif()

target_include_directories(File_Encryption_Program
    PRIVATE
        ${PROJECT_SOURCE_DIR}/include
)


# ============================================================
# Random Input Generator
# ============================================================

add_executable(RG

	test_generator/random_byte_generator.cpp
)

# ============================================================
# Test Program
# ============================================================

add_executable(DES_testor
	# main
	test_generator/des_test.cpp
	
	# DES
    	src/cryptologic/DES/DES.cpp
	src/cryptologic/DES/Triple_DES.cpp
	src/cryptologic/DES/feistel.cpp
 
     	# Operation Modes
       	src/cryptologic/mode/mode.cpp

      	src/cryptologic/mode/op_mode/ECB.cpp
    	src/cryptologic/mode/op_mode/CTR.cpp
    	src/cryptologic/mode/op_mode/CBC.cpp
	src/cryptologic/mode/op_mode/CFB.cpp
	src/cryptologic/mode/op_mode/OFB.cpp
)


target_compile_options(DES_testor PRIVATE -O0 -g)

target_include_directories(DES_testor
    PRIVATE
        ${PROJECT_SOURCE_DIR}/include
)
