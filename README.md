## 🛡️ File_Encryption_Program

![C++](https://img.shields.io/badge/C%2B%2B-17%2F20-blue.svg) ![Security](https://img.shields.io/badge/Security-Cryptography-red.svg) ![Platform](https://img.shields.io/badge/Platform-Linux%20%2F%20Windows-lightgrey.svg)![Version](https://img.shields.io/badge/version-1.1.2-blue.svg)


**File_Encryption_Program**은 C++을 사용하여 고성능 암호화 및 복호화 기능을 제공하는 시스템 프로그래밍 프로젝트입니다. 블록 암호 알고리즘(3DES)을 직접 구현하였으며, 멀티스레딩를 적용했습니다.

## 🚀 Key Features

* **Symmetric-Key Cryptography**: 
    * **DES & 3DES** 알고리즘 구현.
    * **운영 모드 (Operation Mode)** 를 지원하여 블록 암호의 안전한 운용 가능.
* **Performance Optimization**: 
    * `std::thread`를 활용한 병렬 처리를 통해 대용량 파일 암호화 시 CPU 자원을 효율적으로 사용합니다. (not yet)
* **System-Level Programming**: 
    * 비트 단위 연산(Bitwise Operations)과 메모리 관리를 최적화하여 암호화 성능을 극대화했습니다.
    * 파일 입출력 스트림을 활용한 안정적인 데이터 핸들링을 구현했습니다.

## 🛠️ Tech Stack

* **Language**: C++ 17 이상
* **Concepts**: Cryptography, Multi-threading, Bit Manipulation, File I/O
* **Environment**: Linux / GCC (C++ 표준 라이브러리 기반)

## 📂 Project Structure

```text
.
File_Encryption_Program/
├── .gitignore
├── CMakeLists.txt
├── README.md
├── main.cpp                        # 프로그램 진입점 및 CLI 인터페이스
├── include/
│   ├── cryptologic/
│   │   ├── crypto.h                # 암호 알고리즘 Base
│   │   ├── DES/
│   │   │   ├── DES.h               # DES 메인 구조 (IP, Key Scheduling, FP, etc...)
│   │   │   ├── Triple_DES.h        # 3DES 구조 (DES 객체)
│   │   │   └── feistel.h           # feistel 구조
│   │   ├── HASH/
│   │   │   ├── hash.h              # hash 함수 구조
│   │   │   └── HES/
│   │   │       └── HES.h           # DES 기반 hash 함수
│   │   └── mode/
│   │       └── mode.h              # 블럭 암호 Operation Mode Base
│   │          └── op_mode/
│   │              ├── ECB.h        # Electric CodeBook mode
│   │              ├── CFB.h        # Cipher FeedBack mode
│   │              ├── CBC.h        # Chain Block Chaining mode
│   │              ├── OFB.h        # Ouput FeedBack mode
│   │              └── CTR.h        # CounTeR mode
│   └── interface/
│       ├── menu.h                  # 메뉴 출력 & 색 지정
│       └── thread_queue.h          # 멀티스레딩 queue
├── src/
│   ├── cryptologic/
│   │   ├── DES/
│   │   │   ├── DES.cpp
│   │   │   ├── Triple_DES.cpp
│   │   │   └── feistel.cpp
│   │   ├── HASH/
│   │   │   └── HES/
│   │   │       └── HES.cpp
│   │   └── mode/
│   │       └── mode.cpp              
│   │          └── op_mode/
│   │              ├── ECB.cpp        
│   │              ├── CFB.cpp        
│   │              ├── CBC.cpp        
│   │              ├── OFB.cpp        
│   │              └── CTR.h        
│   └── interface/
│       └── menu.cpp
└── test_generator/
    ├── des_test.cpp                # DES test-vector testor    
    └── random_byte_generator.cpp   # 랜덤 input 생성기

```

## 💻 Usage
**빌드 방법**

    [Main & Test Program]

    cmake 실행
    cmake -S . -B build

    make 실행
    make -C build
 
   
**실행 예시**

1. 파일 암호화 
./build/File_Encryption_Program

2. 테스트 파일 생성 (KB 단위)
./[file_name] [file_size]

## 📝 Implementation Details
 * Bit-level Accuracy: DES의 초기 치환(IP), 선택 치환(PC-1, PC-2) 등 복잡한 비트 연산을 정확하게 구현하기 위해 비트셋 연산을 최적화했습니다.
 * Thread-Safe Design: 멀티스레드 환경에서 데이터 경합을 방지하고 작업 처리 속도를 높이기 위해 파일을 블록 단위로 분할하여 병렬로 처리합니다.
 * Padding Mechanism: 데이터 블록 크기를 맞추기 위한 PKCS#7 패딩 기법을 적용하여 가변 길이 파일에 대한 호환성을 확보했습니다.

## ⚠️ Disclaimer
본 프로그램은 교육 및 연구 목적으로 제작되었으며, 실제 운영 환경에서 매우 민감한 보안 데이터를 다룰 경우에는 검증된 오픈소스 암호화 라이브러리(예: OpenSSL) 사용을 권장합니다.
