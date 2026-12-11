#pragma once
#include <cstdint>
#include <array>
#include "afdx_frame.hpp"

// FIPS Standard Sizes for bounds checking
constexpr size_t MLDSA_65_PUB_KEY_SIZE = 1952;
constexpr size_t MLDSA_65_SEC_KEY_SIZE = 4032;

constexpr size_t MLKEM_768_PUB_KEY_SIZE = 1184;
constexpr size_t MLKEM_768_SEC_KEY_SIZE = 2400;
constexpr size_t MLKEM_768_CIPHERTEXT_SIZE = 1088;
constexpr size_t MLKEM_768_SHARED_SECRET_SIZE = 32;

class CryptoLayer {
public:
    CryptoLayer(); //only declarations and are not officially created yet.
    ~CryptoLayer();

    // Initialization step (replaces constructor exceptions)
    bool init();

    // --- ML-DSA: frame authentication ---
    bool sign_frame(AFDXFrame& frame); //""There is a function named sign_frame 
    bool verify_frame(AFDXFrame& frame);//that works on an AFDX frame and returns whether the signing operation succeeded or failed.""
    //"This function expects an AFDXFrame object, and inside the function I'll refer to that object as frame."
    //AFDXFrame myFrame; → defines/creates an object.
    //AFDXFrame& frame → defines a parameter that will refer to an existing object.

    // --- ML-KEM: session key establishment ---
    struct KemResult {
        std::array<uint8_t, MLKEM_768_CIPHERTEXT_SIZE> ciphertext;
        std::array<uint8_t, MLKEM_768_SHARED_SECRET_SIZE> shared_secret;
    };
    
    bool encapsulate(KemResult& out_result);
    bool decapsulate(const std::array<uint8_t, MLKEM_768_CIPHERTEXT_SIZE>& ciphertext, 
                     std::array<uint8_t, MLKEM_768_SHARED_SECRET_SIZE>& out_secret);
   
    // NEW: Expose our KEM public key so Node B can receive it during handshake
    const std::array<uint8_t, MLKEM_768_PUB_KEY_SIZE>& kem_public_key() const { return kem_pub_; }

// NEW: Store peer's KEM public key before calling encapsulate()
    void set_kem_peer_pub_key(const std::array<uint8_t, MLKEM_768_PUB_KEY_SIZE>& peer_pub);   
    // Provide read-only access to public keys
    const std::array<uint8_t, MLDSA_65_PUB_KEY_SIZE>& dsa_public_key() const { return dsa_pub_; } //const before std::array means the caller cannot modify the returned key.
    //The const after () means the function itself cannot modify the object's data members.
    void set_peer_dsa_public_key(const std::array<uint8_t, MLDSA_65_PUB_KEY_SIZE>& peer_pub);

private:
    bool is_initialized_;

    // Opaque pointers for liboqs structs
    void* dsa_sig_ = nullptr;     //null pointer which doesn't know where is it pointing to 
    void* kem_ = nullptr;         //defined later in .cpp file where they know what they are pointing to but doesn't know the value 

    // Fixed-size memory for keys
    // NEW: Holds the peer's KEM public key for encapsulation
    std::array<uint8_t, MLKEM_768_PUB_KEY_SIZE> kem_peer_pub_;   
    std::array<uint8_t, MLDSA_65_PUB_KEY_SIZE> dsa_pub_;
    std::array<uint8_t, MLDSA_65_SEC_KEY_SIZE> dsa_sec_;
    std::array<uint8_t, MLKEM_768_PUB_KEY_SIZE> kem_pub_;
    std::array<uint8_t, MLKEM_768_SEC_KEY_SIZE> kem_sec_;

    std::array<uint8_t, MLDSA_65_PUB_KEY_SIZE> verify_pub_;

    // Prevent copying to maintain memory safety
    CryptoLayer(const CryptoLayer&) = delete; //this prevents creating a new element from an existing one(copy constructor)
    CryptoLayer& operator=(const CryptoLayer&) = delete;//this prevents copying of an object that already exists
};