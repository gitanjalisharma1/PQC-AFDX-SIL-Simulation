#include "crypto_layer.hpp"
#include <oqs/oqs.h>
#include <oqs/sig.h>
#include <oqs/kem.h>
#include <cstring>
static OQS_SIG* get_sig(void* p) { return reinterpret_cast<OQS_SIG*>(p); }
static OQS_KEM* get_kem(void* p) { return reinterpret_cast<OQS_KEM*>(p); }
CryptoLayer::CryptoLayer() : is_initialized_(false), dsa_sig_(nullptr), kem_(nullptr) {//these are members initializer list
    dsa_pub_.fill(0);
    dsa_sec_.fill(0);
    kem_pub_.fill(0);      //Filled everything with 0
    kem_sec_.fill(0);
    verify_pub_.fill(0);
    kem_peer_pub_.fill(0);  // NEW: zero-fill peer KEM key slot
}

bool CryptoLayer::init() {
    if (is_initialized_) return true;
    OQS_init();

    // --- ML-DSA-65 ---
    OQS_SIG* sig = OQS_SIG_new("ML-DSA-65");//Create an ML-DSA-65 library and stores it into sig pointer
    if (!sig) return false;// if sig is null pointer, creation gets failed and the initialisation fails too
    dsa_sig_ = sig; //this stores newly created OQS_SIG object's address in sig pointer

    if (OQS_SIG_keypair(sig, dsa_pub_.data(), dsa_sec_.data()) != OQS_SUCCESS) {//generates a key pair
        return false;//if key generation fails, the function returns false
    }
    // Default to self-verify
    std::memcpy(verify_pub_.data(), dsa_pub_.data(), MLDSA_65_PUB_KEY_SIZE);//Copies all the elements from dsa array to verify array

    // --- ML-KEM-768 ---
    OQS_KEM* kem = OQS_KEM_new("ML-KEM-768");//Creates a pointer variable named kem
    if (!kem) return false;
    kem_ = kem;//Now that pointer is stored in the class member

    if (OQS_KEM_keypair(kem, kem_pub_.data(), kem_sec_.data()) != OQS_SUCCESS) {
        return false;
    }

    is_initialized_ = true;
    return true;
}

CryptoLayer::~CryptoLayer() { //Destructor being used to free the memory when the CryptoLayer was destroyed
    if (dsa_sig_) OQS_SIG_free(get_sig(dsa_sig_));//only makes the memory available again, some of the previous values may still be present in the computer's RAM
    if (kem_)     OQS_KEM_free(get_kem(kem_));
    
    // Securely wipe secret keys from memory
    OQS_MEM_cleanse(dsa_sec_.data(), MLDSA_65_SEC_KEY_SIZE); //This func is used to overwrite the memory func with zeros or another pattern
    OQS_MEM_cleanse(kem_sec_.data(), MLKEM_768_SEC_KEY_SIZE);
}

bool CryptoLayer::sign_frame(AFDXFrame& frame) {
    if (!is_initialized_) return false;

    OQS_SIG* signature_engine = get_sig(dsa_sig_); 
    
    // Use pre-allocated buffer instead of std::vector
    std::array<uint8_t, MAX_FRAME_BUFFER> msg_buffer; //creates storage
    size_t msg_len = frame.to_bytes(msg_buffer); // fills that storage and tell how much of it is being used

    size_t actual_sig_len = 0; //the actual length of this signature is initially set to 0

    //-------------------Pre defined function of the crypto library (OQS_SIG_sign)-------------------------//
    OQS_STATUS rc = OQS_SIG_sign( 
        signature_engine,
        frame.sig.data(), &actual_sig_len, //Using this ML-DSA signing object and my secret key, sign the message
        msg_buffer.data(), msg_len,        //stored in message_buffer, put the signature into frame.sig, and tell me how
        dsa_sec_.data()                   // long the signature is
    );

    if (rc != OQS_SUCCESS) return false;

    frame.sig_len = actual_sig_len;
    return true;
}

bool CryptoLayer::verify_frame(AFDXFrame& frame) {
    if (!is_initialized_ || frame.sig_len == 0) {
        frame.valid = false;
        return false;
    }

    OQS_SIG* sig = get_sig(dsa_sig_);
    
    std::array<uint8_t, MAX_FRAME_BUFFER> msg_buffer;
    size_t msg_len = frame.to_bytes(msg_buffer);
    msg_len -= frame.sig_len; // the signature covers header + payload only
//--------------------Pre defined crypto's library (OQS_SIG_verify)------------------------//
    OQS_STATUS rc = OQS_SIG_verify(
        sig,
        msg_buffer.data(), msg_len,
        frame.sig.data(), frame.sig_len,
        verify_pub_.data()
    );

    frame.valid = (rc == OQS_SUCCESS);
    return frame.valid;
}

bool CryptoLayer::encapsulate(KemResult& out_result) {
    if (!is_initialized_) return false;

    OQS_KEM* kem = get_kem(kem_);
    OQS_STATUS rc = OQS_KEM_encaps(
        kem,
        out_result.ciphertext.data(),
        out_result.shared_secret.data(),
        kem_peer_pub_.data()
    );

    return (rc == OQS_SUCCESS);
}

bool CryptoLayer::decapsulate(const std::array<uint8_t, MLKEM_768_CIPHERTEXT_SIZE>& ciphertext, 
                              std::array<uint8_t, MLKEM_768_SHARED_SECRET_SIZE>& out_secret) {
    if (!is_initialized_) return false;

    OQS_KEM* kem = get_kem(kem_);
    OQS_STATUS rc = OQS_KEM_decaps(
        kem,
        out_secret.data(),
        ciphertext.data(),
        kem_sec_.data()
    );

    return (rc == OQS_SUCCESS);
}

void CryptoLayer::set_kem_peer_pub_key(const std::array<uint8_t, MLKEM_768_PUB_KEY_SIZE>& peer_pub) {
    std::memcpy(kem_peer_pub_.data(), peer_pub.data(), MLKEM_768_PUB_KEY_SIZE);
}
void CryptoLayer::set_peer_dsa_public_key(const std::array<uint8_t, MLDSA_65_PUB_KEY_SIZE>& peer_pub) {
    std::memcpy(verify_pub_.data(), peer_pub.data(), MLDSA_65_PUB_KEY_SIZE);
}