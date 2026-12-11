#pragma once
#include <cstdint>
#include <array>
#include <string>

// Industry Standard: Define absolute maximum bounds to avoid heap allocation.
// 8192 bytes allows for the maximum 1471-byte AFDX payload + 3309-byte signature + margins.
constexpr size_t MAX_FRAME_BUFFER = 8192;
constexpr size_t MLDSA_65_SIG_SIZE = 3309;

struct AFDXFrame {
    uint16_t vl_id;//unsigned integer for the positive value only so that the integer can take double the space
    //without overloading the memory
    uint32_t seq_num;
    uint32_t bag_val;
    double   timestamp;

    // Fixed-size arrays replace dynamic std::vector
    std::array<uint8_t, MAX_FRAME_BUFFER> payload;//array used instead of vector since we don't need dynamic memmory 
    //allocation
    size_t payload_len;//size_t assigns the max cpu length to this var

    std::array<uint8_t, MLDSA_65_SIG_SIZE> sig;
    size_t sig_len;

    bool valid;

    AFDXFrame();//Default Constructor
    
    // Instead of taking a std::vector, we pass a raw pointer and length for safety
    AFDXFrame(uint16_t vl_id, uint32_t seq_num, uint32_t bag_val,
              const uint8_t* payload_data, size_t data_len, double timestamp);//Parameterized Constructor
    //We need to constructors because it is the blueprint and diff files can use diff constructors as per their req.
    // NEW: Deserialise raw bytes back into a frame object — mirror of to_bytes()
// Returns false if the buffer is too short to contain a valid frame
    bool from_bytes(const std::array<uint8_t, MAX_FRAME_BUFFER>& in_buffer,
                size_t buffer_len, size_t known_payload_len); 
    size_t to_bytes(std::array<uint8_t, MAX_FRAME_BUFFER>& out_buffer) const;
    //size_t is the return type, the data is converted to bytes, the reference to max buffer is taken and stored in out_buffer
    //it is const so that no one of the data gets accidentally changed while this func is called

    std::string repr() const; //It now returns the data in the readable format
};