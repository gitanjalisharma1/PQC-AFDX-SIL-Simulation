#include "afdx_frame.hpp"
#include <cstring>
#include <sstream>
#include <iomanip>

AFDXFrame::AFDXFrame()// here default constructor is used so the values are already being set to zero, replacing the 
                     //garbage values at the start of the program 
    : vl_id(0), seq_num(0), bag_val(0), timestamp(0.0), 
      payload_len(0), sig_len(0), valid(false) {
    payload.fill(0);
    sig.fill(0);
}

AFDXFrame::AFDXFrame(uint16_t vl_id, uint32_t seq_num, uint32_t bag_val,
                     const uint8_t* payload_data, size_t data_len, double timestamp)
    : vl_id(vl_id), seq_num(seq_num), bag_val(bag_val),
      timestamp(timestamp), sig_len(0), valid(false) {
    
    // Bounds checking to prevent buffer overflow
    if (data_len > MAX_FRAME_BUFFER) {
        payload_len = MAX_FRAME_BUFFER;
    } else {
        payload_len = data_len;
    }
    
    std::memcpy(payload.data(), payload_data, payload_len); //(Destination, Source Address, Total Size)
    sig.fill(0);
}

size_t AFDXFrame::to_bytes(std::array<uint8_t, MAX_FRAME_BUFFER>& out_buffer) const { //the function to_bytes is being defined
    size_t offset = 0;

    auto push16 = [&](uint16_t v) {                 //this is the lambda function, the big numbers are being chopped off
        if (offset + 2 > MAX_FRAME_BUFFER) return;  //into smaller packets so they can be transported on the network line
        out_buffer[offset++] = (v >> 8) & 0xFF;     //">>": Bit shifting, & 0xFF: Bit AND : used to solve the Endian problem so that  
        out_buffer[offset++] = v & 0xFF;            //the computer uses it as it is and there is no corruption of the data
    };
    
    auto push32 = [&](uint32_t v) {
        if (offset + 4 > MAX_FRAME_BUFFER) return; //this line checks if starting from the offset I write 4 bytes more
        out_buffer[offset++] = (v >> 24) & 0xFF;   //will it cross the threshold, if yes then we abort it and return 1
        out_buffer[offset++] = (v >> 16) & 0xFF;
        out_buffer[offset++] = (v >>  8) & 0xFF;
        out_buffer[offset++] = v & 0xFF;
    };
    
    // Endian-safe double serialization via integer punning
    auto pushDouble = [&](double v) {               //here the double:means floating integer (decimals), so we can't chop them off like this
        if (offset + 8 > MAX_FRAME_BUFFER) return;  // rather it is converted into 64 bit temp intg and then choppedx`
        uint64_t tmp;
        std::memcpy(&tmp, &v, sizeof(double));
        out_buffer[offset++] = (tmp >> 56) & 0xFF;  // if a small number is present in the var, it would still be coverted into 8 bytes 
        out_buffer[offset++] = (tmp >> 48) & 0xFF;  //and rest of the space would be padded with zeroes
        out_buffer[offset++] = (tmp >> 40) & 0xFF;
        out_buffer[offset++] = (tmp >> 32) & 0xFF;
        out_buffer[offset++] = (tmp >> 24) & 0xFF;
        out_buffer[offset++] = (tmp >> 16) & 0xFF;
        out_buffer[offset++] = (tmp >>  8) & 0xFF;
        out_buffer[offset++] = tmp & 0xFF;
    };

    push16(vl_id);
    push32(seq_num);
    push32(bag_val);
    pushDouble(timestamp);

   
    
    // Safely copy payload into the serialization buffer
    if (offset + payload_len <= MAX_FRAME_BUFFER) {
        
        std::memcpy(out_buffer.data() + offset, payload.data(), payload_len);
        offset += payload_len;
    }
    if (offset + sig_len <= MAX_FRAME_BUFFER && sig_len > 0) {
        std::memcpy(out_buffer.data() + offset, sig.data(), sig_len);
        offset += sig_len;
    }
    
    return offset;
}

 bool AFDXFrame::from_bytes(const std::array<uint8_t, MAX_FRAME_BUFFER>& in_buffer,
                           size_t buffer_len, size_t known_payload_len) {
    // The header is always exactly 18 bytes:
    // vl_id(2) + seq_num(4) + bag_val(4) + timestamp(8) = 18
    const size_t HEADER_SIZE = 18;

    // Safety check: buffer must at least contain a header
    if (buffer_len < HEADER_SIZE) return false;

    size_t offset = 0;

    // Read vl_id: 2 bytes, big-endian
    vl_id = (static_cast<uint16_t>(in_buffer[offset]) << 8) | in_buffer[offset + 1];
    offset += 2;

    // Read seq_num: 4 bytes, big-endian
    seq_num = (static_cast<uint32_t>(in_buffer[offset])     << 24) |
              (static_cast<uint32_t>(in_buffer[offset + 1]) << 16) |
              (static_cast<uint32_t>(in_buffer[offset + 2]) <<  8) |
               static_cast<uint32_t>(in_buffer[offset + 3]);
    offset += 4;

    // Read bag_val: 4 bytes, big-endian
    bag_val = (static_cast<uint32_t>(in_buffer[offset])     << 24) |
              (static_cast<uint32_t>(in_buffer[offset + 1]) << 16) |
              (static_cast<uint32_t>(in_buffer[offset + 2]) <<  8) |
               static_cast<uint32_t>(in_buffer[offset + 3]);
    offset += 4;

    // Read timestamp: 8 bytes via integer punning (same trick used in to_bytes)
    uint64_t tmp = 0;
    for (int i = 0; i < 8; ++i)
        tmp = (tmp << 8) | in_buffer[offset + i];
    std::memcpy(&timestamp, &tmp, sizeof(double));
    offset += 8;

    // Read payload
    payload_len = known_payload_len;
    if (offset + payload_len > buffer_len) return false;
    std::memcpy(payload.data(), in_buffer.data() + offset, payload_len);
    offset += payload_len;

    // Read signature — whatever bytes remain up to MLDSA_65_SIG_SIZE
    size_t remaining = buffer_len - offset;
    sig_len = std::min(remaining, MLDSA_65_SIG_SIZE);
    if (sig_len > 0)
        std::memcpy(sig.data(), in_buffer.data() + offset, sig_len);

    valid = false; // will be set by verify_frame()
    return true;
}

//--------------------SILENT OPERATION--------------------------------------------//
//Only done in the backend and nothing is displayed on the screen
//std::string-> ties everything in the string
std::string AFDXFrame::repr() const {
    std::ostringstream oss; //pulling out a blank sheet of paper
    oss << "AFDXFrame(vl_id=" << vl_id
        << ", seq=" << seq_num
        << ", bag=" << bag_val << "ms"
        << ", ts=" << std::fixed << std::setprecision(3) << timestamp //std::fixed-> to give the numbers as it is instead of scientific notations
        << ", payload=" << payload_len << "B"                         //setprecision(3): means upto 3 decimal places, prevents data logging
        << ", sig=" << sig_len << "B"
        << ", valid=" << (valid ? "true" : "false") << ")";
    return oss.str(); //sealing and mailing it, it is done so the output is stored in the computer's RAM
                    }                    // it gets displayed in the log files