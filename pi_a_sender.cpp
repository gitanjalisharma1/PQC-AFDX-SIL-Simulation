#include <iostream>
#include <cstring>
#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #pragma comment(lib, "ws2_32.lib") // Tell MSVC to link the network library
    typedef int socklen_t;
    typedef int ssize_t;
#else
    #include <sys/socket.h>
    #include <arpa/inet.h>
    #include <unistd.h>
#endif
#include <chrono>
#include <thread>
#include <vector>
#include <fstream>
#include <array>
#include <fcntl.h>

#include "afdx_frame.hpp"
#include "crypto_layer.hpp"

// AFDX Network Constants
constexpr const char* PI_B_IP = "127.0.0.1"; 
constexpr int AFDX_UDP_PORT = 50000;
constexpr int BAG_MS = 10; // Bandwidth Allocation Gap (10 milliseconds)
constexpr int C2_UDP_PORT = 50002; // <-- ADDED: The port Python bridge will send commands to

int main() {
    std::cout << "[SYSTEM] Booting Sensor Node A...\n";
    #ifdef _WIN32
    // Windows requires socket systems to be turned on manually
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        std::cerr << "[FATAL] Windows Sockets failed to start.\n";
        return -1;
    }
    #endif
    // Open a CSV log file for WCET data (Fixed: Moved inside scope)
    std::ofstream wcet_log("wcet_sign_log.csv");
    wcet_log << "seq_num,sign_us\n";  // header row

    // 1. Initialize the Hardware Socket (The UDP Virtual Link)
    int sock = socket(AF_INET, SOCK_DGRAM, 0);//AF_INET: Address family of IPv4, SOCK_DGRAM: UDP protocol
    if (sock < 0) {
        std::cerr << "[FATAL] Failed to open physical socket.\n"; //Character error, will flush out the output even if the program crashes.
        return -1; //Command sent back to the OS about the failure of the system to boot.
    }
    // <-- ADDED: Bind the socket so the Python bridge knows where to route C2 commands
    struct sockaddr_in local_addr;
    memset(&local_addr, 0, sizeof(local_addr));
    local_addr.sin_family = AF_INET;
    local_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    local_addr.sin_port = htons(C2_UDP_PORT);
    if (bind(sock, (struct sockaddr*)&local_addr, sizeof(local_addr)) < 0) {
        std::cerr << "[FATAL] Failed to bind C2 socket.\n";
        return -1;
    }

    struct sockaddr_in dest_addr; //sock_addr_in: Contains the IP and the port for the UDP protocol
    memset(&dest_addr, 0, sizeof(dest_addr)); //The memset command sets the memory addresses of dest_addr to 0,
                                                //till the size of the dest_addr so that it doesn't overwrite other
    dest_addr.sin_family = AF_INET;
    dest_addr.sin_port = htons(AFDX_UDP_PORT); // Set the port name
    inet_pton(AF_INET, PI_B_IP, &dest_addr.sin_addr);// Converts the text IP in the binary format and store it

    // 2. Initialize the DO-326A Quantum Security Engine
    CryptoLayer crypto;
    if (!crypto.init()) {
        std::cerr << "[FATAL] ML-DSA Hardware Engine failed to initialize.\n";
        return -1;
    }
    
    std::cout << "[SYSTEM] ML-DSA Engine Online. Generating Telemetry...\n";

    // =====================================================================
    // ---> INSERTION POINT: THE ML-KEM PRE-FLIGHT HANDSHAKE <---
    // =====================================================================
    std::cout << "[KEM-HANDSHAKE] Waking up Node B...\n";
    
    // 1. Send a 1-byte ping so Node B knows where we are
    uint8_t wake_ping[1] = { 0xFF };
    sendto(sock, (char*)wake_ping, 1, 0, (struct sockaddr*)&dest_addr, sizeof(dest_addr));

    // 2. Wait to catch Node B's Public Key
    std::array<uint8_t, MLKEM_768_PUB_KEY_SIZE> peer_pub_key;
    socklen_t dest_len = sizeof(dest_addr);
    recvfrom(sock, (char*)peer_pub_key.data(), MLKEM_768_PUB_KEY_SIZE, 0, 
            (struct sockaddr*)&dest_addr, &dest_len);
    
    std::cout << "[KEM-HANDSHAKE] Public Key acquired. Encapsulating secret...\n";

    // 3. Generate the Shared Secret and lock it in the Ciphertext vault
    crypto.set_kem_peer_pub_key(peer_pub_key);
    CryptoLayer::KemResult kem_result;
    
    if (crypto.encapsulate(kem_result)) {
        // 4. Blast the locked vault back across the ethernet cable
        sendto(sock, (char*)kem_result.ciphertext.data(), MLKEM_768_CIPHERTEXT_SIZE, 0, 
              (struct sockaddr*)&dest_addr, sizeof(dest_addr));
        
        std::cout << "[KEM-HANDSHAKE] SUCCESS! Ciphertext transmitted.\n";
        std::cout << "-> Shared Secret locked in RAM. Entering flight loop.\n======================\n";
        std::this_thread::sleep_for(std::chrono::milliseconds(50)); // ADDED: Tiny delay to prevent UDP buffer collision
        // NEW: Send our ML-DSA public key to B so it can verify our frame signatures.
        // This must happen AFTER the KEM handshake, on the same socket.
        sendto(sock,
               (char*)crypto.dsa_public_key().data(),
               MLDSA_65_PUB_KEY_SIZE,
               0,
               (struct sockaddr*)&dest_addr,
               sizeof(dest_addr));
        std::cout << "[KEM-HANDSHAKE] DSA public key sent to Node B.\n";
    } else {
        std::cerr << "[FATAL] ML-KEM Encapsulation Failed. Halting boot sequence.\n";
        return -1;
    }
    // =====================================================================
    // ---> END OF ML-KEM HANDSHAKE <---
    // =====================================================================
    
// =====================================================================
    // ---> ML-KEM-768 ENCAPSULATION BENCHMARK (separate from the live handshake) <---
    // =====================================================================
    std::ofstream kem_encaps_log("wcet_encaps_log.csv");
    kem_encaps_log << "iteration,encaps_us\n";
    for (int i = 1; i <= 1000; i++) {
        CryptoLayer::KemResult bench_result;
        auto start = std::chrono::steady_clock::now();
        crypto.encapsulate(bench_result);
        auto end = std::chrono::steady_clock::now();
        auto encaps_us = std::chrono::duration_cast<std::chrono::microseconds>(end - start).count();
        kem_encaps_log << i << "," << encaps_us << "\n";
    }
    kem_encaps_log.close();
    std::cout << "[BENCHMARK] ML-KEM-768 encapsulation benchmark complete (1000 iterations).\n";
    // <-- ADDED: Flip socket to non-blocking so the flight loop runs at true speed
#ifndef _WIN32
    int flags = fcntl(sock, F_GETFL, 0);
    fcntl(sock, F_SETFL, flags | O_NONBLOCK);
#endif

    // 3. The Flight Data Variables
    double base_aoa = 3.0;       // The true physical Angle of Attack
    double drift_attack = 0.0;   // The malicious offset
    uint32_t sequence_number = 1;

    bool IS_CYBERATTACK_ACTIVE = false;

    // 4. The Real-Time Flight Loop
    for (int i = 0; i < 1000; i++) {
        
        // <-- ADDED: Listen for the 1-byte WebSocket trigger from Python
        uint8_t c2_cmd[1];
        struct sockaddr_in c2_addr;
        socklen_t c2_len = sizeof(c2_addr);
        ssize_t bytes_recv = recvfrom(sock, (char*)c2_cmd, 1, 0, (struct sockaddr*)&c2_addr, &c2_len);
        
        if (bytes_recv > 0) {
            IS_CYBERATTACK_ACTIVE = (c2_cmd[0] == 1);
            std::cout << "\n[C2 ALERT] Cyberattack injected: " << (IS_CYBERATTACK_ACTIVE ? "TRUE" : "FALSE") << "\n\n";
            if (!IS_CYBERATTACK_ACTIVE) drift_attack = 0.0; // Reset drift if attack is turned off
        }

        // --- INJECT THE THREAT ---
        // Every frame, the attacker secretly adds 0.01 degrees. 
        // This is too small for a rate-of-change monitor to catch.
        if (IS_CYBERATTACK_ACTIVE) {
            drift_attack += 0.01; 
        }
        double corrupted_aoa = base_aoa + drift_attack;

        // Convert the double into raw electrical bytes for the AFDX payload
        uint8_t payload_bytes[sizeof(double)];//long 64-bit(8 bytes)integer is broken down into 8 packets each on 1 byte
        std::memcpy(payload_bytes, &corrupted_aoa, sizeof(double));//memcpy:memory copy

        // Create the rigid AFDX Frame
        AFDXFrame frame(
            101,                  // Virtual Link ID
            sequence_number++,    // Sequence Number
            BAG_MS,               // BAG value
            payload_bytes,        // The corrupted sensor data
            sizeof(double),       // Payload length
            0.0                   // Timestamp (simplified for this test)
        );

        // --- THE WCET TIMING HOOK ---
        // We use steady_clock because it interacts directly with the CPU's crystal oscillator, 
        // completely ignoring Linux OS time syncs (NTP), guaranteeing true WCET.
        auto start = std::chrono::steady_clock::now();
        
        // The mathematical signature is stamped onto the frame here
        crypto.sign_frame(frame);
        
        auto end = std::chrono::steady_clock::now();
        auto wcet_us = std::chrono::duration_cast<std::chrono::microseconds>(end - start).count();
         
        // --- NETWORK TRANSMISSION ---
       // Serialise header + payload + signature
        std::array<uint8_t, MAX_FRAME_BUFFER> tx_buffer;
        size_t bytes_to_send = frame.to_bytes(tx_buffer);

        sendto(sock,
               (char*)tx_buffer.data(),
               bytes_to_send,
               0,
               (struct sockaddr*)&dest_addr,
               sizeof(dest_addr));

        // Output the intelligence data to the terminal
        std::cout << "Seq: " << frame.seq_num
                  << " | Tx AoA: " << corrupted_aoa
                  << " | ML-DSA Sign Time: " << wcet_us << " us\n";
        wcet_log << frame.seq_num << "," << wcet_us << "\n";
        // --- THE DETERMINISTIC BAG ENFORCER ---
        // AFDX requires strict time gaps between packets. We force the thread to sleep 
        // to simulate the physical constraints of an ARINC 664 network switch.
        std::this_thread::sleep_for(std::chrono::milliseconds(BAG_MS));
    }

   #ifdef _WIN32
    closesocket(sock);
    WSACleanup();
#else
    close(sock);
#endif
std::cout << "[SYSTEM] Telemetry transmission complete.\n";
    
    return 0;
}
   