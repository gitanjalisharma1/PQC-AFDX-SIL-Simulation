#include <iostream>
#include <cstring>
#include <thread>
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
#include <array>
#include <fstream>

#include "afdx_frame.hpp"
#include "crypto_layer.hpp"

// AFDX Network Constants
constexpr int AFDX_UDP_PORT = 50000;
constexpr int BRIDGE_UDP_PORT = 50001; // <-- ADDED: The port the Python Telemetry Bridge is listening on
int main() {
    std::cout << "[SYSTEM] Booting Flight Control Node B (Receiver)...\n";

    #ifdef _WIN32
    // Windows requires socket systems to be turned on manually
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        std::cerr << "[FATAL] Windows Sockets failed to start.\n";
        return -1;
    }
    #endif

    // 1. Initialize the Hardware Socket (The Catcher's Mitt)
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        std::cerr << "[FATAL] Failed to open physical socket.\n";
        return -1;
    }

    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY; // Listen on all network interfaces
    server_addr.sin_port = htons(AFDX_UDP_PORT);

    if (bind(sock, (const struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        std::cerr << "[FATAL] Failed to bind to AFDX port.\n";
        return -1;
    }

    // 2. Initialize the DO-326A Quantum Security Engine
    CryptoLayer crypto;
    if (!crypto.init()) {
        std::cerr << "[FATAL] ML-DSA Hardware Engine failed to initialize.\n";
        return -1;
    }

    std::cout << "[SYSTEM] ML-DSA Engine Online. Listening for Telemetry...\n";

    // =========================================================
    // ML-KEM + ML-DSA PRE-FLIGHT HANDSHAKE
    // =========================================================
    std::cout << "[KEM-HANDSHAKE] Waiting for Node A ping...\n";

    // We need a temporary buffer to receive the 1-byte ping from A,
    // and we also need to know A's IP address so we can reply to it.
    std::array<uint8_t, MLKEM_768_PUB_KEY_SIZE> handshake_buf;
    struct sockaddr_in sender_addr;
    socklen_t sender_len = sizeof(sender_addr);

    // Step 1: Block until we receive A's wake ping (1 byte, value 0xFF)
    recvfrom(sock, (char*) handshake_buf.data(), 1, 0,
             (struct sockaddr*)&sender_addr, &sender_len);
    std::cout << "[KEM-HANDSHAKE] Ping received from Node A.\n";

    // Step 2: Send our KEM public key back to A so it can encapsulate
    sendto(sock,
           (char*)crypto.kem_public_key().data(),
           MLKEM_768_PUB_KEY_SIZE,
           0,
           (struct sockaddr*)&sender_addr,
           sender_len);
    std::cout << "[KEM-HANDSHAKE] KEM Public Key sent to Node A.\n";

    // Step 3: Receive the ciphertext vault from A and decapsulate it
    // to derive the shared secret
    std::array<uint8_t, MLKEM_768_CIPHERTEXT_SIZE> ciphertext_buf;
    recvfrom(sock, (char*)ciphertext_buf.data(), MLKEM_768_CIPHERTEXT_SIZE, 0,
             (struct sockaddr*)&sender_addr, &sender_len);

    std::array<uint8_t, MLKEM_768_SHARED_SECRET_SIZE> shared_secret;
    if (!crypto.decapsulate(ciphertext_buf, shared_secret)) {
        std::cerr << "[FATAL] ML-KEM Decapsulation failed. Cannot establish session.\n";
        return -1;
    }
    std::cout << "[KEM-HANDSHAKE] Shared secret derived. Session secured.\n";
// =====================================================================
    // ---> ML-KEM-768 DECAPSULATION BENCHMARK (separate from the live handshake) <---
    // =====================================================================
    std::ofstream kem_decaps_log("wcet_decaps_log.csv");
    kem_decaps_log << "iteration,decaps_us\n";
    for (int i = 1; i <= 1000; i++) {
        std::array<uint8_t, MLKEM_768_SHARED_SECRET_SIZE> bench_secret;
        auto start = std::chrono::steady_clock::now();
        crypto.decapsulate(ciphertext_buf, bench_secret);
        auto end = std::chrono::steady_clock::now();
        auto decaps_us = std::chrono::duration_cast<std::chrono::microseconds>(end - start).count();
        kem_decaps_log << i << "," << decaps_us << "\n";
    }
    kem_decaps_log.close();
    std::cout << "[BENCHMARK] ML-KEM-768 decapsulation benchmark complete (1000 iterations).\n";
    // Step 4: Receive Node A's ML-DSA public key so we can verify its frames.
    // Without this, verify_frame() uses our own key and always fails.
    std::ofstream wcet_log("wcet_verify_log.csv");
    wcet_log << "seq_num,verify_us\n";
    std::array<uint8_t, MLDSA_65_PUB_KEY_SIZE> peer_dsa_pub;
    recvfrom(sock, (char*)peer_dsa_pub.data(), MLDSA_65_PUB_KEY_SIZE, 0,
             (struct sockaddr*)&sender_addr, &sender_len);
    crypto.set_peer_dsa_public_key(peer_dsa_pub);
    std::cout << "[KEM-HANDSHAKE] Node A DSA key loaded. Verification armed.\n";
    std::cout << "======================\n";
    // =========================================================
    // END OF HANDSHAKE — Frame loop begins
    // =========================================================
    // <-- ADDED: Setup the Python Bridge address for telemetry forwarding
    struct sockaddr_in bridge_addr;
    memset(&bridge_addr, 0, sizeof(bridge_addr));
    bridge_addr.sin_family = AF_INET;
    bridge_addr.sin_port = htons(BRIDGE_UDP_PORT);
    inet_pton(AF_INET, "127.0.0.1", &bridge_addr.sin_addr);

    // --- STATE VARIABLES FOR REPLAY DETECTION ---
    uint32_t last_seq = 0;
    uint64_t replay_window = 0;
    std::array<uint8_t, MAX_FRAME_BUFFER> rx_buffer;

    // 3. The Flight Control Loop
    while (true) {
        // Wait for incoming electrical bytes from the wire
        ssize_t bytes_received = recvfrom(sock,(char*) rx_buffer.data(), MAX_FRAME_BUFFER, 0, nullptr, nullptr);
        
        if (bytes_received < 0) continue;

        // Reconstruct the C++ Object from the raw network bytes using your new function
        AFDXFrame received_frame;
        if (!received_frame.from_bytes(rx_buffer, static_cast<size_t>(bytes_received), sizeof(double))) {            continue; // Buffer was too small or corrupt
        }

        // --- REPLAY ATTACK DETECTION ---
        uint32_t incoming_seq = received_frame.seq_num;

        if (incoming_seq <= last_seq) {
            // Sequence is old — check if it falls within our 64-frame window
            uint32_t age = last_seq - incoming_seq;
            if (age >= 64) {
                std::cerr << "[REPLAY] Frame too old (seq=" << incoming_seq << "). Dropping.\n";
                continue;
            }
            // Check if this exact sequence number was already seen
            if (replay_window & (1ULL << age)) {
                std::cerr << "[REPLAY] Duplicate frame detected (seq=" << incoming_seq << "). Dropping.\n";
                continue;
            }
            // Mark it as seen
            replay_window |= (1ULL << age);
        } else {
            // Sequence is newer — advance the window
            uint32_t advance = incoming_seq - last_seq;
            if (advance >= 64) replay_window = 0;  // full reset if jumped far ahead
            else replay_window <<= advance;
            replay_window |= 1ULL;  // mark current position as seen
            last_seq = incoming_seq;
        }

        // --- THE WCET TIMING HOOK (VERIFICATION) ---
        auto start = std::chrono::steady_clock::now();
        
        // The Firewall: Mathematically verify the quantum signature
        bool is_authentic = crypto.verify_frame(received_frame);
        
        auto end = std::chrono::steady_clock::now();
        auto wcet_us = std::chrono::duration_cast<std::chrono::microseconds>(end - start).count();
        
        // Log the timing
        wcet_log << incoming_seq << "," << wcet_us << "\n";

        // --- THE INTELLIGENCE ROUTING ---
        // Extract the raw AoA regardless of authenticity so the dashboard can visualize the attack
        double current_aoa;
        std::memcpy(&current_aoa, received_frame.payload.data(), sizeof(double));
        uint8_t tamper_flag = is_authentic ? 0 : 1; // 0 = Clean, 1 = Tampered

        if (is_authentic) {
            // The signature is valid. The data is physically safe to use.
            std::cout << "[PASS] Frame Verified. ML-DSA Verify Time: " << wcet_us 
                      << " us | Safe AoA: " << current_aoa << "\n";
            
            // TODO: Pipe safe_aoa to MATLAB via a separate UDP socket
        } else {
            // Catches changes made after signing, not bad data signed at the source.
            // The signature broke. The attacker tampered with the payload.
            std::cerr << "[CRITICAL WARNING] FRAME REJECTED! Quantum Signature Invalid.\n";
            std::cerr << "-> Triggering FCC Fallback Mode. Ignoring tampered sensor data.\n";
        }

        // <-- ADDED: Pack and Broadcast binary results to the Python bridge
        #pragma pack(push, 1) // Force 1-byte alignment to perfectly match Python's Little-Endian struct parsing
        struct BridgePayload {
            double aoa;
            uint32_t sequence;
            uint32_t wcet;
            uint8_t tamper_flag;
        } bridge_msg;
        #pragma pack(pop)

        bridge_msg.aoa = current_aoa;
        bridge_msg.sequence = incoming_seq;
        bridge_msg.wcet = static_cast<uint32_t>(wcet_us);
        bridge_msg.tamper_flag = tamper_flag;

        sendto(sock, (char*)&bridge_msg, sizeof(bridge_msg), 0, 
               (struct sockaddr*)&bridge_addr, sizeof(bridge_addr));
    } // End of while(true) loop

    #ifdef _WIN32
    closesocket(sock);
    WSACleanup();
#else
    close(sock);
#endif
    
    return 0;
 }
   