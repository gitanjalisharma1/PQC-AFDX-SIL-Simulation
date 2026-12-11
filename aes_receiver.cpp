#include <iostream>
#include <vector>
#include <chrono>
#include <fstream>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <cstring>

int main() {
    // Setup UDP Socket
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    int opt = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in local_addr;
    memset(&local_addr, 0, sizeof(local_addr));
    local_addr.sin_family = AF_INET;
    local_addr.sin_port = htons(50000);
    local_addr.sin_addr.s_addr = INADDR_ANY;
    bind(sock, (struct sockaddr*)&local_addr, sizeof(local_addr));

    // Setup CSV Logging
    std::ofstream log("aes_verify_log.csv");
    log << "seq_num,verify_us\n";

    // Hardcoded keys to match Sender
    unsigned char key[16] = {0x01, 0x02, 0x03, 0x04};
    unsigned char iv[12] = {0x0A, 0x0B, 0x0C, 0x0D};
    
    unsigned char udp_packet[33];
    unsigned char ciphertext[17];
    unsigned char tag[16];
    unsigned char decrypted[17];

    std::cout << "[AES Node B] Listening for AES-CCM frames...\n";

    for (int seq = 1; seq <= 1000; seq++) {
        recv(sock, udp_packet, 33, 0);

        // Unpack UDP Payload
        std::copy(udp_packet, udp_packet + 17, ciphertext);
        std::copy(udp_packet + 17, udp_packet + 33, tag);

        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        int len;

        // --- START VERIFICATION TIMER ---
        auto start = std::chrono::high_resolution_clock::now();

        EVP_DecryptInit_ex(ctx, EVP_aes_128_ccm(), NULL, NULL, NULL);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_SET_IVLEN, 12, NULL);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_SET_TAG, 16, tag);
        EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv);
        EVP_DecryptUpdate(ctx, NULL, &len, NULL, 17);
        
        int ret = EVP_DecryptUpdate(ctx, decrypted, &len, ciphertext, 17);
        
        auto end = std::chrono::high_resolution_clock::now();
        // --- END TIMER ---

        EVP_CIPHER_CTX_free(ctx);

        if (ret > 0) {
            long duration = std::chrono::duration_cast<std::chrono::microseconds>(end - start).count();
            log << seq << "," << duration << "\n";
            if (seq % 100 == 0) std::cout << "Verified Frame #" << seq << "\n";
        } else {
            std::cout << "Verification FAILED on Frame #" << seq << "\n";
        }
    }

    std::cout << "[AES Node B] Pipeline Complete.\n";
    close(sock);
    return 0;
}