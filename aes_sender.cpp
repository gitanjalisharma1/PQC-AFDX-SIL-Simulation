#include <iostream>
#include <vector>
#include <chrono>
#include <fstream>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <openssl/evp.h>

int main() {
    // Setup UDP Socket
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in dest_addr;
    dest_addr.sin_family = AF_INET;
    dest_addr.sin_port = htons(50000); // Standard Flight Pipe Port
    inet_pton(AF_INET, "127.0.0.1", &dest_addr.sin_addr);

    // Setup CSV Logging
    std::ofstream log("aes_sign_log.csv");
    log << "seq_num,sign_us\n";

    // Standard AES Key and IV (Hardcoded for benchmarking)
    unsigned char key[16] = {0x01, 0x02, 0x03, 0x04}; 
    unsigned char iv[12] = {0x0A, 0x0B, 0x0C, 0x0D};
    
    // 17-byte AFDX Payload (Matches your struct size)
    unsigned char plaintext[17] = {0xFF}; 
    unsigned char ciphertext[17];
    unsigned char tag[16]; // AES-CCM Auth Tag
    unsigned char udp_packet[33]; // Ciphertext(17) + Tag(16)

    std::cout << "[AES Node A] Starting 1000 frame transmission...\n";

    for (int seq = 1; seq <= 1000; seq++) {
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        int len;

        // --- START ENCRYPTION TIMER ---
        auto start = std::chrono::high_resolution_clock::now();

        EVP_EncryptInit_ex(ctx, EVP_aes_128_ccm(), NULL, NULL, NULL);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_SET_IVLEN, 12, NULL);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_SET_TAG, 16, NULL);
        EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv);
        EVP_EncryptUpdate(ctx, NULL, &len, NULL, 17);
        EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, 17);
        EVP_EncryptFinal_ex(ctx, ciphertext + len, &len);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_GET_TAG, 16, tag);

        auto end = std::chrono::high_resolution_clock::now();
        // --- END TIMER ---

        EVP_CIPHER_CTX_free(ctx);

        long duration = std::chrono::duration_cast<std::chrono::microseconds>(end - start).count();
        log << seq << "," << duration << "\n";

        // Pack and send over UDP
        std::copy(ciphertext, ciphertext + 17, udp_packet);
        std::copy(tag, tag + 16, udp_packet + 17);
        sendto(sock, udp_packet, 33, 0, (struct sockaddr*)&dest_addr, sizeof(dest_addr));

        usleep(10000); // 10ms BAG
    }
    
    std::cout << "[AES Node A] Transmission Complete.\n";
    close(sock);
    return 0;
}