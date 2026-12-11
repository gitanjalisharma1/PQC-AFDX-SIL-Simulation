cmake_minimum_required(VERSION 3.10)
project(pqc_afdx_sil CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(liboqs REQUIRED)
find_package(OpenSSL REQUIRED)

# Node A (sensor) and Node B (flight control computer)
add_executable(pi_a_sender pi_a_sender.cpp afdx_frame.cpp crypto_layer.cpp)
target_link_libraries(pi_a_sender PRIVATE OQS::oqs)
add_executable(pi_b_receiver pi_b_receiver.cpp afdx_frame.cpp crypto_layer.cpp)
target_link_libraries(pi_b_receiver PRIVATE OQS::oqs)

# AES-CCM baseline
add_executable(aes_sender aes_sender.cpp)
target_link_libraries(aes_sender PRIVATE OpenSSL::Crypto)
add_executable(aes_receiver aes_receiver.cpp)
target_link_libraries(aes_receiver PRIVATE OpenSSL::Crypto)
