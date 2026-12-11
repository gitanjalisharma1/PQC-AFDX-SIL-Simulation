# Post-quantum authentication on a simulated AFDX link

Software-in-the-loop simulation of an AFDX (ARINC 664) virtual link in C++17.
Two nodes talk over UDP. Frames are signed with ML-DSA-65 and sent every 10 ms (the BAG).
ML-KEM-768 is used for the start-up key exchange.

## Build (Linux or WSL)

Needs CMake, a C++17 compiler, OpenSSL and [liboqs](https://github.com/open-quantum-safe/liboqs).

```bash
cmake -S . -B build
cmake --build build
```

## Run

Start the receiver first, in its own terminal.

```bash
./build/pi_b_receiver
./build/pi_a_sender
```

Stop the receiver with Ctrl+C. Timing logs are written as CSV files.

The AES-CCM baseline runs the same way with `aes_receiver` and `aes_sender`.

## Limits

- This is a simulation over UDP, not real AFDX hardware.
- A signature cannot detect bad data that is corrupted before signing.
- Public keys are exchanged without authentication, so a man in the middle is possible.
- The ML-KEM shared secret is derived but not used yet.
- The replay window updates before the signature check, so a forged sequence number can block real frames.
- AES-CCM uses a fixed key and nonce. This is for benchmarking only and is not secure.
- AES timings are too small for the microsecond timer to measure reliably.
