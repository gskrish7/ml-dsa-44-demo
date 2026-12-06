# ML-DSA-44 Signing and Independent Verification POC

This C11 proof of concept generates ML-DSA-44 keys and signs binary payloads with OpenSSL 3.5, then verifies signatures with the portable C implementation in mldsa-native. The verifier is built without OpenSSL.

## Dependencies

- GCC and CMake
- **OpenSSL 3.5 or later** with ML-DSA-44 support. `keygen` and `sign_payload` use OpenSSL EVP APIs for ML-DSA-44 key generation, key serialization, and signing.
- **mldsa-native**, kept in `external/mldsa-native/`. `verify_payload` uses this third-party library for independent ML-DSA-44 verification and does not link against OpenSSL.

The checked out mldsa-native commit is recorded by `git -C external/mldsa-native rev-parse HEAD`. The source used for this POC was commit `311de386aba37aac7dbea4004b822f380fc2c5c6`.

## Build

```sh
cmake -S . -B build
cmake --build build
```

## Use

```sh
./build/keygen
./build/sign_payload keys/private_key.pem payload.bin signature.bin
./build/verify_payload keys/public_key.bin signature.bin payload.bin
```

Key generation writes PEM public/private keys and the 1312-byte packed public key used by mldsa-native. The private key is created with mode `0600`. Signing and verification use the empty ML-DSA context.

Successful verification prints `Verification: SUCCESS` and exits 0. Invalid signatures and errors exit nonzero.

Example output:

```text
Generated keys/private_key.pem, keys/public_key.pem, and keys/public_key.bin
Wrote 2420-byte signature to signature.bin
Verification: SUCCESS
```

## Interoperability checks

From the project root, run:

```sh
./test/run_tests.sh
```

The script configures CMake, cleans and rebuilds the project, then checks a valid binary payload, modified payload, wrong public key, modified signature, and empty payload. Expected output ends with five `PASS` lines. To choose the build parallelism, set `BUILD_JOBS`, for example `BUILD_JOBS=4 ./test/run_tests.sh`.

Confirm verifier independence:

```sh
ldd build/verify_payload
```

The output should not list `libcrypto` or `libssl`.

## Linux file access

The utilities use Linux/POSIX file calls directly: `open`, `read`, `write`, `close`, `fstat`, `fchmod`, and `mkdir`. They do not use `fopen`, `fclose`, or `system()`. Payloads are loaded into memory before signing and verification, as this is a focused POC.
