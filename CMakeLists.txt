cmake_minimum_required(VERSION 3.20)
project(ml_dsa_44_poc C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)

add_executable(keygen src/keygen.c)
target_link_libraries(keygen PRIVATE OpenSSL::Crypto)

add_executable(sign_payload src/sign_payload.c)
target_link_libraries(sign_payload PRIVATE OpenSSL::Crypto)

set(MLDSA_DIR "${CMAKE_CURRENT_SOURCE_DIR}/external/mldsa-native/mldsa")
if(NOT EXISTS "${MLDSA_DIR}/mldsa_native.c" OR NOT EXISTS "${MLDSA_DIR}/mldsa_native.h")
  message(FATAL_ERROR "mldsa-native source is missing from external/mldsa-native/mldsa")
endif()

add_library(mldsa_native_portable STATIC "${MLDSA_DIR}/mldsa_native.c")
target_include_directories(mldsa_native_portable PUBLIC "${MLDSA_DIR}")
target_compile_definitions(mldsa_native_portable PUBLIC MLD_CONFIG_NO_RANDOMIZED_API)

add_executable(verify_payload src/verify_payload.c)
target_link_libraries(verify_payload PRIVATE mldsa_native_portable)

