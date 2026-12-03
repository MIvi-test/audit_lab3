cmake_minimum_required(VERSION 3.20)
project(unishop_bug_lab VERSION 0.2.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(ENABLE_SANITIZERS "Enable ASan and UBSan" OFF)
option(ENABLE_COVERAGE "Enable GCC coverage instrumentation" OFF)
option(BUILD_FUZZERS "Build libFuzzer target with Clang" OFF)

find_package(OpenSSL REQUIRED COMPONENTS Crypto)

add_library(unishop
    src/product.c
    src/cart.c
    src/pricing.c
    src/auth.c
    src/order.c
    src/storage.c
    src/files.c
)
target_include_directories(unishop PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(unishop PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
target_link_libraries(unishop PUBLIC m OpenSSL::Crypto)

if(ENABLE_SANITIZERS)
    target_compile_options(unishop PUBLIC -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined)
    target_link_options(unishop PUBLIC -fsanitize=address,undefined)
endif()

if(ENABLE_COVERAGE)
    target_compile_options(unishop PUBLIC -O0 -g --coverage)
    target_link_options(unishop PUBLIC --coverage)
endif()

add_executable(unishop_cli src/main.c)
target_link_libraries(unishop_cli PRIVATE unishop)

include(CTest)
if(BUILD_TESTING)
    add_executable(unishop_tests tests/test_main.c)
    target_link_libraries(unishop_tests PRIVATE unishop)
    add_test(NAME unishop_tests COMMAND unishop_tests)
    add_executable(unishop_pricing_unit_tests tests/test_pricing_unit.c)
    target_link_libraries(unishop_pricing_unit_tests PRIVATE unishop)
    add_test(NAME unishop_pricing_unit_tests COMMAND unishop_pricing_unit_tests)
    add_executable(unishop_files_unit_tests tests/test_files_unit.c)
    target_link_libraries(unishop_files_unit_tests PRIVATE unishop)
    add_test(NAME unishop_files_unit_tests COMMAND unishop_files_unit_tests)
    add_executable(unishop_order_unit_tests tests/test_order_unit.c)
    target_link_libraries(unishop_order_unit_tests PRIVATE unishop)
    add_test(NAME unishop_order_unit_tests COMMAND unishop_order_unit_tests)
    add_executable(unishop_storage_unit_tests tests/test_storage_unit.c)
    target_link_libraries(unishop_storage_unit_tests PRIVATE unishop)
    add_test(NAME unishop_storage_unit_tests COMMAND unishop_storage_unit_tests)
    add_executable(unishop_integration_tests tests/test_integration.c)
    target_link_libraries(unishop_integration_tests PRIVATE unishop)
    add_test(NAME unishop_integration_tests COMMAND unishop_integration_tests)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_compile_definitions(unishop_tests PRIVATE UNISHOP_WRAP_CRYPTO)
        target_link_options(unishop_tests PRIVATE -Wl,--wrap=RAND_bytes -Wl,--wrap=PKCS5_PBKDF2_HMAC -Wl,--wrap=getrandom)
        target_compile_definitions(unishop_storage_unit_tests PRIVATE UNISHOP_WRAP_FDOPEN)
        target_link_options(unishop_storage_unit_tests PRIVATE -Wl,--wrap=fdopen -Wl,--wrap=fputc -Wl,--wrap=fclose)
        add_executable(unishop_files_fault_unit_tests tests/test_files_fault_unit.c)
        target_link_libraries(unishop_files_fault_unit_tests PRIVATE unishop)
        target_link_options(unishop_files_fault_unit_tests PRIVATE -Wl,--wrap=fread -Wl,--wrap=ferror -Wl,--wrap=feof -Wl,--wrap=fstat -Wl,--wrap=close -Wl,--wrap=fclose -Wl,--wrap=fwrite -Wl,--wrap=fputc -Wl,--wrap=fputs -Wl,--wrap=ftruncate -Wl,--wrap=fdopen)
        add_test(NAME unishop_files_fault_unit_tests COMMAND unishop_files_fault_unit_tests)
    endif()
endif()

if(BUILD_FUZZERS)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "BUILD_FUZZERS requires Clang")
    endif()
    add_executable(fuzz_import fuzz/fuzz_import.c)
    target_link_libraries(fuzz_import PRIVATE unishop)
    target_compile_options(fuzz_import PRIVATE -g -O1 -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_import PRIVATE -fsanitize=fuzzer,address,undefined)
endif()
