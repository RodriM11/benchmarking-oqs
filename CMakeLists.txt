# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.18)
project(benchmarking-oqs C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
option(BENCH_WERROR "Treat warnings as errors" OFF)

find_package(OpenSSL 4.1 REQUIRED)
find_package(Threads REQUIRED)
find_package(liboqs CONFIG REQUIRED)

add_compile_options(-Wall -Wextra -Wshadow -Wstrict-prototypes)
if(BENCH_WERROR)
  add_compile_options(-Werror)
endif()

add_executable(bench_sig src/bench_sig.c src/cli.c src/measure.c src/backend_liboqs.c src/backend_openssl.c)
target_link_libraries(bench_sig PRIVATE OQS::oqs OpenSSL::Crypto Threads::Threads)

add_executable(bench_proto src/bench_proto.c src/cli.c src/measure.c src/pki.c src/tls_common.c)
target_link_libraries(bench_proto PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)

add_executable(bench_net src/bench_net.c src/cli.c src/measure.c src/pki.c src/tls_common.c)
target_link_libraries(bench_net PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
