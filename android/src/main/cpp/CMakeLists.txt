cmake_minimum_required(VERSION 3.22.1)
project(native_security)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Security flags: hidden symbols, full optimization, stack protection, ASLR/PIE, 16KB page alignment
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fvisibility=hidden -fvisibility-inlines-hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -O3 -fPIE")
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,-z,relro -Wl,-z,now -Wl,--no-undefined -Wl,-z,max-page-size=16384")

add_library(
    native_security
    SHARED
    security_core.cpp
)

find_library(log-lib log)

target_link_libraries(
    native_security
    ${log-lib}
)

target_link_options(
    native_security PRIVATE
    "-Wl,-z,max-page-size=16384"
)

