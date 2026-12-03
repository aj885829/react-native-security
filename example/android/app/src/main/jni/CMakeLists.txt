cmake_minimum_required(VERSION 3.13)

# Define the library name here.
project(appmodules)

# This file includes all the necessary to let you build your application with the New Architecture.
include(${REACT_ANDROID_DIR}/cmake-utils/ReactNative-application.cmake)

# Enterprise Native Security Core
add_library(
    native_security
    SHARED
    ${CMAKE_CURRENT_SOURCE_DIR}/../cpp/security_core.cpp
)

find_library(log-lib log)

target_link_libraries(
    native_security
    ${log-lib}
)

set_target_properties(native_security PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
)

target_link_options(
    native_security PRIVATE
    "-Wl,-z,max-page-size=16384"
)

