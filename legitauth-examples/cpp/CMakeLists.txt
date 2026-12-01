cmake_minimum_required(VERSION 3.10)
project(LegitAuthCppExample)

set(CMAKE_CXX_STANDARD 17)

include_directories(../../sdk)

add_executable(LegitAuthCppExample main.cpp)
if(WIN32)
    target_link_libraries(LegitAuthCppExample wininet advapi32 crypt32)
endif()
