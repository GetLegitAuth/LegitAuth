# LegitAuth C++ Example (v3.0 Ed25519)

Official C++ header-only sample for [LegitAuth](https://legitauth.site) (`LegitAuth.hpp` links `wininet`, `advapi32`, and `crypt32`).

## How to Build

1. Using CMake (MSVC / Visual Studio):
   ```bash
   mkdir build && cd build
   cmake ..
   cmake --build .
   ```
2. Or compile directly with MinGW `g++`:
   ```bash
   g++ -std=c++17 main.cpp -I../../sdk -lwininet -ladvapi32 -lcrypt32 -o app.exe
   ```
