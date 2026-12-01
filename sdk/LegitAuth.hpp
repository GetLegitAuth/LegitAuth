#pragma once
// ============================================================================
// 🛡️ LegitAuth Official C++ SDK (Ed25519 Cryptographic Edition)
// Header-Only • Zero External Dependencies • Pure C++ SHA-256/512 + Ed25519
// Anti-Replay Nonces • Rolling Leases • DPAPI Offline Permits • Remote Variables
// ============================================================================

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include <windows.h>
#include <wincrypt.h>
#include <wininet.h>
#include <tlhelp32.h>
#include <sddl.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")

namespace LegitAuth {

    namespace detail {

        inline uint64_t wall_now_ms() {
            FILETIME ft;
            GetSystemTimeAsFileTime(&ft);
            uint64_t t = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
            // Convert Windows 100ns intervals since 1601 to Unix ms
            return (t - 116444736000000000ULL) / 10000ULL;
        }

        inline uint64_t mono_now_ms() {
            static LARGE_INTEGER freq = {};
            if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
            LARGE_INTEGER now;
            QueryPerformanceCounter(&now);
            return static_cast<uint64_t>((static_cast<double>(now.QuadPart) * 1000.0) / static_cast<double>(freq.QuadPart));
        }

        inline void random_bytes(uint8_t* out, size_t len) {
            HCRYPTPROV hProv = 0;
            if (CryptAcquireContextA(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
                CryptGenRandom(hProv, static_cast<DWORD>(len), out);
                CryptReleaseContext(hProv, 0);
            } else {
                for (size_t i = 0; i < len; ++i) out[i] = static_cast<uint8_t>(GetTickCount() ^ (i * 131));
            }
        }

        inline std::string to_hex(const uint8_t* data, size_t len) {
            static const char* hex = "0123456789abcdef";
            std::string s;
            s.reserve(len * 2);
            for (size_t i = 0; i < len; ++i) {
                s.push_back(hex[(data[i] >> 4) & 0xF]);
                s.push_back(hex[data[i] & 0xF]);
            }
            return s;
        }

        inline std::string b64_encode(const uint8_t* data, size_t len) {
            static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            std::string out;
            out.reserve(((len + 2) / 3) * 4);
            for (size_t i = 0; i < len; i += 3) {
                uint32_t v = static_cast<uint32_t>(data[i]) << 16;
                if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
                if (i + 2 < len) v |= static_cast<uint32_t>(data[i + 2]);
                out.push_back(tbl[(v >> 18) & 0x3F]);
                out.push_back(tbl[(v >> 12) & 0x3F]);
                out.push_back((i + 1 < len) ? tbl[(v >> 6) & 0x3F] : '=');
                out.push_back((i + 2 < len) ? tbl[v & 0x3F] : '=');
            }
            return out;
        }

        inline std::vector<uint8_t> b64_decode(const std::string& in) {
            int T[256];
            for (int i = 0; i < 256; ++i) T[i] = -1;
            const char* tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            for (int i = 0; i < 64; ++i) T[static_cast<uint8_t>(tbl[i])] = i;
            std::vector<uint8_t> out;
            int val = 0, valb = -8;
            for (unsigned char c : in) {
                if (c == ' ' || c == '\r' || c == '\n' || c == '\t') continue;
                if (c == '=') break;
                if (T[c] == -1) return {};
                val = (val << 6) + T[c];
                valb += 6;
                if (valb >= 0) {
                    out.push_back(static_cast<uint8_t>((val >> valb) & 0xFF));
                    valb -= 8;
                }
            }
            return out;
        }

        // --- Pure C++ SHA-256 & HMAC-SHA256 ---
        inline std::vector<uint8_t> sha256_bytes(const uint8_t* msg, size_t len) {
            static const uint32_t K[64] = {
                0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
                0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
                0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
                0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
                0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
                0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
                0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
                0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
            };
            uint32_t H[8] = {
                0x6a09e667U,0xbb67ae85U,0x3c6ef372U,0xa54ff53aU,
                0x510e527fU,0x9b05688cU,0x1f83d9abU,0x5be0cd19U
            };
            std::vector<uint8_t> buf(msg, msg + len);
            buf.push_back(0x80);
            while ((buf.size() % 64) != 56) buf.push_back(0);
            uint64_t bit_len = static_cast<uint64_t>(len) * 8ULL;
            for (int i = 7; i >= 0; --i) buf.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFF));

            auto ror = [](uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); };
            for (size_t off = 0; off < buf.size(); off += 64) {
                uint32_t w[64];
                for (int i = 0; i < 16; ++i) {
                    w[i] = (static_cast<uint32_t>(buf[off + i * 4]) << 24) |
                           (static_cast<uint32_t>(buf[off + i * 4 + 1]) << 16) |
                           (static_cast<uint32_t>(buf[off + i * 4 + 2]) << 8) |
                           static_cast<uint32_t>(buf[off + i * 4 + 3]);
                }
                for (int i = 16; i < 64; ++i) {
                    uint32_t s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
                    uint32_t s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
                    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
                }
                uint32_t a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
                for (int i = 0; i < 64; ++i) {
                    uint32_t S1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25);
                    uint32_t ch = (e & f) ^ ((~e) & g);
                    uint32_t t1 = h + S1 + ch + K[i] + w[i];
                    uint32_t S0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22);
                    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
                    uint32_t t2 = S0 + maj;
                    h = g; g = f; f = e; e = d + t1;
                    d = c; c = b; b = a; a = t1 + t2;
                }
                H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
            }
            std::vector<uint8_t> out(32);
            for (int i = 0; i < 8; ++i) {
                out[i * 4] = static_cast<uint8_t>(H[i] >> 24);
                out[i * 4 + 1] = static_cast<uint8_t>(H[i] >> 16);
                out[i * 4 + 2] = static_cast<uint8_t>(H[i] >> 8);
                out[i * 4 + 3] = static_cast<uint8_t>(H[i]);
            }
            return out;
        }

        inline std::string sha256_hex(const std::string& s) {
            auto h = sha256_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
            return to_hex(h.data(), h.size());
        }

        inline std::vector<uint8_t> hmac_sha256(const std::vector<uint8_t>& key, const std::vector<uint8_t>& data) {
            std::vector<uint8_t> k = key;
            if (k.size() > 64) k = sha256_bytes(k.data(), k.size());
            k.resize(64, 0);
            std::vector<uint8_t> ik(64), ok(64);
            for (size_t i = 0; i < 64; ++i) { ik[i] = k[i] ^ 0x36; ok[i] = k[i] ^ 0x5c; }
            ik.insert(ik.end(), data.begin(), data.end());
            auto inner = sha256_bytes(ik.data(), ik.size());
            ok.insert(ok.end(), inner.begin(), inner.end());
            return sha256_bytes(ok.data(), ok.size());
        }

        inline std::string pbkdf2_sha256_b64(const std::string& secret, const std::vector<uint8_t>& salt, int iterations = 120000) {
            int rounds = iterations > 0 ? iterations : 120000;
            std::vector<uint8_t> pw(secret.begin(), secret.end());
            std::vector<uint8_t> blk = salt;
            blk.push_back(0); blk.push_back(0); blk.push_back(0); blk.push_back(1);
            auto u = hmac_sha256(pw, blk);
            auto acc = u;
            for (int iter = 1; iter < rounds; ++iter) {
                u = hmac_sha256(pw, u);
                for (size_t j = 0; j < 32; ++j) acc[j] ^= u[j];
            }
            return b64_encode(acc.data(), acc.size());
        }

        // --- Pure C++ SHA-512 ---
        inline void sha512_bytes(const uint8_t* msg, size_t len, uint8_t out[64]) {
            static const uint64_t K[80] = {
                0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
                0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
                0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
                0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
                0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
                0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
                0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
                0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
                0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
                0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
                0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
                0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
                0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
                0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
                0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
                0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
                0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
                0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
                0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
                0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL
            };
            uint64_t H[8] = {
                0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
                0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL
            };
            std::vector<uint8_t> buf(msg, msg + len);
            buf.push_back(0x80);
            while ((buf.size() % 128) != 112) buf.push_back(0);
            for (int i = 0; i < 8; ++i) buf.push_back(0);
            uint64_t bit_len = static_cast<uint64_t>(len) * 8ULL;
            for (int i = 7; i >= 0; --i) buf.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFF));

            auto ror = [](uint64_t x, uint64_t n) { return (x >> n) | (x << (64 - n)); };
            for (size_t off = 0; off < buf.size(); off += 128) {
                uint64_t w[80];
                for (int i = 0; i < 16; ++i) {
                    w[i] = 0;
                    for (int b = 0; b < 8; ++b) w[i] = (w[i] << 8) | buf[off + i * 8 + b];
                }
                for (int i = 16; i < 80; ++i) {
                    uint64_t s0 = ror(w[i - 15], 1) ^ ror(w[i - 15], 8) ^ (w[i - 15] >> 7);
                    uint64_t s1 = ror(w[i - 2], 19) ^ ror(w[i - 2], 61) ^ (w[i - 2] >> 6);
                    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
                }
                uint64_t a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
                for (int i = 0; i < 80; ++i) {
                    uint64_t S1 = ror(e, 14) ^ ror(e, 18) ^ ror(e, 41);
                    uint64_t ch = (e & f) ^ ((~e) & g);
                    uint64_t t1 = h + S1 + ch + K[i] + w[i];
                    uint64_t S0 = ror(a, 28) ^ ror(a, 34) ^ ror(a, 39);
                    uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
                    uint64_t t2 = S0 + maj;
                    h = g; g = f; f = e; e = d + t1;
                    d = c; c = b; b = a; a = t1 + t2;
                }
                H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
            }
            for (int i = 0; i < 8; ++i) {
                for (int b = 0; b < 8; ++b) out[i * 8 + b] = static_cast<uint8_t>((H[i] >> ((7 - b) * 8)) & 0xFF);
            }
        }

        // --- Compact TweetNaCl Pure C++ RFC 8032 Ed25519 Engine ---
        namespace ed25519 {
            using gf = int64_t[16];
            inline int64_t rshift16(int64_t x) { return x >= 0 ? (x >> 16) : ~((~x) >> 16); }
            inline void set25519(gf r, const gf a) { for (int i = 0; i < 16; ++i) r[i] = a[i]; }
            inline void car25519(gf o) {
                for (int i = 0; i < 16; ++i) {
                    o[i] += (1LL << 16);
                    int64_t c = rshift16(o[i]);
                    o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
                    o[i] -= c * (1LL << 16);
                }
            }
            inline void sel25519(gf p, gf q, int b) {
                int64_t c = ~(static_cast<int64_t>(b) - 1);
                for (int i = 0; i < 16; ++i) { int64_t t = c & (p[i] ^ q[i]); p[i] ^= t; q[i] ^= t; }
            }
            inline void pack25519(uint8_t* o, const gf n) {
                gf m, t;
                set25519(t, n);
                car25519(t); car25519(t); car25519(t);
                for (int j = 0; j < 2; ++j) {
                    m[0] = t[0] - 0xffed;
                    for (int i = 1; i < 15; ++i) {
                        m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
                        m[i - 1] &= 0xffff;
                    }
                    m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
                    int b = static_cast<int>((m[15] >> 16) & 1);
                    m[14] &= 0xffff;
                    sel25519(t, m, 1 - b);
                }
                for (int i = 0; i < 16; ++i) {
                    o[2 * i] = static_cast<uint8_t>(t[i] & 0xff);
                    o[2 * i + 1] = static_cast<uint8_t>(t[i] >> 8);
                }
            }
            inline void unpack25519(gf o, const uint8_t* n) {
                for (int i = 0; i < 16; ++i) o[i] = n[2 * i] + (static_cast<int64_t>(n[2 * i + 1]) << 8);
                o[15] &= 0x7fff;
            }
            inline void A(gf o, const gf a, const gf b) { for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i]; }
            inline void Z(gf o, const gf a, const gf b) { for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i]; }
            inline void M(gf o, const gf a, const gf b) {
                int64_t t[31] = {};
                for (int i = 0; i < 16; ++i) for (int j = 0; j < 16; ++j) t[i + j] += a[i] * b[j];
                for (int i = 0; i < 15; ++i) t[i] += 38 * t[i + 16];
                for (int i = 0; i < 16; ++i) o[i] = t[i];
                car25519(o); car25519(o);
            }
            inline void S(gf o, const gf a) { M(o, a, a); }
            inline void inv25519(gf o, const gf i) {
                gf c;
                set25519(c, i);
                for (int a = 253; a >= 0; --a) {
                    S(c, c);
                    if (a != 2 && a != 4) M(c, c, i);
                }
                set25519(o, c);
            }
            inline void pow2523(gf o, const gf i) {
                gf c;
                set25519(c, i);
                for (int a = 250; a >= 0; --a) {
                    S(c, c);
                    if (a != 1) M(c, c, i);
                }
                set25519(o, c);
            }
            inline int neq25519(const gf a, const gf b) {
                uint8_t c[32], d[32];
                pack25519(c, a); pack25519(d, b);
                return std::memcmp(c, d, 32) != 0;
            }
            inline int par25519(const gf a) {
                uint8_t d[32];
                pack25519(d, a);
                return d[0] & 1;
            }
            inline const gf GF0 = {0};
            inline const gf GF1 = {1};
            inline const gf D   = {0x78a3,0x1359,0x4dca,0x75eb,0xd8ab,0x4141,0x0a4d,0x0070,0xe898,0x7779,0x4079,0x8cc7,0xfe73,0x2b6f,0x6cee,0x5203};
            inline const gf D2  = {0xf159,0x26b2,0x9b94,0xebd6,0xb156,0x8283,0x149a,0x00e0,0xd130,0xeef3,0x80f2,0x198e,0xfce7,0x56df,0xd9dc,0x2406};
            inline const gf X   = {0xd51a,0x8f25,0x2d60,0xc956,0xa7b2,0x9525,0xc760,0x692c,0xdc5c,0xfdd6,0xe231,0xc0a4,0x53fe,0xcd6e,0x36d3,0x2169};
            inline const gf Y   = {0x6658,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666};
            inline const gf II  = {0xa0b0,0x4a0e,0x1b27,0xc4ee,0xe478,0xad2f,0x1806,0x2f43,0xd7a7,0x3dfb,0x0099,0x2b4d,0xdf0b,0x4fc1,0x2480,0x2b83};

            inline void add_pt(gf p[4], gf q[4]) {
                gf a, b, c, d, t, e, f, g, h;
                Z(a, p[1], p[0]); Z(t, q[1], q[0]); M(a, a, t);
                A(b, p[0], p[1]); A(t, q[0], q[1]); M(b, b, t);
                M(c, p[3], q[3]); M(c, c, D2);
                M(d, p[2], q[2]); A(d, d, d);
                Z(e, b, a); Z(f, d, c); A(g, d, c); A(h, b, a);
                M(p[0], e, f); M(p[1], h, g); M(p[2], g, f); M(p[3], e, h);
            }
            inline void cswap_pt(gf p[4], gf q[4], uint8_t b) {
                for (int i = 0; i < 4; ++i) sel25519(p[i], q[i], b);
            }
            inline void scalarmult(gf p[4], gf q[4], const uint8_t* s) {
                set25519(p[0], GF0); set25519(p[1], GF1); set25519(p[2], GF1); set25519(p[3], GF0);
                for (int i = 255; i >= 0; --i) {
                    uint8_t b = (s[i / 8] >> (i & 7)) & 1;
                    cswap_pt(p, q, b);
                    add_pt(q, p); add_pt(p, p);
                    cswap_pt(p, q, b);
                }
            }
            inline void scalarbase(gf p[4], const uint8_t* s) {
                gf q[4];
                set25519(q[0], X); set25519(q[1], Y); set25519(q[2], GF1); M(q[3], X, Y);
                scalarmult(p, q, s);
            }
            inline void pack_pt(uint8_t* r, gf p[4]) {
                gf tx, ty, zi;
                inv25519(zi, p[2]);
                M(tx, p[0], zi); M(ty, p[1], zi);
                pack25519(r, ty);
                r[31] ^= static_cast<uint8_t>(par25519(tx) << 7);
            }
            inline int unpackneg(gf r[4], const uint8_t p[32]) {
                gf t, chk, num, den, den2, den4, den6;
                set25519(r[2], GF1);
                unpack25519(r[1], p);
                S(num, r[1]);
                M(den, num, D);
                Z(num, num, r[2]);
                A(den, r[2], den);
                S(den2, den); S(den4, den2); M(den6, den4, den2);
                M(t, den6, num); M(t, t, den);
                pow2523(t, t);
                M(t, t, num); M(t, t, den); M(t, t, den); M(r[0], t, den);
                S(chk, r[0]); M(chk, chk, den);
                if (neq25519(chk, num)) M(r[0], r[0], II);
                S(chk, r[0]); M(chk, chk, den);
                if (neq25519(chk, num)) return -1;
                if (par25519(r[0]) == (p[31] >> 7)) Z(r[0], GF0, r[0]);
                M(r[3], r[0], r[1]);
                return 0;
            }
            inline void modL(uint8_t* r, int64_t x[64]) {
                static const uint64_t L[32] = {
                    0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
                    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10
                };
                for (int i = 63; i >= 32; --i) {
                    int64_t carry = 0;
                    int j;
                    for (j = i - 32; j < i - 12; ++j) {
                        x[j] += carry - 16 * x[i] * static_cast<int64_t>(L[j - (i - 32)]);
                        carry = (x[j] + 128) >> 8;
                        x[j] -= carry * 256;
                    }
                    x[j] += carry;
                    x[i] = 0;
                }
                int64_t carry = 0;
                for (int j = 0; j < 32; ++j) {
                    x[j] += carry - (x[31] >> 4) * static_cast<int64_t>(L[j]);
                    carry = x[j] >> 8;
                    x[j] &= 255;
                }
                for (int j = 0; j < 32; ++j) x[j] -= carry * static_cast<int64_t>(L[j]);
                for (int i = 0; i < 32; ++i) {
                    x[i + 1] += x[i] >> 8;
                    r[i] = static_cast<uint8_t>(x[i] & 255);
                }
            }
            inline void reduce(uint8_t r[64]) {
                int64_t x[64] = {};
                for (int i = 0; i < 64; ++i) x[i] = static_cast<int64_t>(r[i]);
                for (int i = 0; i < 64; ++i) r[i] = 0;
                modL(r, x);
            }

            inline void pub_from_seed(const uint8_t seed32[32], uint8_t pub32[32]) {
                uint8_t d[64];
                sha512_bytes(seed32, 32, d);
                d[0] &= 248; d[31] &= 127; d[31] |= 64;
                gf p[4];
                scalarbase(p, d);
                pack_pt(pub32, p);
            }

            inline std::string sign_b64(const uint8_t seed32[32], const uint8_t* msg, size_t mlen) {
                uint8_t d[64], pub32[32], r[64], h[64], sig[64];
                sha512_bytes(seed32, 32, d);
                d[0] &= 248; d[31] &= 127; d[31] |= 64;
                gf p[4];
                scalarbase(p, d);
                pack_pt(pub32, p);

                std::vector<uint8_t> buf(32 + mlen);
                std::memcpy(buf.data(), d + 32, 32);
                if (mlen) std::memcpy(buf.data() + 32, msg, mlen);
                sha512_bytes(buf.data(), buf.size(), r);
                reduce(r);
                scalarbase(p, r);
                pack_pt(sig, p);

                std::vector<uint8_t> buf2(64 + mlen);
                std::memcpy(buf2.data(), sig, 32);
                std::memcpy(buf2.data() + 32, pub32, 32);
                if (mlen) std::memcpy(buf2.data() + 64, msg, mlen);
                sha512_bytes(buf2.data(), buf2.size(), h);
                reduce(h);

                int64_t x[64] = {};
                for (int i = 0; i < 32; ++i) x[i] = static_cast<int64_t>(r[i]);
                for (int i = 0; i < 32; ++i)
                    for (int j = 0; j < 32; ++j)
                        x[i + j] += static_cast<int64_t>(h[i]) * static_cast<int64_t>(d[j]);
                modL(sig + 32, x);
                return b64_encode(sig, 64);
            }

            inline bool verify_raw32(const uint8_t pub32[32], const uint8_t* msg, size_t mlen, const std::string& sig_b64) {
                auto sig = b64_decode(sig_b64);
                if (sig.size() != 64) return false;
                static const uint8_t L[32] = {
                    0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
                    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10
                };
                // Ensure canonical S < L
                int lt = 0;
                for (int i = 31; i >= 0; --i) {
                    if (sig[32 + i] < L[i]) { lt = 1; break; }
                    if (sig[32 + i] > L[i]) return false;
                }
                if (!lt) return false;

                gf p[4], q[4];
                if (unpackneg(q, pub32)) return false;

                std::vector<uint8_t> buf(64 + mlen);
                std::memcpy(buf.data(), sig.data(), 32);
                std::memcpy(buf.data() + 32, pub32, 32);
                if (mlen) std::memcpy(buf.data() + 64, msg, mlen);
                uint8_t h[64], t[32];
                sha512_bytes(buf.data(), buf.size(), h);
                reduce(h);

                scalarmult(p, q, h);
                scalarbase(q, sig.data() + 32);
                add_pt(p, q);
                pack_pt(t, p);
                return std::memcmp(sig.data(), t, 32) == 0;
            }
        } // namespace ed25519

        inline std::string pem_from_raw32(const uint8_t pub32[32]) {
            static const uint8_t spki[12] = {0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00};
            uint8_t der[44];
            std::memcpy(der, spki, 12);
            std::memcpy(der + 12, pub32, 32);
            return "-----BEGIN PUBLIC KEY-----\n" + b64_encode(der, 44) + "\n-----END PUBLIC KEY-----\n";
        }

        inline bool pem_to_raw32_and_keyid(const std::string& pem, uint8_t pub32[32], std::string& out_kid) {
            static const uint8_t spki[12] = {0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00};
            std::string body = pem;
            for (const char* marker : {"-----BEGIN PUBLIC KEY-----", "-----END PUBLIC KEY-----"}) {
                size_t p;
                while ((p = body.find(marker)) != std::string::npos) body.erase(p, std::strlen(marker));
            }
            auto der = b64_decode(body);
            if (der.size() != 44 || std::memcmp(der.data(), spki, 12) != 0) return false;
            std::memcpy(pub32, der.data() + 12, 32);
            auto h = sha256_bytes(der.data(), 44);
            out_kid = to_hex(h.data(), h.size());
            return true;
        }

        // --- Minimal Recursive JSON AST ---
        struct JsonNode {
            enum Kind { KNull, KBool, KNum, KStr, KArr, KObj };
            Kind kind = KNull;
            bool bval = false;
            std::string raw;
            std::vector<JsonNode> arr;
            std::vector<std::pair<std::string, JsonNode>> obj;

            static JsonNode Obj() { JsonNode n; n.kind = KObj; return n; }
            static JsonNode Str(const std::string& s) { JsonNode n; n.kind = KStr; n.raw = s; return n; }
            static JsonNode Num(int64_t v) { JsonNode n; n.kind = KNum; n.raw = std::to_string(v); return n; }
            static JsonNode Bool(bool b) { JsonNode n; n.kind = KBool; n.bval = b; n.raw = b ? "true" : "false"; return n; }

            JsonNode& set(const std::string& k, const char* v) { return set_node(k, v ? Str(std::string(v)) : JsonNode()); }
            JsonNode& set(const std::string& k, const std::string& v) { return set_node(k, Str(v)); }
            JsonNode& set(const std::string& k, int64_t v) { return set_node(k, Num(v)); }
            JsonNode& set(const std::string& k, bool v) { return set_node(k, Bool(v)); }
            JsonNode& set_node(const std::string& k, const JsonNode& v) {
                for (auto& kv : obj) if (kv.first == k) { kv.second = v; return *this; }
                obj.push_back({k, v});
                return *this;
            }
            const JsonNode* get(const std::string& k) const {
                if (kind != KObj) return nullptr;
                for (const auto& kv : obj) if (kv.first == k) return &kv.second;
                return nullptr;
            }
            std::string str(const std::string& k) const {
                const JsonNode* n = get(k);
                return (n && n->kind == KStr) ? n->raw : "";
            }
            bool bool_val(const std::string& k) const {
                const JsonNode* n = get(k);
                return (n && n->kind == KBool) ? n->bval : false;
            }
            int64_t i64(const std::string& k) const {
                const JsonNode* n = get(k);
                return (n && n->kind == KNum) ? std::stoll(n->raw) : 0;
            }
            JsonNode without(const std::string& skip) const {
                JsonNode c = Obj();
                for (const auto& kv : obj) if (kv.first != skip) c.obj.push_back(kv);
                return c;
            }

            static std::string esc(const std::string& s) {
                std::ostringstream o;
                for (unsigned char c : s) {
                    switch (c) {
                        case '"': o << "\\\""; break;
                        case '\\': o << "\\\\"; break;
                        case '\b': o << "\\b"; break;
                        case '\f': o << "\\f"; break;
                        case '\n': o << "\\n"; break;
                        case '\r': o << "\\r"; break;
                        case '\t': o << "\\t"; break;
                        default:
                            if (c < 0x20) o << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c);
                            else o << static_cast<char>(c);
                    }
                }
                return o.str();
            }

            std::string dump() const {
                std::ostringstream o;
                if (kind == KNull) o << "null";
                else if (kind == KBool) o << (bval ? "true" : "false");
                else if (kind == KNum) o << raw;
                else if (kind == KStr) o << '"' << esc(raw) << '"';
                else if (kind == KArr) {
                    o << '[';
                    for (size_t i = 0; i < arr.size(); ++i) { if (i) o << ','; o << arr[i].dump(); }
                    o << ']';
                } else {
                    o << '{';
                    for (size_t i = 0; i < obj.size(); ++i) {
                        if (i) o << ',';
                        o << '"' << esc(obj[i].first) << "\":" << obj[i].second.dump();
                    }
                    o << '}';
                }
                return o.str();
            }

            static bool equals(const JsonNode& a, const JsonNode& b) {
                if (a.kind != b.kind) return false;
                if (a.kind == KNull) return true;
                if (a.kind == KBool) return a.bval == b.bval;
                if (a.kind == KStr) return a.raw == b.raw;
                if (a.kind == KNum) {
                    if (a.raw == b.raw) return true;
                    try { return std::stod(a.raw) == std::stod(b.raw); } catch (...) { return false; }
                }
                if (a.kind == KArr) {
                    if (a.arr.size() != b.arr.size()) return false;
                    for (size_t i = 0; i < a.arr.size(); ++i) if (!equals(a.arr[i], b.arr[i])) return false;
                    return true;
                }
                if (a.obj.size() != b.obj.size()) return false;
                for (const auto& kv : a.obj) {
                    const JsonNode* other = b.get(kv.first);
                    if (!other || !equals(kv.second, *other)) return false;
                }
                return true;
            }
        };

        struct JsonParser {
            const std::string& s;
            size_t i = 0;
            void ws() { while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) ++i; }
            std::string read_str() {
                if (i >= s.size() || s[i] != '"') throw std::runtime_error("str");
                ++i;
                std::string out;
                while (i < s.size()) {
                    char c = s[i++];
                    if (c == '"') return out;
                    if (c == '\\' && i < s.size()) {
                        char e = s[i++];
                        switch (e) {
                            case '"': out.push_back('"'); break;
                            case '\\': out.push_back('\\'); break;
                            case '/': out.push_back('/'); break;
                            case 'b': out.push_back('\b'); break;
                            case 'f': out.push_back('\f'); break;
                            case 'n': out.push_back('\n'); break;
                            case 'r': out.push_back('\r'); break;
                            case 't': out.push_back('\t'); break;
                            case 'u':
                                if (i + 4 <= s.size()) {
                                    unsigned int cp = std::stoul(s.substr(i, 4), nullptr, 16);
                                    if (cp < 0x80) out.push_back(static_cast<char>(cp));
                                    else if (cp < 0x800) {
                                        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                                        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                                    } else {
                                        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                                        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                                        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                                    }
                                    i += 4;
                                }
                                break;
                            default: out.push_back(e); break;
                        }
                    } else out.push_back(c);
                }
                throw std::runtime_error("unterm");
            }
            JsonNode val() {
                ws();
                if (i >= s.size()) throw std::runtime_error("eof");
                char c = s[i];
                if (c == '{') {
                    ++i; JsonNode o = JsonNode::Obj(); ws();
                    if (i < s.size() && s[i] == '}') { ++i; return o; }
                    while (true) {
                        ws(); std::string k = read_str(); ws();
                        if (i >= s.size() || s[i] != ':') throw std::runtime_error("colon");
                        ++i; o.obj.push_back({k, val()}); ws();
                        if (i < s.size() && s[i] == ',') { ++i; continue; }
                        if (i < s.size() && s[i] == '}') { ++i; return o; }
                        throw std::runtime_error("obj");
                    }
                }
                if (c == '[') {
                    ++i; JsonNode a; a.kind = JsonNode::KArr; ws();
                    if (i < s.size() && s[i] == ']') { ++i; return a; }
                    while (true) {
                        a.arr.push_back(val()); ws();
                        if (i < s.size() && s[i] == ',') { ++i; continue; }
                        if (i < s.size() && s[i] == ']') { ++i; return a; }
                        throw std::runtime_error("arr");
                    }
                }
                if (c == '"') return JsonNode::Str(read_str());
                if (s.compare(i, 4, "true") == 0) { i += 4; return JsonNode::Bool(true); }
                if (s.compare(i, 5, "false") == 0) { i += 5; return JsonNode::Bool(false); }
                if (s.compare(i, 4, "null") == 0) { i += 4; return JsonNode(); }
                size_t st = i;
                while (i < s.size() && std::string("-0123456789.eE+").find(s[i]) != std::string::npos) ++i;
                if (i == st) throw std::runtime_error("tok");
                JsonNode n; n.kind = JsonNode::KNum; n.raw = s.substr(st, i - st); return n;
            }
        };

        inline bool parse_json(const std::string& text, JsonNode& out) {
            try { JsonParser p{text, 0}; out = p.val(); return true; } catch (...) { return false; }
        }

        inline uint64_t parse_iso_utc_ms(const std::string& iso) {
            int y = 1970, M = 1, d = 1, h = 0, m = 0, sec = 0, ms = 0;
            if (iso.size() >= 19) {
                y = std::atoi(iso.substr(0, 4).c_str());
                M = std::atoi(iso.substr(5, 2).c_str());
                d = std::atoi(iso.substr(8, 2).c_str());
                h = std::atoi(iso.substr(11, 2).c_str());
                m = std::atoi(iso.substr(14, 2).c_str());
                sec = std::atoi(iso.substr(17, 2).c_str());
                size_t dot = iso.find('.');
                if (dot != std::string::npos && dot + 4 <= iso.size()) {
                    ms = std::atoi(iso.substr(dot + 1, 3).c_str());
                }
            }
            // Days from civil date (Howard Hinnant algorithm)
            int yy = y - (M <= 2);
            int era = (yy >= 0 ? yy : yy - 399) / 400;
            unsigned yoe = static_cast<unsigned>(yy - era * 400);
            unsigned doy = (153 * (M + (M > 2 ? -3 : 9)) + 2) / 5 + d - 1;
            unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
            int64_t days = era * 146097LL + static_cast<int64_t>(doe) - 719468LL;
            int64_t total_sec = days * 86400LL + h * 3600LL + m * 60LL + sec;
            return static_cast<uint64_t>(total_sec) * 1000ULL + static_cast<uint64_t>(ms);
        }

        inline std::string get_local_dir() {
            char buf[MAX_PATH] = {0};
            DWORD n = GetEnvironmentVariableA("LOCALAPPDATA", buf, MAX_PATH);
            std::string dir = (n > 0 && n < MAX_PATH) ? std::string(buf) : ".";
            dir += "\\LegitAuth\\v3";
            CreateDirectoryA((std::string(buf) + "\\LegitAuth").c_str(), NULL);
            CreateDirectoryA(dir.c_str(), NULL);
            return dir;
        }

        inline bool dpapi_save(const std::string& key, const std::string& val) {
            std::string path = get_local_dir() + "\\" + sha256_hex(key) + ".dat";
            DATA_BLOB inB{static_cast<DWORD>(val.size()), reinterpret_cast<BYTE*>(const_cast<char*>(val.data()))};
            DATA_BLOB entB{static_cast<DWORD>(key.size()), reinterpret_cast<BYTE*>(const_cast<char*>(key.data()))};
            DATA_BLOB outB{};
            if (!CryptProtectData(&inB, L"LegitAuth", &entB, NULL, NULL, 0x01, &outB)) return false;
            std::ofstream f(path, std::ios::binary | std::ios::trunc);
            f.write(reinterpret_cast<const char*>(outB.pbData), outB.cbData);
            LocalFree(outB.pbData);
            return true;
        }

        inline bool dpapi_load(const std::string& key, std::string& out) {
            std::string path = get_local_dir() + "\\" + sha256_hex(key) + ".dat";
            std::ifstream f(path, std::ios::binary);
            if (!f) return false;
            std::vector<uint8_t> cipher((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
            if (cipher.empty()) return false;
            DATA_BLOB inB{static_cast<DWORD>(cipher.size()), cipher.data()};
            DATA_BLOB entB{static_cast<DWORD>(key.size()), reinterpret_cast<BYTE*>(const_cast<char*>(key.data()))};
            DATA_BLOB outB{};
            if (!CryptUnprotectData(&inB, NULL, &entB, NULL, NULL, 0x01, &outB)) return false;
            out.assign(reinterpret_cast<const char*>(outB.pbData), outB.cbData);
            LocalFree(outB.pbData);
            return true;
        }

        inline void dpapi_delete(const std::string& key) {
            std::string path = get_local_dir() + "\\" + sha256_hex(key) + ".dat";
            DeleteFileA(path.c_str());
        }
    } // namespace detail

    struct Response {
        bool success = false;
        std::string message = "";
        std::string code = "";
    };

    struct UserData {
        std::string username = "";
        std::string expires_at = "";
        std::string hwid = "";
        std::string rank = "Member";
        std::string ip = "";
        std::string license_key = "";
        std::string identity_id = "";
        std::string plan = "Member";
    };

    struct AppData {
        std::string app_name = "";
        std::string version = "";
        std::string dev_message = "";
    };

    class LegitAuthApp {
    private:
        const std::string PinnedKeyId = "__LEGITAUTH_ED25519_KEY_ID__";
        const std::string PinnedPublicPem = "__LEGITAUTH_ED25519_PUBLIC_PEM__";
        const std::string ApiPrefix = "/api/client/v3";

        std::string name;
        std::string ownerid;
        std::string secret;
        std::string version;
        std::string api_url = "https://legitauth.site";
        bool initialized = false;

        std::map<std::string, std::string> response_keys;
        uint8_t seed[32] = {};
        std::string public_pem;
        std::string installation_hash;
        std::string storage_name;

        std::string token;
        std::string session_id;
        std::string identity_id;
        std::string app_id;
        std::string slot;
        std::string cred_kind;
        std::string cred_salt;
        std::string cred_verifier;
        detail::JsonNode identity_snapshot;
        detail::JsonNode offline_record;
        bool offline_session = false;
        uint64_t deadline_ms = 0;
        uint64_t server_epoch_ms = 0;
        uint64_t anchor_mono_ms = 0;
        uint64_t anchor_wall_ms = 0;
        double heartbeat_sec = 60.0;
        double jitter_sec = 5.0;
        bool auto_heartbeat = true;
        std::string cached_hwid;

        CRITICAL_SECTION cs_lock{};
        bool cs_init = false;
        HANDLE hb_stop_event = NULL;
        HANDLE hb_thread = NULL;

        std::string last_reported_threat;
        DWORD last_reported_tick = 0;

        void ensure_lock() {
            if (!cs_init) { InitializeCriticalSection(&cs_lock); cs_init = true; }
        }
        struct ScopedCs {
            CRITICAL_SECTION* cs;
            explicit ScopedCs(CRITICAL_SECTION* c) : cs(c) { EnterCriticalSection(cs); }
            ~ScopedCs() { LeaveCriticalSection(cs); }
        };

        static DWORD WINAPI hb_thread_proc(LPVOID param) {
            LegitAuthApp* self = static_cast<LegitAuthApp*>(param);
            while (self && self->hb_stop_event) {
                uint8_t rb[4] = {};
                detail::random_bytes(rb, 4);
                uint32_t rv = (static_cast<uint32_t>(rb[0]) << 24) | (static_cast<uint32_t>(rb[1]) << 16) |
                              (static_cast<uint32_t>(rb[2]) << 8) | static_cast<uint32_t>(rb[3]);
                double frac = (static_cast<double>(rv % 2000U) / 1000.0) - 1.0;
                double wait_s = self->heartbeat_sec + frac * self->jitter_sec;
                if (wait_s < 5.0) wait_s = 5.0;
                DWORD ms = static_cast<DWORD>(wait_s * 1000.0);
                if (WaitForSingleObject(self->hb_stop_event, ms) == WAIT_OBJECT_0) break;
                if (!self->token.empty()) self->check_session();
            }
            return 0;
        }

        void start_heartbeat() {
            if (!auto_heartbeat || token.empty()) return;
            if (hb_thread) return;
            if (!hb_stop_event) hb_stop_event = CreateEventA(NULL, TRUE, FALSE, NULL);
            else ResetEvent(hb_stop_event);
            hb_thread = CreateThread(NULL, 0, hb_thread_proc, this, 0, NULL);
        }

        void stop_heartbeat() {
            if (hb_stop_event) SetEvent(hb_stop_event);
            if (hb_thread) {
                WaitForSingleObject(hb_thread, 3000);
                CloseHandle(hb_thread);
                hb_thread = NULL;
            }
            if (hb_stop_event) { CloseHandle(hb_stop_event); hb_stop_event = NULL; }
        }

        static std::string normalize_base(const std::string& url) {
            std::string u = url.empty() ? "https://legitauth.site" : url;
            while (!u.empty() && u.back() == '/') u.pop_back();
            auto ends = [&](const std::string& sfx) {
                return u.size() >= sfx.size() && u.compare(u.size() - sfx.size(), sfx.size(), sfx) == 0;
            };
            if (ends("/api/client/v3")) u.erase(u.size() - 14);
            else if (ends("/api/client")) u.erase(u.size() - 11);
            return u;
        }

        void anchor_clock(uint64_t server_ms) {
            server_epoch_ms = server_ms;
            anchor_mono_ms = detail::mono_now_ms();
            anchor_wall_ms = detail::wall_now_ms();
        }

        uint64_t trusted_now_ms() const {
            if (server_epoch_ms == 0) return detail::wall_now_ms();
            return server_epoch_ms + (detail::mono_now_ms() - anchor_mono_ms);
        }

        int http_call(const std::string& method, const std::string& path, const std::string& body, const std::string& extra_headers, std::string& out_body) {
            out_body.clear();
            HINTERNET hSession = InternetOpenA("LegitAuth-CPP/3.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
            if (!hSession) return 0;

            bool is_https = (api_url.find("https://") == 0);
            INTERNET_PORT port = is_https ? INTERNET_DEFAULT_HTTPS_PORT : 80;
            std::string host = api_url;
            size_t pp = host.find("://");
            if (pp != std::string::npos) host = host.substr(pp + 3);
            std::string base_path;
            size_t sp = host.find('/');
            if (sp != std::string::npos) { base_path = host.substr(sp); host = host.substr(0, sp); }
            size_t cp = host.find(':');
            if (cp != std::string::npos) { port = static_cast<INTERNET_PORT>(std::atoi(host.substr(cp + 1).c_str())); host = host.substr(0, cp); }
            std::string full_path = base_path + path;

            int http_status = 0;
            HINTERNET hConnect = InternetConnectA(hSession, host.c_str(), port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
            if (hConnect) {
                const char* accept[] = { "application/json", "*/*", NULL };
                DWORD flags = INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE | (is_https ? INTERNET_FLAG_SECURE : 0);
                HINTERNET hReq = HttpOpenRequestA(hConnect, method.c_str(), full_path.c_str(), NULL, NULL, accept, flags, 0);
                if (hReq) {
                    DWORD timeout = 15000;
                    InternetSetOptionA(hReq, INTERNET_OPTION_CONNECT_TIMEOUT, &timeout, sizeof(timeout));
                    InternetSetOptionA(hReq, INTERNET_OPTION_RECEIVE_TIMEOUT, &timeout, sizeof(timeout));
                    std::string hdrs = "Content-Type: application/json\r\nAccept: application/json\r\n" + extra_headers;
                    LPVOID lpBody = body.empty() ? NULL : const_cast<char*>(body.data());
                    if (HttpSendRequestA(hReq, hdrs.c_str(), static_cast<DWORD>(hdrs.size()), lpBody, static_cast<DWORD>(body.size()))) {
                        DWORD sc = 0, scLen = sizeof(sc);
                        if (HttpQueryInfoA(hReq, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &sc, &scLen, NULL)) {
                            http_status = static_cast<int>(sc);
                        }
                        char buf[4096];
                        DWORD n = 0;
                        while (InternetReadFile(hReq, buf, sizeof(buf), &n) && n > 0) out_body.append(buf, n);
                    }
                    InternetCloseHandle(hReq);
                }
                InternetCloseHandle(hConnect);
            }
            InternetCloseHandle(hSession);
            return http_status;
        }

        bool ensure_server_key() {
            if (!response_keys.empty()) return true;
            std::string raw;
            int sc = http_call("GET", ApiPrefix + "/public-key", "", "", raw);
            if (sc != 200) {
                response = {false, "Unable to fetch server Ed25519 public key.", "NETWORK_ERROR"};
                return false;
            }
            detail::JsonNode doc;
            if (!detail::parse_json(raw, doc)) return false;
            std::string pem = doc.str("publicKeyPem");
            std::string kid = doc.str("keyId");
            uint8_t dummy[32];
            std::string computed_kid;
            if (!detail::pem_to_raw32_and_keyid(pem, dummy, computed_kid) || computed_kid != kid) {
                response = {false, "Invalid Ed25519 public key payload.", "RESPONSE_INVALID"};
                return false;
            }
            response_keys[kid] = pem;
            return true;
        }

        bool send_signed(const std::string& path, const detail::JsonNode& body_obj, bool authenticated, detail::JsonNode& out_data, std::string& out_code) {
            out_code.clear();
            if (!ensure_server_key()) { out_code = response.code; return false; }

            std::string body_json = body_obj.dump();
            std::string body_sha = detail::sha256_hex(body_json);
            uint8_t nbuf[24];
            detail::random_bytes(nbuf, sizeof(nbuf));
            std::string nonce = detail::to_hex(nbuf, sizeof(nbuf));
            std::string ts = std::to_string(trusted_now_ms());

            std::string extra_hdr = "X-LegitAuth-Nonce: " + nonce + "\r\n";
            if (authenticated) {
                if (token.empty()) {
                    out_code = "NOT_SIGNED_IN";
                    response = {false, "Sign in before calling this method.", out_code};
                    return false;
                }
                std::string proof = detail::JsonNode::Obj()
                    .set("type", "legitauth.request.v3")
                    .set("method", "POST")
                    .set("path", path)
                    .set("bodySha256", body_sha)
                    .set("nonce", nonce)
                    .set("timestamp", ts)
                    .set("tokenHash", detail::sha256_hex(token))
                    .dump();
                std::string sig = detail::ed25519::sign_b64(seed, reinterpret_cast<const uint8_t*>(proof.data()), proof.size());
                extra_hdr += "Authorization: Bearer " + token + "\r\n";
                extra_hdr += "X-LegitAuth-Timestamp: " + ts + "\r\n";
                extra_hdr += "X-LegitAuth-Signature: " + sig + "\r\n";
            }

            std::string raw;
            int status = http_call("POST", path, body_json, extra_hdr, raw);
            if (status == 0 || raw.empty()) {
                out_code = "NETWORK_ERROR";
                response = {false, "Network Connection Error: Server unreachable.", out_code};
                return false;
            }

            detail::JsonNode outer, signed_node;
            if (!detail::parse_json(raw, outer)) {
                out_code = "RESPONSE_INVALID";
                response = {false, "Invalid non-JSON server response.", out_code};
                return false;
            }
            const detail::JsonNode* ver = outer.get("verification");
            if (!ver) {
                out_code = "RESPONSE_INVALID";
                response = {false, "Missing Ed25519 verification block.", out_code};
                return false;
            }
            std::string key_id = ver->str("keyId");
            std::string signed_payload = ver->str("signedPayload");
            std::string sig_b64 = ver->str("signature");

            auto it = response_keys.find(key_id);
            uint8_t pub32[32];
            std::string computed_kid;
            if (it == response_keys.end() ||
                !detail::pem_to_raw32_and_keyid(it->second, pub32, computed_kid) ||
                computed_kid != key_id ||
                !detail::ed25519::verify_raw32(pub32, reinterpret_cast<const uint8_t*>(signed_payload.data()), signed_payload.size(), sig_b64) ||
                !detail::parse_json(signed_payload, signed_node)) {
                out_code = "RESPONSE_INVALID";
                response = {false, "Server Ed25519 signature verification failed.", out_code};
                return false;
            }

            const detail::JsonNode* req_meta = signed_node.get("request");
            const detail::JsonNode* sresp = signed_node.get("response");
            detail::JsonNode outer_copy = outer.without("verification");
            if (signed_node.str("type") != "legitauth.response.v3" ||
                signed_node.str("keyId") != key_id ||
                signed_node.i64("httpStatus") != status ||
                !req_meta || req_meta->str("method") != "POST" ||
                req_meta->str("path") != path || req_meta->str("nonce") != nonce ||
                req_meta->str("bodySha256") != body_sha ||
                !sresp || !detail::JsonNode::equals(*sresp, outer_copy)) {
                out_code = "RESPONSE_INVALID";
                response = {false, "Signed response claim mismatch.", out_code};
                return false;
            }

            anchor_clock(detail::parse_iso_utc_ms(signed_node.str("serverTime")));
            out_code = sresp->str("code");
            std::string msg = sresp->str("message");
            const detail::JsonNode* dnode = sresp->get("data");
            out_data = dnode ? *dnode : detail::JsonNode::Obj();

            if (!sresp->bool_val("success") || status >= 400) {
                response = {false, msg.empty() ? "Authentication failed." : msg, out_code};
                std::string low = response.message;
                for (char& c : low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                if (status == 503 || low.find("maintenance") != std::string::npos || low.find("paused") != std::string::npos) {
                    MessageBoxA(NULL, response.message.c_str(), (name + " - Maintenance Notice").c_str(), MB_OK | MB_ICONWARNING);
                }
                return false;
            }
            response = {true, msg.empty() ? "OK" : msg, out_code};
            return true;
        }

        void apply_user(const detail::JsonNode& d) {
            const detail::JsonNode* ident = d.get("identity");
            identity_id = d.str("identityId");
            user_data.identity_id = identity_id;
            if (ident) {
                std::string t = ident->str("type");
                std::string uname = (t == "user") ? ident->str("name") : "";
                std::string lkey = ident->str("licenseKey");
                if (lkey.empty() && t == "license") lkey = ident->str("name");
                user_data.username = !uname.empty() ? uname : lkey;
                user_data.license_key = lkey;
                user_data.hwid = ident->str("hwid");
                user_data.ip = ident->str("ipAddress");
                user_data.plan = ident->str("plan");
                user_data.rank = user_data.plan.empty() ? "Member" : user_data.plan;
                std::string exp = ident->str("expiry");
                user_data.expires_at = exp.empty() ? "Lifetime" : exp;
            }
        }

        static std::string slot_of(const std::string& kind, const std::string& val) {
            std::string norm = val;
            if (kind == "user") for (char& c : norm) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            return detail::sha256_hex(kind + "\n" + norm);
        }

        bool valid_offline_record(const detail::JsonNode& rec) {
            if (detail::wall_now_ms() < anchor_wall_ms || detail::wall_now_ms() < static_cast<uint64_t>(rec.i64("localTime"))) return false;
            const detail::JsonNode* permit = rec.get("permit");
            if (!permit) return false;
            std::string payload = permit->str("signedPayload");
            std::string sig = permit->str("signature");
            detail::JsonNode claims;
            if (!detail::parse_json(payload, claims)) return false;
            std::string kid = claims.str("keyId");
            auto it = response_keys.find(kid);
            uint8_t pub32[32]; std::string computed_kid;
            if (it == response_keys.end() || !detail::pem_to_raw32_and_keyid(it->second, pub32, computed_kid) || computed_kid != kid) return false;
            if (!detail::ed25519::verify_raw32(pub32, reinterpret_cast<const uint8_t*>(payload.data()), payload.size(), sig)) return false;

            uint64_t rec_now = server_epoch_ms ? trusted_now_ms() : (static_cast<uint64_t>(rec.i64("trustedTime")) + detail::wall_now_ms() - static_cast<uint64_t>(rec.i64("localTime")));
            int64_t issued = claims.i64("issuedAt"), expires = claims.i64("expiresAt");
            return claims.str("type") == "legitauth.offline.v1" &&
                   claims.str("appId") == rec.str("appId") &&
                   claims.str("subjectId") == rec.str("identityId") &&
                   claims.str("installationKeyHash") == installation_hash &&
                   static_cast<int64_t>(rec_now) + 5000 >= issued &&
                   static_cast<int64_t>(rec_now) < expires &&
                   (expires - issued) <= 2592000000LL &&
                   static_cast<int64_t>(rec_now) + 1000 >= rec.i64("trustedTime");
        }

        bool try_offline_login(const std::string& kind, const std::string& username, const std::string& password, const std::string& key) {
            std::string s = slot_of(kind, kind == "user" ? username : key);
            std::string raw;
            if (!detail::dpapi_load(storage_name + ".offline." + s, raw)) return false;
            detail::JsonNode rec;
            if (!detail::parse_json(raw, rec) || !valid_offline_record(rec)) return false;
            auto salt = detail::b64_decode(rec.str("salt"));
            int iters = rec.i64("iterations") > 0 ? static_cast<int>(rec.i64("iterations")) : 60000;
            std::string actual = detail::pbkdf2_sha256_b64(kind == "user" ? password : key, salt, iters);
            if (actual != rec.str("verifier")) {
                response = {false, "Incorrect offline credentials.", "INVALID_CREDENTIALS"};
                return false;
            }
            if (server_epoch_ms == 0) anchor_clock(static_cast<uint64_t>(rec.i64("trustedTime")) + detail::wall_now_ms() - static_cast<uint64_t>(rec.i64("localTime")));
            app_id = rec.str("appId");
            identity_id = rec.str("identityId");
            slot = s;
            offline_record = rec;
            offline_session = true;
            const detail::JsonNode* u = rec.get("user");
            if (u) apply_user(*u);
            response = {true, "Signed in with verified offline permit.", "OFFLINE_ACCESS"};
            return true;
        }

        bool auth_core(const std::string& kind, const std::string& username, const std::string& password, const std::string& key) {
            if (!initialized) { response = {false, "Please initialize LegitAuth first.", "NOT_INITIALIZED"}; return false; }
            scan_anti_tamper();
            if (!token.empty() || offline_session) logout(false);

            detail::JsonNode ch_data; std::string code;
            detail::JsonNode ch_req = detail::JsonNode::Obj()
                .set("owner_id", ownerid)
                .set("secret", secret)
                .set("app_name", name)
                .set("installationPublicKey", public_pem);
            if (!send_signed(ApiPrefix + "/challenge", ch_req, false, ch_data, code)) {
                if (code == "NETWORK_ERROR" && kind != "register") return try_offline_login(kind, username, password, key);
                return false;
            }

            char comp[MAX_COMPUTERNAME_LENGTH + 1] = {0};
            DWORD cLen = sizeof(comp);
            GetComputerNameA(comp, &cLen);

            std::string op_raw = detail::JsonNode::Obj()
                .set("type", kind == "license" ? "license" : "user")
                .set("owner_id", ownerid)
                .set("secret", secret)
                .set("app_name", name)
                .set("version", version)
                .set("hwid", get_hwid())
                .set("pc_name", std::string(comp))
                .set("username", username)
                .set("password", password)
                .set("license_key", key)
                .dump();

            std::string proof = detail::JsonNode::Obj().set("challenge", ch_data.str("payload")).set("operation", op_raw).dump();
            std::string sig = detail::ed25519::sign_b64(seed, reinterpret_cast<const uint8_t*>(proof.data()), proof.size());

            detail::JsonNode auth_req = detail::JsonNode::Obj()
                .set("challengeId", ch_data.str("challengeId"))
                .set("operationPayload", op_raw)
                .set("signature", sig);

            std::string route = (kind == "register") ? (ApiPrefix + "/register") : (ApiPrefix + "/login");
            detail::JsonNode data;
            if (!send_signed(route, auth_req, false, data, code)) return false;

            token = data.str("token");
            session_id = data.str("sessionId");
            app_id = data.str("application");
            dev_message = data.str("devMessage");
            server_version = data.str("appVersion");
            deadline_ms = detail::parse_iso_utc_ms(data.str("accessDeadline"));
            if (data.i64("heartbeatSeconds") > 0) {
                double hb = static_cast<double>(data.i64("heartbeatSeconds"));
                heartbeat_sec = (hb < 5.0) ? 5.0 : ((hb > 3600.0) ? 3600.0 : hb);
            }
            if (data.i64("jitterSeconds") >= 0) {
                double jt = static_cast<double>(data.i64("jitterSeconds"));
                jitter_sec = (jt > 15.0) ? 15.0 : jt;
            }
            apply_user(data);

            identity_snapshot = detail::JsonNode::Obj().set("identityId", identity_id);
            if (const detail::JsonNode* idn = data.get("identity")) identity_snapshot.set_node("identity", *idn);

            cred_kind = (kind == "license") ? "license" : "user";
            std::string secret_in = (cred_kind == "user") ? password : key;
            std::vector<uint8_t> salt(16);
            detail::random_bytes(salt.data(), 16);
            cred_salt = detail::b64_encode(salt.data(), 16);
            cred_verifier = detail::pbkdf2_sha256_b64(secret_in, salt, 120000);
            slot = slot_of(cred_kind, cred_kind == "user" ? username : key);
            offline_session = false;
            start_heartbeat();
            return true;
        }

        void report_tamper_and_terminate(const std::string& threat_name, const std::string& details = "") {
            DWORD now = GetTickCount();
            if (last_reported_threat != threat_name || (now - last_reported_tick) >= 60000) {
                last_reported_threat = threat_name;
                last_reported_tick = now;
                std::string payload = detail::JsonNode::Obj()
                    .set("owner_id", ownerid).set("secret", secret).set("app_name", name)
                    .set("threat_tool", threat_name).set("file_type", "EXE (C++ Ed25519)")
                    .set("hwid", get_hwid())
                    .set("username_or_key", user_data.username.empty() ? "Pre-Auth Client" : user_data.username)
                    .set("details", details).dump();
                std::string dummy;
                http_call("POST", "/api/client/tamper-alert", payload, "", dummy);
            }
            ExitProcess(1);
        }

    public:
        Response response;
        UserData user_data;
        AppData app_data;
        std::string dev_message = "";
        std::string server_version = "";
        bool auto_protect_enabled = true;

        LegitAuthApp() { ensure_lock(); }
        LegitAuthApp(std::string name, std::string ownerid, std::string secret, std::string version, std::string custom_api_url = "https://legitauth.site", bool auto_protect = true) {
            ensure_lock();
            init(name, ownerid, secret, version, custom_api_url, auto_protect);
        }
        ~LegitAuthApp() {
            stop_heartbeat();
            if (cs_init) { DeleteCriticalSection(&cs_lock); cs_init = false; }
        }
        void set_auto_heartbeat(bool enabled) { auto_heartbeat = enabled; }

        void pin_public_key_pem(const std::string& pem) {
            uint8_t dummy[32]; std::string kid;
            if (detail::pem_to_raw32_and_keyid(pem, dummy, kid)) response_keys[kid] = pem;
        }

        bool init(std::string name, std::string ownerid, std::string secret, std::string version, std::string custom_api_url = "https://legitauth.site", bool auto_protect = true) {
            this->name = name;
            this->ownerid = ownerid;
            this->secret = secret;
            this->version = version;
            this->api_url = normalize_base(custom_api_url);
            this->auto_protect_enabled = auto_protect;
            this->initialized = true;

            if (PinnedPublicPem.find("__LEGITAUTH") != 0 && !PinnedPublicPem.empty()) {
                std::string pem = PinnedPublicPem;
                size_t p;
                while ((p = pem.find("\\n")) != std::string::npos) pem.replace(p, 2, "\n");
                pin_public_key_pem(pem);
            }

            std::string hwid = get_hwid();
            storage_name = "legitauth.v3." + detail::sha256_hex(api_url + "\n" + ownerid + "\n" + name + "\n" + hwid);
            std::string ident_name = "legitauth.v3.identity." + detail::sha256_hex(api_url + "\n" + hwid);
            std::string saved_seed;
            if (detail::dpapi_load(ident_name, saved_seed)) {
                auto dec = detail::b64_decode(saved_seed);
                if (dec.size() == 32) std::memcpy(seed, dec.data(), 32);
                else { detail::random_bytes(seed, 32); detail::dpapi_save(ident_name, detail::b64_encode(seed, 32)); }
            } else {
                detail::random_bytes(seed, 32);
                detail::dpapi_save(ident_name, detail::b64_encode(seed, 32));
            }
            uint8_t pub32[32];
            detail::ed25519::pub_from_seed(seed, pub32);
            public_pem = detail::pem_from_raw32(pub32);
            uint8_t dummy[32];
            detail::pem_to_raw32_and_keyid(public_pem, dummy, installation_hash);

            if (auto_protect) scan_anti_tamper();

            detail::JsonNode init_data; std::string code;
            detail::JsonNode req = detail::JsonNode::Obj()
                .set("owner_id", ownerid).set("secret", secret).set("app_name", name).set("version", version);
            if (send_signed(ApiPrefix + "/initialize", req, false, init_data, code)) {
                app_id = init_data.str("appId");
                dev_message = init_data.str("devMessage");
                server_version = init_data.str("version");
                app_data.app_name = init_data.str("appName");
                app_data.version = server_version;
                app_data.dev_message = dev_message;
                return true;
            }
            return false;
        }

        std::string get_hwid() {
            if (!cached_hwid.empty()) return cached_hwid;
            std::vector<std::string> parts;

            // 1) Registry MachineGuid (64-bit view)
            HKEY hKey;
            char val[256] = {0}; DWORD vLen = sizeof(val);
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", 0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS) {
                if (RegQueryValueExA(hKey, "MachineGuid", NULL, NULL, reinterpret_cast<LPBYTE>(val), &vLen) == ERROR_SUCCESS && val[0]) {
                    parts.push_back(std::string(val));
                }
                RegCloseKey(hKey);
            }

            // 2) Windows User SID
            HANDLE hTok = NULL;
            if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok)) {
                DWORD sz = 0;
                GetTokenInformation(hTok, TokenUser, NULL, 0, &sz);
                if (sz > 0) {
                    std::vector<uint8_t> buf(sz);
                    if (GetTokenInformation(hTok, TokenUser, buf.data(), sz, &sz)) {
                        PTOKEN_USER tu = reinterpret_cast<PTOKEN_USER>(buf.data());
                        LPSTR sidStr = NULL;
                        if (tu && tu->User.Sid && ConvertSidToStringSidA(tu->User.Sid, &sidStr) && sidStr) {
                            parts.push_back(std::string(sidStr));
                            LocalFree(sidStr);
                        }
                    }
                }
                CloseHandle(hTok);
            }

            // 3) SMBIOS Firmware Table (System UUID + Baseboard)
            DWORD smSize = GetSystemFirmwareTable(0x52534D42, 0, NULL, 0);
            if (smSize > 8 && smSize <= 65536) {
                std::vector<uint8_t> sm(smSize);
                if (GetSystemFirmwareTable(0x52534D42, 0, sm.data(), smSize) == smSize) {
                    size_t i = 8, n = sm.size();
                    while (i + 4 <= n) {
                        uint8_t stype = sm[i], slen = sm[i + 1];
                        if (slen < 4 || i + slen > n) break;
                        size_t j = i + slen;
                        while (j + 1 < n && !(sm[j] == 0 && sm[j + 1] == 0)) ++j;
                        std::vector<std::string> strs;
                        size_t cur = i + slen;
                        while (cur < j) {
                            std::string s(reinterpret_cast<const char*>(&sm[cur]));
                            if (!s.empty()) strs.push_back(s);
                            cur += s.size() + 1;
                        }
                        if (stype == 1 && slen >= 0x18) {
                            bool allZero = true, allFF = true;
                            for (size_t k = 0; k < 16; ++k) {
                                uint8_t b = sm[i + 8 + k];
                                if (b != 0) allZero = false;
                                if (b != 0xFF) allFF = false;
                            }
                            if (!allZero && !allFF) parts.push_back("SMBIOS_UUID:" + detail::to_hex(&sm[i + 8], 16));
                        } else if (stype == 2 && slen >= 8) {
                            if (sm[i + 7] && sm[i + 7] <= strs.size()) parts.push_back("MB_SER:" + strs[sm[i + 7] - 1]);
                            if (sm[i + 5] && sm[i + 5] <= strs.size()) parts.push_back("MB_PROD:" + strs[sm[i + 5] - 1]);
                        }
                        if (stype == 127) break;
                        i = j + 2;
                    }
                }
            }

            if (parts.empty()) {
                char comp[256] = {0}; DWORD cl = sizeof(comp);
                GetComputerNameA(comp, &cl);
                parts.push_back(std::string(comp) + "_CPP_HWID");
            }
            std::string joined;
            for (size_t i = 0; i < parts.size(); ++i) {
                if (i) joined += "|";
                joined += parts[i];
            }
            cached_hwid = detail::sha256_hex(joined);
            return cached_hwid;
        }

        void scan_anti_tamper() {
            if (!auto_protect_enabled) return;
#ifndef _DEBUG
            if (IsDebuggerPresent()) report_tamper_and_terminate("Win32 Native Debugger", "IsDebuggerPresent");
            BOOL rem = FALSE;
            CheckRemoteDebuggerPresent(GetCurrentProcess(), &rem);
            if (rem) report_tamper_and_terminate("Remote Kernel Debugger", "CheckRemoteDebuggerPresent");
#endif
            HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (hSnap != INVALID_HANDLE_VALUE) {
                PROCESSENTRY32 pe{}; pe.dwSize = sizeof(pe);
                if (Process32First(hSnap, &pe)) {
                    const char* bad[] = {"x64dbg","x32dbg","cheatengine","httpdebugger","dnspy","processhacker","ida64","ollydbg","ghidra"};
                    do {
                        std::string p = pe.szExeFile;
                        for (char& c : p) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                        for (const char* b : bad) if (p.find(b) != std::string::npos) { CloseHandle(hSnap); report_tamper_and_terminate(pe.szExeFile, "Blacklisted tool"); return; }
                    } while (Process32Next(hSnap, &pe));
                }
                CloseHandle(hSnap);
            }
        }

        bool has_access() {
            return (!token.empty() && deadline_ms > trusted_now_ms()) || (offline_session && valid_offline_record(offline_record));
        }

        bool login(const std::string& username, const std::string& password) { return auth_core("user", username, password, ""); }
        bool license(const std::string& key) { return auth_core("license", "", "", key); }
        bool register_user(const std::string& username, const std::string& password, const std::string& key) { return auth_core("register", username, password, key); }

        bool check_session() {
            ensure_lock(); ScopedCs g(&cs_lock);
            detail::JsonNode data; std::string code;
            if (!send_signed(ApiPrefix + "/session/check", detail::JsonNode::Obj(), true, data, code)) return false;
            deadline_ms = detail::parse_iso_utc_ms(data.str("accessDeadline"));
            apply_user(data);
            return true;
        }

        std::string get_var(const std::string& var_name) {
            ensure_lock(); ScopedCs g(&cs_lock);
            detail::JsonNode data; std::string code;
            if (!send_signed(ApiPrefix + "/data/get", detail::JsonNode::Obj().set("name", var_name), true, data, code)) return "";
            return data.str("value");
        }

        bool get_metadata(const std::string& key, std::string& out_value) {
            ensure_lock(); ScopedCs g(&cs_lock);
            detail::JsonNode data; std::string code;
            if (!send_signed(ApiPrefix + "/metadata/get", detail::JsonNode::Obj().set("key", key), true, data, code)) return false;
            out_value = data.str("value");
            return true;
        }

        std::string get_metadata(const std::string& key) {
            std::string val;
            return get_metadata(key, val) ? val : "";
        }

        bool get_flag(const std::string& key, bool default_val = false) {
            ensure_lock(); ScopedCs g(&cs_lock);
            detail::JsonNode data; std::string code;
            if (!send_signed(ApiPrefix + "/flags/check", detail::JsonNode::Obj().set("key", key), true, data, code)) return default_val;
            return data.bool_val("enabled");
        }

        bool check_flag(const std::string& key, bool default_val = false) { return get_flag(key, default_val); }

        bool get_script(const std::string& script_name, std::string& out_content, std::string& out_runtime) {
            ensure_lock(); ScopedCs g(&cs_lock);
            detail::JsonNode data; std::string code;
            if (!send_signed(ApiPrefix + "/scripts/get", detail::JsonNode::Obj().set("name", script_name), true, data, code)) return false;
            std::string signed_payload = data.str("signedPayload");
            std::string sig = data.str("signature");
            detail::JsonNode claims;
            if (!detail::parse_json(signed_payload, claims)) { response = {false, "Invalid script payload.", "SCRIPT_INVALID"}; return false; }
            std::string kid = claims.str("keyId");
            auto it = response_keys.find(kid);
            uint8_t pub32[32]; std::string computed_kid;
            if (it == response_keys.end() || !detail::pem_to_raw32_and_keyid(it->second, pub32, computed_kid) || computed_kid != kid ||
                !detail::ed25519::verify_raw32(pub32, reinterpret_cast<const uint8_t*>(signed_payload.data()), signed_payload.size(), sig)) {
                response = {false, "Signed script verification failed.", "SCRIPT_INVALID"};
                return false;
            }
            std::string content = data.str("content");
            if (claims.str("type") != "legitauth.script.v1" || claims.str("name") != script_name ||
                claims.str("sha256") != detail::sha256_hex(content) || (!app_id.empty() && claims.str("appId") != app_id)) {
                response = {false, "Signed script claim mismatch.", "SCRIPT_INVALID"};
                return false;
            }
            out_content = content;
            out_runtime = claims.str("runtime");
            if (out_runtime.empty()) out_runtime = data.str("runtime");
            return true;
        }

        bool change_password(const std::string& current_password, const std::string& new_password) {
            ensure_lock(); ScopedCs g(&cs_lock);
            detail::JsonNode data; std::string code;
            detail::JsonNode req = detail::JsonNode::Obj().set("currentPassword", current_password).set("newPassword", new_password);
            if (!send_signed(ApiPrefix + "/account/password", req, true, data, code)) return false;
            if (cred_kind == "user" && !cred_salt.empty()) {
                std::vector<uint8_t> salt(16);
                detail::random_bytes(salt.data(), 16);
                cred_salt = detail::b64_encode(salt.data(), 16);
                cred_verifier = detail::pbkdf2_sha256_b64(new_password, salt, 120000);
            }
            return true;
        }

        bool check_update(std::string& out_latest_version, std::string& out_download_url, bool& out_available, bool show_dialog = false) {
            ensure_lock(); ScopedCs g(&cs_lock);
            out_available = false;
            detail::JsonNode data; std::string code;
            detail::JsonNode req = detail::JsonNode::Obj()
                .set("owner_id", ownerid).set("secret", secret).set("app_name", name).set("version", version);
            if (!send_signed(ApiPrefix + "/update/check", req, false, data, code)) return false;
            out_available = data.bool_val("updateAvailable");
            out_latest_version = data.str("latestVersion");
            out_download_url = data.str("downloadUrl");
            if (show_dialog && out_available) {
                std::string msg = "Update v" + out_latest_version + " is available (current v" + version + ").\nDownload: " + out_download_url;
                MessageBoxA(NULL, msg.c_str(), (name + " Update").c_str(), MB_OK | MB_ICONINFORMATION);
            }
            return true;
        }

        bool device_start(std::string& out_device_code, std::string& out_user_code, std::string& out_verification_url) {
            ensure_lock(); ScopedCs g(&cs_lock);
            detail::JsonNode data; std::string code;
            detail::JsonNode req = detail::JsonNode::Obj()
                .set("owner_id", ownerid).set("secret", secret).set("app_name", name)
                .set("hwid", get_hwid()).set("installationPublicKey", public_pem);
            if (!send_signed(ApiPrefix + "/device/start", req, false, data, code)) return false;
            out_device_code = data.str("deviceCode");
            out_user_code = data.str("userCode");
            out_verification_url = data.str("verificationUrl");
            return !out_device_code.empty();
        }

        bool device_poll(const std::string& device_code) {
            ensure_lock(); ScopedCs g(&cs_lock);
            std::string proof = detail::JsonNode::Obj().set("action", "devicePoll").set("deviceCode", device_code).dump();
            std::string sig = detail::ed25519::sign_b64(seed, reinterpret_cast<const uint8_t*>(proof.data()), proof.size());
            detail::JsonNode data; std::string code;
            detail::JsonNode req = detail::JsonNode::Obj().set("deviceCode", device_code).set("signature", sig);
            if (!send_signed(ApiPrefix + "/device/poll", req, false, data, code)) return false;
            if (data.str("status") != "approved" || data.str("token").empty()) return false;
            token = data.str("token");
            session_id = data.str("sessionId");
            app_id = data.str("application");
            dev_message = data.str("devMessage");
            server_version = data.str("appVersion");
            deadline_ms = detail::parse_iso_utc_ms(data.str("accessDeadline"));
            if (data.i64("heartbeatSeconds") > 0) {
                double hb = static_cast<double>(data.i64("heartbeatSeconds"));
                heartbeat_sec = (hb < 5.0) ? 5.0 : ((hb > 3600.0) ? 3600.0 : hb);
            }
            apply_user(data);
            identity_snapshot = detail::JsonNode::Obj().set("identityId", identity_id);
            if (const detail::JsonNode* idn = data.get("identity")) identity_snapshot.set_node("identity", *idn);
            offline_session = false;
            start_heartbeat();
            return true;
        }

        bool save_credentials(const std::string& username, const std::string& password = "") {
            return detail::dpapi_save(storage_name + ".credentials", detail::JsonNode::Obj().set("username", username).set("password", password).dump());
        }

        bool load_credentials(std::string& out_username, std::string& out_password) {
            std::string raw;
            if (!detail::dpapi_load(storage_name + ".credentials", raw)) return false;
            detail::JsonNode doc;
            if (!detail::parse_json(raw, doc)) return false;
            out_username = doc.str("username");
            out_password = doc.str("password");
            return !out_username.empty();
        }

        bool clear_credentials() {
            detail::dpapi_delete(storage_name + ".credentials");
            return true;
        }

        bool save_offline() {
            ensure_lock(); ScopedCs g(&cs_lock);
            if (token.empty() || cred_kind.empty()) { response = {false, "Sign in online first.", "NOT_SIGNED_IN"}; return false; }
            detail::JsonNode ch_data; std::string code;
            if (!send_signed(ApiPrefix + "/offline/challenge", detail::JsonNode::Obj(), true, ch_data, code)) return false;
            std::string op = detail::JsonNode::Obj().set("action", "offlinePermit").set("sessionId", session_id).dump();
            std::string proof = detail::JsonNode::Obj().set("challenge", ch_data.str("payload")).set("operation", op).dump();
            std::string sig = detail::ed25519::sign_b64(seed, reinterpret_cast<const uint8_t*>(proof.data()), proof.size());

            detail::JsonNode permit_data;
            if (!send_signed(ApiPrefix + "/offline/permit", detail::JsonNode::Obj().set("challengeId", ch_data.str("challengeId")).set("signature", sig), true, permit_data, code)) return false;

            detail::JsonNode rec = detail::JsonNode::Obj()
                .set("appId", app_id).set("identityId", identity_id)
                .set("kind", cred_kind).set("salt", cred_salt).set("verifier", cred_verifier)
                .set("iterations", static_cast<int64_t>(120000))
                .set_node("permit", permit_data)
                .set("trustedTime", static_cast<int64_t>(trusted_now_ms()))
                .set("localTime", static_cast<int64_t>(detail::wall_now_ms()))
                .set_node("user", identity_snapshot);

            if (!valid_offline_record(rec)) { response = {false, "Offline permit failed verification.", "OFFLINE_INVALID"}; return false; }
            return detail::dpapi_save(storage_name + ".offline." + slot, rec.dump());
        }

        void log(const std::string& message) {
            ensure_lock(); ScopedCs g(&cs_lock);
            detail::JsonNode data; std::string code;
            send_signed(ApiPrefix + "/logs/add", detail::JsonNode::Obj().set("message", message), true, data, code);
        }

        void logout(bool clear_offline = true) {
            stop_heartbeat();
            ensure_lock(); ScopedCs g(&cs_lock);
            if (!token.empty()) {
                detail::JsonNode d; std::string c;
                send_signed(ApiPrefix + "/session/logout", detail::JsonNode::Obj(), true, d, c);
            }
            token.clear(); session_id.clear(); deadline_ms = 0;
            offline_session = false; user_data = UserData();
            if (clear_offline && !slot.empty()) { detail::dpapi_delete(storage_name + ".offline." + slot); slot.clear(); }
        }
    };

    using Auth = LegitAuthApp;
}

namespace AXCAuth = LegitAuth;
