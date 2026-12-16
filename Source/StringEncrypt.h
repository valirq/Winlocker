#pragma once
#include <string>
#include <array>
#include <cstdint>

namespace XorStr
{
    constexpr uint8_t Key = 0x5A;
    template <size_t N>
    constexpr std::array<char, N> Encrypt(const char(&str)[N])
    {
        std::array<char, N> result{};
        for (size_t i = 0; i < N; ++i)
            result[i] = str[i] ^ (Key + (i % 13));
        return result;
    }
    template <size_t N>
    class DecryptedString
    {
    private:
        std::array<char, N> m_data;
    public:
        constexpr DecryptedString(const std::array<char, N>& encrypted) : m_data(encrypted) {}
        std::string Get()
        {
            std::string result;
            result.resize(N - 1);
            for (size_t i = 0; i < N - 1; ++i)
                result[i] = m_data[i] ^ (Key + (i % 13));
            return result;
        }
    };
}
// Макрос XS будет работать только со строковыми литералами!
#define XS(str) (XorStr::DecryptedString<sizeof(str)>(XorStr::Encrypt(str)).Get().c_str())