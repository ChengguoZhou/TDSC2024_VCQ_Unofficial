// crypto/CryptoUtil.h
#ifndef CRYPTO_UTIL_H
#define CRYPTO_UTIL_H

#include <string>
#include <vector>
#include <cryptopp/hmac.h>
#include <cryptopp/sha.h>
#include <cryptopp/blake2.h>
#include <cryptopp/base64.h>
#include <cryptopp/filters.h>
#include <cryptopp/osrng.h>

namespace CryptoUtil {
    // 生成指定长度的随机密钥（字节）
    std::vector<unsigned char> GenerateRandomKey(size_t length);

    // 计算 HMAC-SHA256: 输入密钥和消息，返回32字节的MAC值
    std::vector<unsigned char> HMAC_SHA256(const std::vector<unsigned char>& key, const std::string& message);

    // 计算 Blake2b 哈希（可选：支持可变输出长度和密钥）
    std::vector<unsigned char> Blake2bHash(const std::string& data, size_t outLen = 32, const std::vector<unsigned char>& key = {});

    // 将二进制数据编码为 Base64 字符串
    std::string Base64Encode(const std::vector<unsigned char>& data);

    // 将 Base64 字符串解码为二进制数据
    std::vector<unsigned char> Base64Decode(const std::string& b64);
}

#endif // CRYPTO_UTIL_H
