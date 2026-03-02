// crypto/CryptoUtil.cpp
#include "../crypto/CryptoUtil.h"

namespace CryptoUtil {

    std::vector<unsigned char> GenerateRandomKey(size_t length) {
        CryptoPP::AutoSeededRandomPool prng;
        std::vector<unsigned char> key(length);
        prng.GenerateBlock(key.data(), key.size());
        return key;
    }

    std::vector<unsigned char> HMAC_SHA256(const std::vector<unsigned char>& key, const std::string& message) {
        std::vector<unsigned char> mac(CryptoPP::SHA256::DIGESTSIZE);
        CryptoPP::HMAC<CryptoPP::SHA256> hmac(key.data(), key.size());
        hmac.Update(reinterpret_cast<const unsigned char*>(message.data()), message.size());
        hmac.Final(mac.data());
        return mac;
    }

    std::vector<unsigned char> Blake2bHash(const std::string& data, size_t outLen, const std::vector<unsigned char>& key) {
        std::vector<unsigned char> digest(outLen);
    CryptoPP::BLAKE2b blake2b(static_cast<unsigned int>(outLen));
        if (!key.empty()) {
            // 如果提供了密钥，则将其用于 Blake2b 作为密钥哈希
            blake2b.SetKey(key.data(), key.size());
        }
        blake2b.Update(reinterpret_cast<const unsigned char*>(data.data()), data.size());
        blake2b.Final(digest.data());
        return digest;
    }

    std::string Base64Encode(const std::vector<unsigned char>& data) {
        std::string encoded;
        CryptoPP::StringSource ss(data.data(), data.size(), true,
            new CryptoPP::Base64Encoder(
                new CryptoPP::StringSink(encoded),
                false // 不添加换行
            )
        );
        return encoded;
    }

    std::vector<unsigned char> Base64Decode(const std::string& b64) {
        std::vector<unsigned char> decoded;
        CryptoPP::StringSource ss(b64, true,
            new CryptoPP::Base64Decoder(
                new CryptoPP::VectorSink(decoded)
            )
        );
        return decoded;
    }

} // namespace CryptoUtil
