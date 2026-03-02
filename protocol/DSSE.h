// protocol/DSSE.h
#ifndef DSSE_H
#define DSSE_H

#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include "../crypto/CryptoUtil.h"

// 文档结构：包含文档ID（字符串）和关键词集合
struct Document {
    std::string docID;
    std::vector<std::string> keywords;
};

// 单个索引项结构：存储文档ID及其验证标签
struct IndexEntry {
    std::string docID;
    std::string tag; // Base64编码的验证标签（HMAC 等）
};

// DSSE 上下文，包含客户端密钥/状态和服务端索引
struct DSSEContext {
    // 密钥
    std::vector<unsigned char> keyToken;   // 用于生成查询令牌的主密钥 (HMAC-SHA256)
    std::vector<unsigned char> keyVerify;  // 用于生成验证标签的密钥 (HMAC-SHA256)

    // 客户端字典：每个关键词维护一个状态（如计数器和当前令牌种子）
    struct KeywordState {
        unsigned int counter;    // 已添加该关键词的文档数量计数
        std::string lastToken;   // 当前关键词对应的最新搜索令牌（Base64字符串）
    };
    std::unordered_map<std::string, KeywordState> Dict;

    // 服务端存储的加密索引（倒排索引和缓存）
    // 倒排索引 T_i：关键词 -> 尚未检索的索引项列表
    std::unordered_map<std::string, std::vector<IndexEntry>> EDB;  
    // 缓存索引 EDBcache：关键词 -> 已经检索过的索引项列表
    std::unordered_map<std::string, std::vector<IndexEntry>> EDBcache;
};

// 四大算法接口
DSSEContext Setup();
void Update(DSSEContext &ctx, const Document &doc);
std::vector<IndexEntry> Search(DSSEContext &ctx, const std::vector<std::string> &queryKeywords);
bool Verify(DSSEContext &ctx, const std::vector<IndexEntry> &results, const std::vector<std::string> &queryKeywords);

#endif // DSSE_H
