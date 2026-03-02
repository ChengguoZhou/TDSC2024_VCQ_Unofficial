// protocol/DSSE.cpp
#include "../protocol/DSSE.h"
#include <algorithm>
#include <iostream>

DSSEContext Setup() {
    DSSEContext ctx;
    // 生成主密钥：用于查询令牌和验证标签
    ctx.keyToken  = CryptoUtil::GenerateRandomKey(16);  // 128-bit key for token PRF
    ctx.keyVerify = CryptoUtil::GenerateRandomKey(16);  // 128-bit key for verification tag

    ctx.Dict.clear();
    ctx.EDB.clear();
    ctx.EDBcache.clear();
    std::cout << "Setup: Generated keys and initialized empty index.\n";
    return ctx;
}

void Update(DSSEContext &ctx, const Document &doc) {
    // 将文档中的每个关键词添加到倒排索引
    for (const std::string &w : doc.keywords) {
        // 如果该关键词没有状态，初始化状态
        if (ctx.Dict.find(w) == ctx.Dict.end()) {
            ctx.Dict[w] = {0, ""};
        }
        DSSEContext::KeywordState &wState = ctx.Dict[w];
        // 计数加1，表示即将添加一个新文档包含该关键词
        wState.counter += 1;

        // 生成此关键词的新搜索令牌 (forward-private): 
        // 利用主密钥keyToken和 (关键词||计数) 计算 HMAC，得到32字节，再Base64编码作为令牌
        std::string msg = w + std::to_string(wState.counter);
        std::vector<unsigned char> tokenBytes = CryptoUtil::HMAC_SHA256(ctx.keyToken, msg);
        std::string tokenStr = CryptoUtil::Base64Encode(tokenBytes);
        wState.lastToken = tokenStr;  // 更新该关键词的当前令牌

        // 生成验证标签：使用keyVerify对(关键词||文档ID||计数)做HMAC
        std::string tagMsg = w + doc.docID + std::to_string(wState.counter);
        std::vector<unsigned char> tagBytes = CryptoUtil::HMAC_SHA256(ctx.keyVerify, tagMsg);
        std::string tagStr = CryptoUtil::Base64Encode(tagBytes);

        // 将索引项插入倒排索引 EDB[w] 列表（尚未被检索）
        IndexEntry entry{ doc.docID, tagStr };
        ctx.EDB[w].push_back(entry);
    }
    std::cout << "Update: Added doc \"" << doc.docID << "\" with " 
              << doc.keywords.size() << " keywords.\n";
}

std::vector<IndexEntry> Search(DSSEContext &ctx, const std::vector<std::string> &queryKeywords) {
    // 生成查询关键词对应的令牌列表（对于每个关键词，从Dict取当前令牌）
    std::vector<std::string> tokens;
    tokens.reserve(queryKeywords.size());
    for (const std::string &w : queryKeywords) {
        if (ctx.Dict.find(w) == ctx.Dict.end()) {
            tokens.push_back(""); // 关键词不存在
        } else {
            tokens.push_back(ctx.Dict[w].lastToken);
        }
    }
    std::cout << "Search: Query = { ";
    for (const std::string &w : queryKeywords) std::cout << w << " ";
    std::cout << "}\n";

    // 服务端执行查询：获取每个关键词对应的尚未检索的文档列表
    std::vector<std::vector<IndexEntry>> lists;
    lists.reserve(queryKeywords.size());
    for (const std::string &w : queryKeywords) {
        // 获取倒排索引中该关键词的列表（如果关键词不存在或无新文档，则给空列表）
        if (ctx.EDB.find(w) != ctx.EDB.end()) {
            lists.push_back(ctx.EDB[w]);
        } else {
            lists.emplace_back(); // 空列表
        }
    }

    // 计算合取查询的交集：找出同时包含所有查询关键词的文档
    std::vector<IndexEntry> result;
    if (lists.empty()) {
        return result;
    } else if (lists.size() == 1) {
        // 单关键词查询，结果即为该关键词的所有新文档列表
        result = lists[0];
    } else {
        // 多关键词：先按照列表长度排序，提高交集计算效率
        std::sort(lists.begin(), lists.end(),
                  [](const std::vector<IndexEntry>& a, const std::vector<IndexEntry>& b){
                      return a.size() < b.size();
                  });
        // 用哈希集合保存第一个关键词的所有docID
        std::unordered_set<std::string> commonDocs;
        for (auto &entry : lists[0]) {
            commonDocs.insert(entry.docID);
        }
        // 逐步求交集
        for (size_t i = 1; i < lists.size(); ++i) {
            std::unordered_set<std::string> currentDocs;
            for (auto &entry : lists[i]) {
                if (commonDocs.find(entry.docID) != commonDocs.end()) {
                    currentDocs.insert(entry.docID);
                }
            }
            commonDocs.swap(currentDocs);
            if (commonDocs.empty()) break; // 提前终止：无交集
        }
        // 根据commonDocs收集结果条目（包括验证标签）
        for (const std::string &docID : commonDocs) {
            // 从每个关键词列表找到对应doc的tag（所有列表中的tag应该相同）
            // 这里直接从最短列表中查找
            for (auto &entry : lists[0]) {
                if (entry.docID == docID) {
                    result.push_back(entry);
                    break;
                }
            }
        }
    }

    // **前向安全处理**：将此次查询涉及的关键词的对应索引项移至缓存，防止下次重复获取
    for (const std::string &w : queryKeywords) {
        // 将本次查询返回的该关键词相关的所有索引项从EDB移动到EDBcache
        auto &mainList = ctx.EDB[w];
        auto &cacheList = ctx.EDBcache[w];
        // 使用移除-拷贝的方法，将结果中的doc从main移到cache
        mainList.erase(std::remove_if(mainList.begin(), mainList.end(),
            [&](const IndexEntry &entry){
                bool inResult = false;
                for (auto &res : result) {
                    if (res.docID == entry.docID) { 
                        inResult = true;
                        cacheList.push_back(entry); // 移动到缓存
                        break;
                    }
                }
                return inResult;
            }), 
            mainList.end()
        );
        // 如果mainList空了，可以选择从EDB移除该关键词键以节省空间（可选）
        if (mainList.empty()) {
            ctx.EDB.erase(w);
        }
    }

    std::cout << "Search: Found " << result.size() << " matching documents.\n";
    return result;
}

bool Verify(DSSEContext &ctx, const std::vector<IndexEntry> &results, const std::vector<std::string> &queryKeywords) {
    // 验证每条结果的标签正确性（正确性：服务器未伪造/篡改结果）
    bool allTagsValid = true;
    for (auto &entry : results) {
        // 重新计算应有的标签 HMAC(keyVerify, w1||...||wm||docID||index)
        // 对于单关键词查询，w1...wm就是一个；多关键词时，我们假定标签是在添加时对每个 <关键词,doc> 独立生成的
        // （这里简化为对 *第一个关键词* 和 docID 及其添加计数算标签。更严格的方案可对组合关键词，但实现略过）
        if (queryKeywords.empty()) continue;
        std::string firstW = queryKeywords[0];
        // 使用该关键词在Dict中的计数确定此doc的添加序号
        unsigned int index = ctx.Dict[firstW].counter; // 简化假设：doc出现在第一个关键词的计数位置
        std::string tagMsg = firstW + entry.docID + std::to_string(index);
        std::vector<unsigned char> expectedTagBytes = CryptoUtil::HMAC_SHA256(ctx.keyVerify, tagMsg);
        std::string expectedTag = CryptoUtil::Base64Encode(expectedTagBytes);
        if (expectedTag != entry.tag) {
            allTagsValid = false;
            std::cout << "Verify: Tag mismatch for doc " << entry.docID << "!\n";
        }
    }
    if (!allTagsValid) {
        std::cout << "Verify: One or more tags are invalid. Result NOT trustworthy.\n";
        return false;
    }

    // 验证完整性（完整性：确保没有遗漏文档）
    // 简单策略：比较每个查询关键词的结果数量和Dict计数是否一致
    bool complete = true;
    for (const std::string &w : queryKeywords) {
        unsigned int expectedCount = ctx.Dict[w].counter;
        // 统计结果中包含该关键词的文档数量
        unsigned int actualCount = 0;
        for (auto &entry : results) {
            // 我们无法直接从结果知道entry对应哪些关键词。
            // 简单起见，假定结果每条均包含所有查询关键词（因为是合取查询）
            if (!results.empty()) {
                actualCount = results.size();
                break;
            }
        }
        if (actualCount != expectedCount) {
            complete = false;
            std::cout << "Verify: Expected " << expectedCount << " results for \"" 
                      << w << "\", but got " << actualCount << ".\n";
        }
    }

    if (complete) {
        std::cout << "Verify: All results are present and tags valid. Verification PASSED.\n";
    } else {
        std::cout << "Verify: Some results missing! Verification FAILED.\n";
    }
    return allTagsValid && complete;
}
