// core/main.cpp
#include <iostream>
#include "../protocol/DSSE.h"

int main() {
    // 1. 系统初始化
    DSSEContext ctx = Setup();

    // 2. 添加文档数据
    Document doc1 { "doc1", {"keyword1", "keyword2"} };
    Document doc2 { "doc2", {"keyword2", "keyword3"} };
    Document doc3 { "doc3", {"keyword1", "keyword3"} };
    Update(ctx, doc1);
    Update(ctx, doc2);
    Update(ctx, doc3);

    std::cout << "------------------------------------------\n";

    // 3. 单关键词查询示例（搜索 "keyword2"）
    std::vector<std::string> query1 = {"keyword2"};
    std::vector<IndexEntry> results1 = Search(ctx, query1);
    // 列出查询结果
    std::cout << "Results for query {keyword2}: ";
    for (auto &entry : results1) {
        std::cout << entry.docID << " ";
    }
    std::cout << std::endl;
    // 验证结果正确性与完整性
    Verify(ctx, results1, query1);

    std::cout << "------------------------------------------\n";

    // 4. 合取查询示例（搜索 "keyword1 AND keyword3"）
    std::vector<std::string> query2 = {"keyword1", "keyword3"};
    std::vector<IndexEntry> results2 = Search(ctx, query2);
    std::cout << "Results for query {keyword1, keyword3}: ";
    for (auto &entry : results2) {
        std::cout << entry.docID << " ";
    }
    std::cout << std::endl;
    Verify(ctx, results2, query2);

    return 0;
}
