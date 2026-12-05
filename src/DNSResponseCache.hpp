#pragma once
#include "dnsguard/DNSMessage.hpp"
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace dnsguard {
class DNSResponseCache {
public:
    struct Stats { std::uint64_t hits, misses; std::size_t entries; };
    std::optional<Bytes> get(const Bytes& query, std::uint64_t policy_epoch);
    void put(const Bytes& query, const Bytes& response, const DNSMessage& parsed_query,
             std::uint64_t policy_epoch);
    Stats stats() const;
private:
    static constexpr std::size_t shard_count_ = 4;
    static constexpr std::size_t entries_per_shard_ = 64;
    struct Ttl { std::size_t offset; std::uint32_t original; };
    struct Entry {
        std::string key;
        Bytes response;
        std::vector<Ttl> ttls;
        std::chrono::steady_clock::time_point inserted;
        std::uint32_t lifetime;
        std::uint64_t policy_epoch;
    };
    struct Shard {
        mutable std::mutex mutex;
        std::list<Entry> entries;
        std::unordered_map<std::string, std::list<Entry>::iterator> index;
    };
    std::array<Shard,shard_count_> shards_;
    std::atomic<std::uint64_t> hits_{0}, misses_{0};
};
}
