#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "core/Logger.h"
#include "core/Resolver.h"

namespace {

constexpr size_t kMaxUpstreams = 32;
constexpr size_t kTypeAIndex = 0;
constexpr size_t kTypeAaaaIndex = 1;

struct Settings {
    uint32_t dropPercentA = 0;
    uint32_t dropPercentAaaa = 100;
    uint32_t delayMs = 20;
    uint32_t seed = 1;
    size_t upstreamCount = 1;
    std::array<std::array<uint64_t, 2>, kMaxUpstreams> attempts{};
    std::array<std::array<uint64_t, 2>, kMaxUpstreams> drops{};
};

Settings g_settings;

size_t upstreamIndex(const std::string& name) {
    if (name.size() < 5 || name.compare(0, 4, "fake") != 0) {
        throw std::runtime_error("benchmark upstream name must be fake<N>");
    }
    const size_t value = static_cast<size_t>(std::stoul(name.substr(4)));
    if (value >= kMaxUpstreams) throw std::runtime_error("too many fake upstreams");
    return value;
}

uint32_t lossTicket(uint16_t queryId, size_t serverIndex, uint32_t seed) {
    // Stable integer mixing: deterministic across runs and standard-library versions.
    uint32_t value = static_cast<uint32_t>(queryId) ^ (seed * 0x9E3779B9u);
    value ^= static_cast<uint32_t>(serverIndex + 1) * 0x85EBCA6Bu;
    value ^= value >> 16;
    value *= 0x7FEB352Du;
    value ^= value >> 15;
    return value % 100u;
}

class SimulatedLossUpstream final : public Upstream {
public:
    explicit SimulatedLossUpstream(const UpstreamConfig& config)
        : Upstream(config.name, config.type), index_(upstreamIndex(config.name)) {}

    bool exchange(const dns::Bytes& query, dns::Bytes& response, std::string& error) override {
        dns::Query parsed;
        if (!dns::parseQuery(query, parsed)) {
            error = "benchmark fake received an invalid DNS query";
            return false;
        }
        if (parsed.type != dns::kTypeA && parsed.type != dns::kTypeAaaa) {
            error = "benchmark fake received an unsupported query type";
            return false;
        }

        const size_t typeIndex = parsed.type == dns::kTypeA ? kTypeAIndex : kTypeAaaaIndex;
        ++g_settings.attempts[index_][typeIndex];
        const uint32_t lossPercent = parsed.type == dns::kTypeA
            ? g_settings.dropPercentA
            : g_settings.dropPercentAaaa;
        const bool dropped = lossPercent == 100u ||
            (lossPercent != 0u && lossTicket(parsed.id, index_, g_settings.seed) < lossPercent);
        if (dropped) {
            ++g_settings.drops[index_][typeIndex];
            // Models a timed-out exchange, not a real packet or production socket timeout.
            std::this_thread::sleep_for(std::chrono::milliseconds(g_settings.delayMs));
            error = "simulated response loss / exchange timeout";
            return false;
        }

        const char* address = parsed.type == dns::kTypeA ? "192.0.2.44" : "2001:db8::44";
        response = dns::makeLocalIpResponse(query, parsed, address);
        if (response.empty()) {
            error = "could not build deterministic DNS answer";
            return false;
        }
        return true;
    }

private:
    size_t index_;
};

uint32_t parseU32(const char* text, const char* option) {
    const unsigned long value = std::stoul(text);
    if (value > UINT32_MAX) throw std::runtime_error(std::string(option) + " is too large");
    return static_cast<uint32_t>(value);
}

struct Options {
    size_t iterations = 50;
    size_t upstreamCount = 1;
    uint32_t lossA = 0;
    uint32_t lossAaaa = 100;
    uint32_t delayMs = 20;
    uint32_t seed = 1;
    bool warmCache = false;
    bool legacyPolicy = false;
};

Options parseArgs(int argc, char** argv) {
    Options options;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (i + 1 >= argc) throw std::runtime_error("missing value after " + arg);
        const char* value = argv[++i];
        if (arg == "--iterations") options.iterations = parseU32(value, "--iterations");
        else if (arg == "--upstreams") options.upstreamCount = parseU32(value, "--upstreams");
        else if (arg == "--loss-a") options.lossA = parseU32(value, "--loss-a");
        else if (arg == "--loss-aaaa") options.lossAaaa = parseU32(value, "--loss-aaaa");
        else if (arg == "--delay-ms") options.delayMs = parseU32(value, "--delay-ms");
        else if (arg == "--seed") options.seed = parseU32(value, "--seed");
        else if (arg == "--cache") {
            const std::string mode = value;
            if (mode == "warm") options.warmCache = true;
            else if (mode == "cold") options.warmCache = false;
            else throw std::runtime_error("--cache must be cold or warm");
        } else if (arg == "--policy") {
            const std::string policy = value;
            if (policy == "current") options.legacyPolicy = false;
            else if (policy == "legacy") options.legacyPolicy = true;
            else throw std::runtime_error("--policy must be current or legacy");
        } else {
            throw std::runtime_error("unknown option: " + arg);
        }
    }

    if (options.iterations == 0) throw std::runtime_error("--iterations must be positive");
    if (options.upstreamCount == 0 || options.upstreamCount > kMaxUpstreams)
        throw std::runtime_error("--upstreams must be between 1 and 32");
    if (options.lossA > 100 || options.lossAaaa > 100)
        throw std::runtime_error("loss percentages must be between 0 and 100");
    if (options.delayMs > 60000) throw std::runtime_error("--delay-ms must not exceed 60000");
    return options;
}

uint64_t percentile(const std::vector<uint64_t>& sorted, uint32_t numerator, uint32_t denominator) {
    if (sorted.empty()) return 0;
    const size_t index = (sorted.size() * numerator + denominator - 1) / denominator - 1;
    return sorted[index];
}

}  // namespace

std::unique_ptr<Upstream> Upstream::create(const UpstreamConfig& config, const UpstreamProxyConfig&) {
    return std::make_unique<SimulatedLossUpstream>(config);
}

bool Upstream::ping(uint32_t& rttMs, std::string& error) {
    rttMs = 0;
    error = "benchmark fake does not perform latency refresh";
    return false;
}

int main(int argc, char** argv) {
    try {
        const Options options = parseArgs(argc, argv);
        g_settings = {};
        g_settings.dropPercentA = options.lossA;
        g_settings.dropPercentAaaa = options.lossAaaa;
        g_settings.delayMs = options.delayMs;
        g_settings.seed = options.seed;
        g_settings.upstreamCount = options.upstreamCount;

        Config config;
        config.defaultTarget = options.upstreamCount == 1 ? "fake0" : "benchmark-pool";
        config.dnssecValidation = false;
        config.cacheEntries = options.iterations + 8;
        for (size_t index = 0; index < options.upstreamCount; ++index) {
            UpstreamConfig upstream;
            upstream.name = "fake" + std::to_string(index);
            upstream.type = "plain";
            config.upstreams.push_back(std::move(upstream));
        }
        if (options.upstreamCount > 1) {
            PoolConfig pool;
            pool.name = "benchmark-pool";
            pool.strategy = "failover";
            for (size_t index = 0; index < options.upstreamCount; ++index)
                pool.servers.push_back("fake" + std::to_string(index));
            config.pools.push_back(std::move(pool));
        }

        Logger logger;
        Resolver resolver(config, logger);
        std::vector<uint64_t> elapsedMs;
        elapsedMs.reserve(options.iterations);
        uint64_t partialCount = 0;
        uint64_t allowedCount = 0;
        uint64_t failedCount = 0;

        for (size_t iteration = 0; iteration < options.iterations; ++iteration) {
            const std::string host = options.warmCache
                ? "warm.benchmark.invalid"
                : "cold-" + std::to_string(iteration) + ".benchmark.invalid";
            std::vector<std::string> addresses;
            const auto start = std::chrono::steady_clock::now();
            LookupVerdict verdict = resolver.resolveAddresses(host, "127.0.0.1", addresses);
            const auto finish = std::chrono::steady_clock::now();
            elapsedMs.push_back(static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::microseconds>(finish - start).count()));
            if (options.legacyPolicy && verdict == LookupVerdict::PartialAllowed) {
                addresses.clear();
                verdict = LookupVerdict::Failed;
            }
            switch (verdict) {
                case LookupVerdict::PartialAllowed: ++partialCount; break;
                case LookupVerdict::Allowed: ++allowedCount; break;
                default: ++failedCount; break;
            }
        }

        std::sort(elapsedMs.begin(), elapsedMs.end());
        uint64_t attemptsA = 0;
        uint64_t attemptsAaaa = 0;
        uint64_t dropsA = 0;
        uint64_t dropsAaaa = 0;
        for (size_t index = 0; index < options.upstreamCount; ++index) {
            attemptsA += g_settings.attempts[index][kTypeAIndex];
            attemptsAaaa += g_settings.attempts[index][kTypeAaaaIndex];
            dropsA += g_settings.drops[index][kTypeAIndex];
            dropsAaaa += g_settings.drops[index][kTypeAaaaIndex];
        }

        std::cout << std::fixed << std::setprecision(3)
                  << "{\"policy\":\"" << (options.legacyPolicy ? "legacy-simulated" : "current")
                  << "\",\"cache\":\"" << (options.warmCache ? "warm" : "cold")
                  << "\",\"iterations\":" << options.iterations
                  << ",\"upstreams\":" << options.upstreamCount
                  << ",\"loss_a_percent\":" << options.lossA
                  << ",\"loss_aaaa_percent\":" << options.lossAaaa
                  << ",\"delay_ms\":" << options.delayMs
                  << ",\"seed\":" << options.seed
                  << ",\"elapsed_p50_us\":" << percentile(elapsedMs, 50, 100)
                  << ",\"elapsed_p95_us\":" << percentile(elapsedMs, 95, 100)
                  << ",\"elapsed_p99_us\":" << percentile(elapsedMs, 99, 100)
                  << ",\"partial_count\":" << partialCount
                  << ",\"allowed_count\":" << allowedCount
                  << ",\"failed_count\":" << failedCount
                  << ",\"attempts_a\":" << attemptsA
                  << ",\"attempts_aaaa\":" << attemptsAaaa
                  << ",\"drops_a\":" << dropsA
                  << ",\"drops_aaaa\":" << dropsAaaa << "}\n";
        return 0;
    } catch (const std::exception& exception) {
        std::cerr << "benchmark error: " << exception.what() << '\n';
        return 2;
    }
}
