// Measure an ordinary Tapscript Miniscript satisfier using public labels and
// 64-byte dummy responses. Never use these bytes as actual signatures.
#include <script/miniscript.h>
#include <algorithm>
#include <cassert>
#include <iostream>

using Result = miniscript::Availability;
using Bytes = std::vector<unsigned char>;
struct Recorder {
    using Key = char;
    std::string allowed;
    bool older;
    mutable int checks{0};
    mutable std::string calls{}, returned{};
    auto MsContext() const { return miniscript::MiniscriptContext::TAPSCRIPT; }
    bool KeyCompare(char a, char b) const { return a < b; }
    std::optional<char> FromString(std::span<const char>& s) const {
        if (s.size() == 1) return s[0];
        return {};
    }
    Bytes ToPKBytes(char id) const { return Bytes(32, id); }
    bool CheckOlder(uint32_t n) const {
        assert(n == 144);
        ++checks;
        return older;
    }
    bool CheckAfter(uint32_t) const { return false; }
    Result Sign(char id, Bytes& b) const {
        calls.push_back(id);
        if (allowed.find(id) == std::string::npos) return Result::NO;
        returned.push_back(id);
        b.assign(64, id);
        return Result::YES;
    }
    Result SatSHA256(const Bytes&, Bytes&) const { return Result::NO; }
    Result SatRIPEMD160(const Bytes&, Bytes&) const { return Result::NO; }
    Result SatHASH256(const Bytes&, Bytes&) const { return Result::NO; }
    Result SatHASH160(const Bytes&, Bytes&) const { return Result::NO; }
};

// Expected label order is specific to the pinned revision. The design
// requirement concerns the set of requests, independent of traversal order.
void measure(const std::string& expr, std::string allowed, bool older,
             std::string requested, std::string returned, std::string selected)
{
    Recorder rec{allowed, older};
    const auto node = miniscript::FromString(expr, rec);
    assert(node && node->IsSane());
    std::vector<Bytes> stack;
    const auto ok = node->Satisfy(rec, stack);
    std::string kept;
    for (const auto& item : stack) {
        if (item.size() == 64) kept.push_back(static_cast<char>(item.front()));
    }
    assert(rec.checks == (expr.find("older(") != std::string::npos ? 1 : 0));
    assert(rec.calls == requested && rec.returned == returned);
    assert(ok == (selected.empty() ? Result::NO : Result::YES));
    assert(kept == selected);
    std::cout << expr << "  available=" << allowed
              << "  older=" << (rec.checks ? (older ? "yes" : "no") : "-")
              << "  called=" << rec.calls << "  returned=" << rec.returned
              << "  selected=" << (kept.empty() ? "no solution" : kept) << '\n';
}

int main()
{
    const std::string quorum = "multi_a(2,A,B,C)";
    measure(quorum, "ABC", false, "CBA", "CBA", "CB");
    measure(quorum, "AB", false, "CBA", "BA", "BA");
    measure(quorum, "A", false, "CBA", "A", "");
    const std::string either = "or_i(pk(A),and_v(v:older(144),pk(B)))";
    measure(either, "AB", false, "AB", "AB", "A");
    measure(either, "B", false, "AB", "B", "");
    measure(either, "B", true, "AB", "B", "B");
    const std::string delayed = "and_v(v:older(144),pk(B))";
    measure(delayed, "B", false, "B", "B", "");
    measure(delayed, "B", true, "B", "B", "B");
}
