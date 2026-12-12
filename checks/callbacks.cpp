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
    mutable std::string calls{};
    auto MsContext() const { return miniscript::MiniscriptContext::TAPSCRIPT; }
    bool KeyCompare(char a, char b) const { return a < b; }
    std::optional<char> FromString(std::span<const char>& s) const {
        if (s.size() == 1) return s[0];
        return {};
    }
    Bytes ToPKBytes(char id) const { return Bytes(32, id); }
    bool CheckOlder(uint32_t) const { return false; }
    bool CheckAfter(uint32_t) const { return false; }
    Result Sign(char id, Bytes& b) const {
        calls.push_back(id);
        if (allowed.find(id) == std::string::npos) return Result::NO;
        b.assign(64, id);
        return Result::YES;
    }
    Result SatSHA256(const Bytes&, Bytes&) const { return Result::NO; }
    Result SatRIPEMD160(const Bytes&, Bytes&) const { return Result::NO; }
    Result SatHASH256(const Bytes&, Bytes&) const { return Result::NO; }
    Result SatHASH160(const Bytes&, Bytes&) const { return Result::NO; }
};

void measure(const std::string& expr, std::string allowed, int expected_calls,
             int expected_used, bool sane = true)
{
    Recorder rec{allowed};
    const auto node = miniscript::FromString(expr, rec);
    assert(node && node->IsSane() == sane);
    std::vector<Bytes> stack;
    const auto ok = node->Satisfy(rec, stack);
    const int used = std::count_if(stack.begin(), stack.end(),
                                   [](auto& b) { return b.size() == 64; });
    std::cout << expr << "  available=" << allowed << "  sane=" << sane
              << "  requested=" << rec.calls << "  used=" << used << std::endl;
    assert(int(rec.calls.size()) == expected_calls);
    assert((ok == Result::YES) == (expected_used > 0));
    if (expected_used > 0) assert(used == expected_used);
}

int main()
{
    measure("multi_a(2,A,B,C)", "ABC", 3, 2);
    measure("multi_a(2,A,B,C)", "AB", 3, 2);
    measure("multi_a(2,A,B,C)", "A", 3, 0);
    measure("or_i(pk(A),pk(B))", "AB", 2, 1);
    measure("or_d(pk(A),pk(B))", "AB", 2, 1);
    measure("thresh(2,or_d(pk(A),pk(D)),a:or_d(pk(B),pk(E)),a:or_d(pk(C),pk(F)))",
            "ABCDEF", 6, 2);
    measure("thresh(2,multi_a(1,A,D),a:multi_a(1,B,E),a:multi_a(1,C,F))",
            "ABCDEF", 6, 2);
    measure("thresh(2,or_i(pk(A),pk(D)),a:or_i(pk(B),pk(E)),a:or_i(pk(C),pk(F)))",
            "ABCDEF", 6, 0, false);
}
