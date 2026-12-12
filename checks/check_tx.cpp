// Test-only adapter for bitcoin-hashcover/bitcoin f546324f.
// Each input line is one serialized CTxOut and its spending transaction, in hex.
// All signatures are verified by the unmodified library. No node or network.
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <streams.h>
#include <util/strencodings.h>

#include <iostream>
#include <string>

int main()
{
    constexpr auto flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS |
        SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_CHECKSHRINCS |
        SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_CLEANSTACK |
        SCRIPT_VERIFY_MINIMALDATA | SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS |
        SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE |
        SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION |
        SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM;
    std::string prev, spend;
    while (std::cin >> prev >> spend) {
        const auto p = ParseHex(prev);
        const auto t = ParseHex(spend);
        SpanReader pr{p}, tr{t};
        CTxOut coin;
        pr >> coin;
        const CTransaction tx{deserialize, TX_WITH_WITNESS, tr};
        if (!pr.empty() || !tr.empty() || tx.vin.size() != 1) return 2;
        PrecomputedTransactionData data;
        data.Init(tx, {coin}, true);
        TransactionSignatureChecker checker{&tx, 0, coin.nValue, data,
                                             MissingDataBehavior::ASSERT_FAIL};
        const auto& in = tx.vin.at(0);
        ScriptError err{};
        const bool valid = VerifyScript(in.scriptSig, coin.scriptPubKey,
                                        &in.scriptWitness, flags, checker, &err);
        std::cout << valid << " " << GetSerializeSize(in.scriptWitness)
                  << " " << ScriptErrorString(err) << '\n';
    }
}
