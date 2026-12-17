// Copyright (c) 2026 The Ravencoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "consensus/pqanchorbind.h"

#include "assets/assets.h"
#include "script/script.h"

#include <algorithm>
#include <set>
#include <vector>

bool GetPQNativeProgram(const CScript& script, unsigned char& version, uint256& program)
{
    int nVersion = -1;
    std::vector<unsigned char> witness;
    if (!script.IsWitnessProgram(nVersion, witness) || (nVersion != 2 && nVersion != 3) || witness.size() != 32)
        return false;
    version = static_cast<unsigned char>(nVersion);
    std::copy(witness.begin(), witness.end(), program.begin());
    return true;
}

bool GetPQAssetHolderProgram(const CScript& script, unsigned char& version, uint256& program)
{
    std::string name;
    CAmount amount = 0;
    int nVersion = 0;
    if (!GetAssetInfoFromScript(script, name, amount) ||
        !GetPQAssetProgramVersion(script, program, nVersion) || (nVersion != 2 && nVersion != 3))
        return false;
    version = static_cast<unsigned char>(nVersion);
    return true;
}

bool IsLivePQPin(const CAnchorBindView& view, const COutPoint& outpoint, const CScript& script)
{
    unsigned char version = 0;
    uint256 program;
    if (!GetPQNativeProgram(script, version, program))
        return false;
    CAnchorBindState state;
    return view.Get(CAnchorBindKey(outpoint.hash, version, program), state) &&
           state.IsBound() && state.nPin == outpoint.n;
}

bool GetPQPinBatch(const CAnchorBindView& view, const COutPoint& outpoint, const CScript& script,
                   std::vector<COutPoint>& batch)
{
    batch.clear();
    unsigned char version = 0;
    uint256 program;
    if (!GetPQNativeProgram(script, version, program))
        return false;
    CAnchorBindState state;
    if (!view.Get(CAnchorBindKey(outpoint.hash, version, program), state) ||
        !state.IsBound() || state.nPin != outpoint.n)
        return false;
    for (uint32_t n : state.vLinked)
        batch.emplace_back(outpoint.hash, n);
    return true;
}

bool GetPQPinForAsset(const CAnchorBindView& view, const COutPoint& asset, const CScript& script, COutPoint& pin)
{
    unsigned char version = 0;
    uint256 program;
    if (!GetPQAssetHolderProgram(script, version, program))
        return false;
    CAnchorBindState state;
    if (!view.Get(CAnchorBindKey(asset.hash, version, program), state) ||
        std::find(state.vLinked.begin(), state.vLinked.end(), asset.n) == state.vLinked.end())
        return false;
    pin = COutPoint(asset.hash, state.nPin);
    return true;
}

void GetPQPinOutputs(const CTransaction& tx, std::map<std::pair<unsigned char, uint256>, uint32_t>& pins)
{
    pins.clear();
    for (size_t n = 0; n < tx.vout.size(); ++n) {
        unsigned char version = 0;
        uint256 program;
        if (GetPQNativeProgram(tx.vout[n].scriptPubKey, version, program))
            pins.emplace(std::make_pair(version, program), static_cast<uint32_t>(n)); // keeps the first
    }
}

namespace {

typedef std::pair<unsigned char, uint256> Program;

/** Asset outputs this transaction pays to each post-quantum program. */
void BatchOutputs(const CTransaction& tx, std::map<Program, std::vector<uint32_t>>& batches)
{
    for (size_t n = 0; n < tx.vout.size(); ++n) {
        unsigned char version = 0;
        uint256 program;
        if (GetPQAssetHolderProgram(tx.vout[n].scriptPubKey, version, program))
            batches[std::make_pair(version, program)].push_back(static_cast<uint32_t>(n));
    }
}

bool Counted(const Coin& coin, int pqActivationHeight)
{
    return !coin.IsSpent() && coin.nHeight >= static_cast<uint32_t>(pqActivationHeight);
}

} // namespace

bool CheckPQAnchorBind(const CTransaction& tx, const std::vector<Coin>& vinCoins,
                       const CAnchorBindView& view, int pqActivationHeight, int nHeight,
                       bool fEnforce, CValidationState& state)
{
    if (!fEnforce || pqActivationHeight < 0 || nHeight < pqActivationHeight)
        return true;
    if (!tx.IsCoinBase() && vinCoins.size() != tx.vin.size())
        return state.DoS(100, false, REJECT_INVALID, "bad-pq-pin-state");

    // Every asset paid to a post-quantum program comes with its pin.
    std::map<Program, std::vector<uint32_t>> batches;
    BatchOutputs(tx, batches);
    std::map<Program, uint32_t> pins;
    GetPQPinOutputs(tx, pins);
    for (const auto& batch : batches) {
        if (!pins.count(batch.first))
            return state.DoS(100, false, REJECT_INVALID, "bad-pq-pin-missing");
    }

    // A pin leaves only with the rest of its batch.
    std::set<COutPoint> spent;
    for (const CTxIn& input : tx.vin)
        spent.insert(input.prevout);
    for (size_t i = 0; i < vinCoins.size(); ++i) {
        if (!Counted(vinCoins[i], pqActivationHeight))
            continue;
        std::vector<COutPoint> batch;
        if (!GetPQPinBatch(view, tx.vin[i].prevout, vinCoins[i].out.scriptPubKey, batch))
            continue;
        for (const COutPoint& asset : batch) {
            if (!spent.count(asset))
                return state.DoS(100, false, REJECT_INVALID, "bad-pq-pin-spend");
        }
    }
    return true;
}

bool ApplyPQAnchorBind(const CTransaction& tx, const std::vector<Coin>& vinCoins,
                       CAnchorBindView& view, int pqActivationHeight, int nHeight,
                       std::string& strError)
{
    if (pqActivationHeight < 0 || nHeight < pqActivationHeight)
        return true;
    if (!tx.IsCoinBase() && vinCoins.size() != tx.vin.size()) {
        strError = "bad-pq-pin-state";
        return false;
    }

    // Spent batch outputs leave their batch; a spent pin ends it.
    for (size_t i = 0; i < vinCoins.size(); ++i) {
        const Coin& coin = vinCoins[i];
        if (!Counted(coin, pqActivationHeight))
            continue;
        const COutPoint& prevout = tx.vin[i].prevout;
        unsigned char version = 0;
        uint256 program;
        const bool fAsset = GetPQAssetHolderProgram(coin.out.scriptPubKey, version, program);
        if (!fAsset && !GetPQNativeProgram(coin.out.scriptPubKey, version, program))
            continue;
        const CAnchorBindKey key(prevout.hash, version, program);
        CAnchorBindState state;
        if (!view.Get(key, state))
            continue;
        if (fAsset) {
            state.vLinked.erase(std::remove(state.vLinked.begin(), state.vLinked.end(), prevout.n),
                                state.vLinked.end());
        } else if (prevout.n == state.nPin) {
            state.vLinked.clear();
        } else {
            continue;
        }
        view.Set(key, state);
    }

    // New batches. Without a pin (only possible before enforcement) a batch is not tracked.
    std::map<Program, std::vector<uint32_t>> batches;
    BatchOutputs(tx, batches);
    std::map<Program, uint32_t> pins;
    GetPQPinOutputs(tx, pins);
    const uint256 txid = tx.GetHash();
    for (const auto& batch : batches) {
        const auto pin = pins.find(batch.first);
        if (pin == pins.end())
            continue;
        CAnchorBindState state;
        state.nPin = pin->second;
        state.vLinked = batch.second;
        view.Set(CAnchorBindKey(txid, batch.first.first, batch.first.second), state);
    }
    return true;
}

void AnchorBindInputCoins(const CTransaction& tx, const CCoinsViewCache& view, std::vector<Coin>& coins)
{
    coins.clear();
    if (tx.IsCoinBase())
        return;
    coins.reserve(tx.vin.size());
    for (const CTxIn& input : tx.vin)
        coins.push_back(view.AccessCoin(input.prevout));
}
