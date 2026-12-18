// Copyright (c) 2026 The Ravencoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "consensus/authchain.h"

#include "assets/assets.h"
#include "streams.h"
#include "tinyformat.h"

#include <limits>

namespace {

const int AUTH_CHAIN_MAX_DEPTH = 128;
const size_t AUTH_CHAIN_MAX_VISITS = 4096;

bool SamePreimage(const CAssetAuthPreimage& left, const CAssetAuthPreimage& right)
{
    return left.nRequired == right.nRequired && left.vOwnerAssetNames == right.vOwnerAssetNames;
}

bool OwnerPlaceFromScript(const CScript& script, int nHeight, int pqActivationHeight, bool fPinned,
                          std::string& name, CAuthOwnerPlace& place)
{
    CAmount amount = 0;
    if (!GetAssetInfoFromScript(script, name, amount) || !IsAssetNameAnOwner(name))
        return false;
    uint256 program;
    int nVersion = 0;
    place = CAuthOwnerPlace();
    if (GetPQAssetProgramVersion(script, program, nVersion) &&
        (nVersion == 2 || nVersion == 3 || nVersion == 4)) {
        place.nVersion = static_cast<uint8_t>(nVersion);
        place.program = program;
        place.fPostActivation = pqActivationHeight >= 0 && nHeight >= pqActivationHeight ? 1 : 0;
        place.fPinned = (fPinned && nVersion != 4 && place.fPostActivation) ? 1 : 0;
        return true;
    }
    place.nVersion = 1;
    return true;
}

bool RevealFromInput(const CTransaction& tx, const Coin& coin, size_t nInput, CAssetAuthPreimage& preimage)
{
    const CScript& script = coin.out.scriptPubKey;
    std::string strError;
    if (script.IsPayToAssetAuthHash()) {
        if (tx.vin[nInput].scriptWitness.stack.size() != 1 || !tx.vin[nInput].scriptSig.empty())
            return false;
        return AssetAuthPreimageStrictFromRaw(tx.vin[nInput].scriptWitness.stack[0], preimage, strError);
    }
    if (script.IsP2AHHeldAssetScript()) {
        if (!tx.vin[nInput].scriptWitness.IsNull())
            return false;
        return AssetAuthPreimageFromScriptSig(tx.vin[nInput].scriptSig, preimage);
    }
    return false;
}

bool LookupPreimage(const CAuthChainView& chain, const uint256& program, CAssetAuthPreimage& preimage)
{
    return chain.GetPreimage(program, preimage);
}

/** An owner token at a post-quantum program, placed there with its pin. */
bool IsAnchoredRoot(const CAuthOwnerPlace& place, const CAnchorBindView&)
{
    return (place.nVersion == 2 || place.nVersion == 3) && place.fPostActivation && place.fPinned;
}

/** Every name in the vault that holds `name` reaches an anchored root without
 *  crossing a cycle or a hop deeper than AUTH_CHAIN_MAX_DEPTH.
 *
 *  Owners already shown to reach a root are remembered, and the whole walk
 *  is capped at AUTH_CHAIN_MAX_VISITS. Without both, vaults that each name
 *  many owner tokens of the layer below would make the walk exponential. */
bool TraceMovers(const CAuthChainView& chain, const CAnchorBindView& anchors,
                 const std::vector<std::string>& movers, const std::set<std::string>& seed,
                 std::set<std::string>& proven, std::string& strError)
{
    strError = "bad-txns-assetauth-chain";
    if (movers.empty())
        return false;
    size_t visits = 0;
    std::set<std::string> stack = seed;
    const auto traces = [&](const auto& self, const std::string& owner) -> bool {
        if (++visits > AUTH_CHAIN_MAX_VISITS)
            return false;
        if (stack.count(owner) || stack.size() >= AUTH_CHAIN_MAX_DEPTH)
            return false;
        if (proven.count(owner))
            return true;
        CAuthOwnerPlace place;
        if (!chain.GetOwner(owner, place) || !place.IsPresent())
            return false;
        if (IsAnchoredRoot(place, anchors)) {
            proven.insert(owner);
            return true;
        }
        if (place.nVersion != 4)
            return false;
        CAssetAuthPreimage next;
        if (!LookupPreimage(chain, place.program, next) || next.vOwnerAssetNames.empty())
            return false;
        stack.insert(owner);
        for (const std::string& child : next.vOwnerAssetNames) {
            if (!self(self, child))
                return false; // any failure fails the whole check, so the stack need not be unwound
        }
        stack.erase(owner);
        proven.insert(owner);
        return true;
    };

    for (const std::string& mover : movers) {
        if (!traces(traces, mover))
            return false;
    }
    strError.clear();
    return true;
}

bool VaultTraces(const CAuthChainView& chain, const CAnchorBindView& anchors, const std::string& name,
                 std::set<std::string>& proven, std::string& strError)
{
    strError = "bad-txns-assetauth-chain";
    CAuthOwnerPlace held;
    if (!chain.GetOwner(name, held) || held.nVersion != 4)
        return false;
    CAssetAuthPreimage preimage;
    if (!LookupPreimage(chain, held.program, preimage))
        return false;
    // The token itself is on the stack: a vault naming the token it holds is a loop.
    return TraceMovers(chain, anchors, preimage.vOwnerAssetNames, {name}, proven, strError);
}

/** Each owner token this transaction places at a P2AH must trace back to an
 *  anchored post-quantum root. Vaults the transaction does not touch are not
 *  re-checked: whoever named a token as a mover in their own vault cannot
 *  restrict where that token's holder moves it. */
bool ChainsHold(const CAuthChainView& chain, const CAnchorBindView& anchors,
                const std::set<std::string>& placed, std::string& strError)
{
    std::set<std::string> proven;
    for (const std::string& name : placed) {
        if (!VaultTraces(chain, anchors, name, proven, strError))
            return false;
    }
    return true;
}

} // namespace

bool AuthChainMoversTrace(const CAuthChainView& chain, const CAnchorBindView& anchors,
                          const std::vector<std::string>& movers, std::string& strError)
{
    std::set<std::string> proven;
    return TraceMovers(chain, anchors, movers, {}, proven, strError);
}

bool ParseAuthChainCarrier(const CScript& script, std::vector<CAssetAuthPreimage>& preimages)
{
    preimages.clear();
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> item;
    if (!script.GetOp(pc, opcode, item) || opcode != OP_RETURN || pc == script.end())
        return false;
    while (pc < script.end()) {
        if (!script.GetOp(pc, opcode, item) || opcode != OP_4)
            return false;
        if (!script.GetOp(pc, opcode, item) || opcode > OP_PUSHDATA4)
            return false;
        CAssetAuthPreimage preimage;
        std::string strError;
        if (!AssetAuthPreimageStrictFromRaw(item, preimage, strError))
            return false;
        preimages.push_back(preimage);
    }
    return !preimages.empty();
}

bool IsAuthChainCarrier(const CScript& script)
{
    std::vector<CAssetAuthPreimage> preimages;
    return ParseAuthChainCarrier(script, preimages);
}

CScript AuthChainCarrierScript(const std::vector<CAssetAuthPreimage>& preimages)
{
    CScript script;
    script << OP_RETURN;
    for (const CAssetAuthPreimage& preimage : preimages) {
        CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
        stream << preimage;
        script << OP_4 << std::vector<unsigned char>(stream.begin(), stream.end());
    }
    return script;
}

bool ApplyAuthChain(const CTransaction& tx, const std::vector<Coin>& vinCoins, CAuthChainView& view,
                    int pqActivationHeight, int nHeight, std::set<std::string>& touched,
                    std::set<uint256>& fresh, std::string& strError)
{
    touched.clear();
    fresh.clear();
    if (pqActivationHeight < 0 || nHeight < pqActivationHeight)
        return true;
    if (!tx.IsCoinBase() && vinCoins.size() != tx.vin.size()) {
        strError = "bad-txns-assetauth-chain";
        return false;
    }

    std::map<uint256, CAssetAuthPreimage> reveals;
    const auto addReveal = [&](const CAssetAuthPreimage& preimage) {
        const uint256 program = preimage.GetHash();
        std::map<uint256, CAssetAuthPreimage>::const_iterator have = reveals.find(program);
        if (have != reveals.end() && !SamePreimage(have->second, preimage)) {
            strError = "bad-txns-assetauth-chain";
            return false;
        }
        reveals[program] = preimage;
        return true;
    };

    if (!tx.IsCoinBase()) {
        for (size_t i = 0; i < tx.vin.size(); ++i) {
            const Coin& coin = vinCoins[i];
            if (coin.IsSpent())
                continue;
            if (!coin.out.scriptPubKey.IsPayToAssetAuthHash() && !coin.out.scriptPubKey.IsP2AHHeldAssetScript())
                continue;
            // Before P2AH is enforced a v4 output has no spending rule, so an
            // input that reveals nothing usable records nothing. Once it is
            // enforced, CheckAuthChain rejects that input.
            CAssetAuthPreimage preimage;
            if (!RevealFromInput(tx, coin, i, preimage))
                continue;
            if (!addReveal(preimage))
                return false;
        }
    }
    for (const CTxOut& output : tx.vout) {
        std::vector<CAssetAuthPreimage> carriers;
        if (!ParseAuthChainCarrier(output.scriptPubKey, carriers))
            continue;
        for (const CAssetAuthPreimage& preimage : carriers) {
            if (!addReveal(preimage))
                return false;
        }
    }
    for (const auto& item : reveals) {
        CAssetAuthPreimage stored;
        if (view.GetPreimage(item.first, stored)) {
            if (!SamePreimage(stored, item.second)) {
                strError = "bad-txns-assetauth-chain";
                return false;
            }
            continue;
        }
        fresh.insert(item.first);
    }

    std::map<std::string, CAuthOwnerPlace> next;
    if (!tx.IsCoinBase()) {
        for (const Coin& coin : vinCoins) {
            if (coin.IsSpent())
                continue;
            std::string name;
            CAuthOwnerPlace place;
            if (!OwnerPlaceFromScript(coin.out.scriptPubKey, coin.nHeight, pqActivationHeight, false, name, place))
                continue;
            next[name] = CAuthOwnerPlace();
        }
    }
    std::map<std::pair<unsigned char, uint256>, uint32_t> pins;
    GetPQPinOutputs(tx, pins);
    for (const CTxOut& output : tx.vout) {
        std::string name;
        CAuthOwnerPlace place;
        uint256 program;
        int nVersion = 0;
        const bool fPinned = GetPQAssetProgramVersion(output.scriptPubKey, program, nVersion) &&
            (nVersion == 2 || nVersion == 3) &&
            pins.count(std::make_pair(static_cast<unsigned char>(nVersion), program));
        if (!OwnerPlaceFromScript(output.scriptPubKey, nHeight, pqActivationHeight, fPinned, name, place))
            continue;
        next[name] = place;
    }

    for (const auto& item : reveals) {
        if (!fresh.count(item.first))
            continue;
        view.SetPreimage(item.first, item.second);
    }
    for (const auto& item : next) {
        CAuthOwnerPlace current;
        const bool have = view.GetOwner(item.first, current);
        if (have && current == item.second)
            continue;
        if (!have && !item.second.IsPresent())
            continue;
        view.SetOwner(item.first, item.second);
        touched.insert(item.first);
    }
    return true;
}

bool CheckAuthChain(const CTransaction& tx, const std::vector<Coin>& vinCoins, CAuthChainView& chain,
                    const CAnchorBindView& anchors, int pqActivationHeight, int nHeight, bool fEnforce,
                    CValidationState& state)
{
    if (!fEnforce || pqActivationHeight < 0 || nHeight < pqActivationHeight)
        return true;

    class Overlay final : public CAuthChainView
    {
    public:
        explicit Overlay(CAuthChainView& baseIn) : base(baseIn) {}

        bool GetOwner(const std::string& name, CAuthOwnerPlace& place) const override
        {
            std::map<std::string, std::pair<bool, CAuthOwnerPlace>>::const_iterator found = owners.find(name);
            if (found != owners.end()) {
                if (found->second.first)
                    return false;
                place = found->second.second;
                return true;
            }
            return base.GetOwner(name, place);
        }

        void SetOwner(const std::string& name, const CAuthOwnerPlace& place) override
        {
            owners[name] = std::make_pair(!place.IsPresent(), place);
        }

        bool GetPreimage(const uint256& program, CAssetAuthPreimage& preimage) const override
        {
            std::map<uint256, CAssetAuthPreimage>::const_iterator found = preimages.find(program);
            if (found != preimages.end()) {
                preimage = found->second;
                return true;
            }
            return base.GetPreimage(program, preimage);
        }

        void SetPreimage(const uint256& program, const CAssetAuthPreimage& preimage) override
        {
            preimages[program] = preimage;
        }

        void ForEachOwner(const std::function<void(const std::string&, const CAuthOwnerPlace&)>& visit) const override
        {
            std::set<std::string> seen;
            for (const auto& item : owners) {
                seen.insert(item.first);
                if (!item.second.first)
                    visit(item.first, item.second.second);
            }
            base.ForEachOwner([&](const std::string& name, const CAuthOwnerPlace& place) {
                if (!seen.count(name))
                    visit(name, place);
            });
        }

        std::map<std::string, std::pair<bool, CAuthOwnerPlace>> owners;
        std::map<uint256, CAssetAuthPreimage> preimages;

    private:
        CAuthChainView& base;
    };

    if (!tx.IsCoinBase()) {
        if (vinCoins.size() != tx.vin.size())
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-assetauth-chain");
        for (size_t i = 0; i < tx.vin.size(); ++i) {
            const Coin& coin = vinCoins[i];
            if (coin.IsSpent())
                continue;
            if (!coin.out.scriptPubKey.IsPayToAssetAuthHash() && !coin.out.scriptPubKey.IsP2AHHeldAssetScript())
                continue;
            CAssetAuthPreimage preimage;
            if (!RevealFromInput(tx, coin, i, preimage))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-assetauth-bad-preimage");
        }
    }

    Overlay overlay(chain);
    std::set<std::string> touched;
    std::set<uint256> fresh;
    std::string strError;
    if (!ApplyAuthChain(tx, vinCoins, overlay, pqActivationHeight, nHeight, touched, fresh, strError))
        return state.DoS(100, false, REJECT_INVALID, strError);

    std::set<std::string> placed;
    for (const std::string& name : touched) {
        CAuthOwnerPlace place;
        if (overlay.GetOwner(name, place) && place.nVersion == 4)
            placed.insert(name);
    }
    if (placed.empty())
        return true;

    if (!ChainsHold(overlay, anchors, placed, strError))
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-assetauth-chain");
    return true;
}
