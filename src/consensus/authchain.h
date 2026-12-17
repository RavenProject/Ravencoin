// Copyright (c) 2026 The Ravencoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef RAVEN_CONSENSUS_AUTHCHAIN_H
#define RAVEN_CONSENSUS_AUTHCHAIN_H

#include "assets/assettypes.h"
#include "consensus/pqanchorbind.h"
#include "consensus/validation.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "serialize.h"
#include "uint256.h"

#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

/**
 * Where an owner token sits. nVersion 0 is absent, 1 is a classical holder,
 * 2 or 3 is a post-quantum program, and 4 is a P2AH program.
 */
struct CAuthOwnerPlace
{
    uint8_t nVersion;
    uint256 program;
    uint8_t fPostActivation;
    // Set when the transaction that placed the token at a post-quantum program
    // also paid that program its pin. The pin can't leave while the token stays.
    uint8_t fPinned;

    CAuthOwnerPlace() : nVersion(0), fPostActivation(0), fPinned(0) {}
    bool IsPresent() const { return nVersion != 0; }
    bool operator==(const CAuthOwnerPlace& other) const
    {
        return nVersion == other.nVersion && program == other.program &&
               fPostActivation == other.fPostActivation && fPinned == other.fPinned;
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(nVersion);
        READWRITE(program);
        READWRITE(fPostActivation);
        READWRITE(fPinned);
    }
};

/** Read and update owner-token locations and revealed P2AH preimages. */
class CAuthChainView
{
public:
    virtual ~CAuthChainView() {}
    virtual bool GetOwner(const std::string& name, CAuthOwnerPlace& place) const = 0;
    virtual void SetOwner(const std::string& name, const CAuthOwnerPlace& place) = 0;
    virtual bool GetPreimage(const uint256& program, CAssetAuthPreimage& preimage) const = 0;
    virtual void SetPreimage(const uint256& program, const CAssetAuthPreimage& preimage) = 0;
    virtual void ForEachOwner(const std::function<void(const std::string&, const CAuthOwnerPlace&)>& visit) const = 0;
};

/**
 * One OP_RETURN may publish the canonical preimages of P2AH programs the
 * transaction pays. The script is OP_RETURN OP_4 <preimage> repeated.
 * Returns false when the script is not that carrier.
 */
/**
 * Whether every owner token in movers reaches an anchored post-quantum root,
 * as CheckAuthChain walks it. Used by wallet RPCs that build a P2AH so they
 * refuse movers whose vault could never hold an owner token.
 */
bool AuthChainMoversTrace(const CAuthChainView& chain, const CAnchorBindView& anchors,
                          const std::vector<std::string>& movers, std::string& strError);

bool ParseAuthChainCarrier(const CScript& script, std::vector<CAssetAuthPreimage>& preimages);
bool IsAuthChainCarrier(const CScript& script);
CScript AuthChainCarrierScript(const std::vector<CAssetAuthPreimage>& preimages);

/**
 * Record owner-token moves and newly revealed preimages. A preimage that
 * hashes to a program already stored with different bytes fails closed.
 * touched receives every owner name this transaction relocates.
 * fresh receives programs whose preimage was not stored before.
 */
bool ApplyAuthChain(const CTransaction& tx, const std::vector<Coin>& vinCoins, CAuthChainView& view,
                    int pqActivationHeight, int nHeight, std::set<std::string>& touched,
                    std::set<uint256>& fresh, std::string& strError);

/**
 * After P2AH and protected assets are both active, every owner token this
 * transaction places at a P2AH must reach a pinned post-quantum owner root,
 * directly or through other P2AH vaults, using the state after this
 * transaction. The anchors view is not consulted; it is kept for callers. Naming a token as one of its own movers, a cycle, an unknown
 * preimage, a walk over the depth or visit limit, or a root that is not
 * anchored fails the transaction. Every P2AH input must reveal a strict
 * preimage. Vaults the transaction does not place are not re-checked, so a
 * third party naming someone else's token as a mover cannot restrict it.
 * The view is not modified.
 */
bool CheckAuthChain(const CTransaction& tx, const std::vector<Coin>& vinCoins, CAuthChainView& chain,
                    const CAnchorBindView& anchors, int pqActivationHeight, int nHeight, bool fEnforce,
                    CValidationState& state);

#endif
