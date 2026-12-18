// Copyright (c) 2026 The Ravencoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef RAVEN_CONSENSUS_PQANCHORBIND_H
#define RAVEN_CONSENSUS_PQANCHORBIND_H

#include "coins.h"
#include "consensus/validation.h"
#include "primitives/transaction.h"
#include "serialize.h"
#include "uint256.h"

#include <map>
#include <vector>

/*
 * Post-quantum asset pins (RIP-25, enforced once protected assets and P2AH are
 * both active).
 *
 * Every transaction that pays an asset to a post-quantum address (witness v2
 * or v3) must also pay RVN to that address. The first such RVN output is the
 * pin; any amount from 1 sat is allowed. The pin is linked to the asset outputs
 * that transaction paid to that address: its batch.
 *
 * A pin can be spent only by a transaction that also spends every asset output
 * of its batch that is still unspent. Batch assets can be spent without the pin
 * (signed with other RVN at the address); once the whole batch is gone the pin
 * is ordinary RVN. Deposits from anyone else carry their own pin and batch, so
 * they never tie up an existing pin. P2AH outputs are not pinned.
 */

/** The batch one transaction paid to one post-quantum program. */
struct CAnchorBindKey
{
    uint256 txid;
    unsigned char version;
    uint256 program;

    CAnchorBindKey() : version(0) {}
    CAnchorBindKey(const uint256& txidIn, unsigned char versionIn, const uint256& programIn)
        : txid(txidIn), version(versionIn), program(programIn) {}

    bool operator<(const CAnchorBindKey& other) const
    {
        if (txid != other.txid)
            return txid < other.txid;
        if (version != other.version)
            return version < other.version;
        return program < other.program;
    }
    bool operator==(const CAnchorBindKey& other) const
    {
        return txid == other.txid && version == other.version && program == other.program;
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(txid);
        READWRITE(version);
        READWRITE(program);
    }
};

/** The pin's output index and the batch outputs not yet spent. */
struct CAnchorBindState
{
    uint32_t nPin;
    std::vector<uint32_t> vLinked;

    CAnchorBindState() : nPin(0) {}
    bool IsEmpty() const { return vLinked.empty(); }
    /** The pin still holds at least one batch asset. */
    bool IsBound() const { return !vLinked.empty(); }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(nPin);
        READWRITE(vLinked);
    }
};

/** Read and update batches for the transactions in one block. */
class CAnchorBindView
{
public:
    virtual ~CAnchorBindView() {}
    virtual bool Get(const CAnchorBindKey& key, CAnchorBindState& state) const = 0;
    virtual void Set(const CAnchorBindKey& key, const CAnchorBindState& state) = 0;
};

/** A native witness v2 or v3 output paying a 32-byte program. */
bool GetPQNativeProgram(const CScript& script, unsigned char& version, uint256& program);
/** An asset output held by a witness v2 or v3 program (not P2AH). */
bool GetPQAssetHolderProgram(const CScript& script, unsigned char& version, uint256& program);

/** Whether this output is a pin that still holds batch assets. */
bool IsLivePQPin(const CAnchorBindView& view, const COutPoint& outpoint, const CScript& script);
/** The unspent batch outputs of a live pin. False if outpoint is not a live pin. */
bool GetPQPinBatch(const CAnchorBindView& view, const COutPoint& outpoint, const CScript& script,
                   std::vector<COutPoint>& batch);
/** The live pin an asset output is linked to. False if it has none. */
bool GetPQPinForAsset(const CAnchorBindView& view, const COutPoint& asset, const CScript& script,
                      COutPoint& pin);
/** Within one transaction, the output index of the pin for each receiving program. */
void GetPQPinOutputs(const CTransaction& tx, std::map<std::pair<unsigned char, uint256>, uint32_t>& pins);

/**
 * bad-pq-pin-missing: an asset is paid to a post-quantum program without RVN
 * to that program in the same transaction. bad-pq-pin-spend: a pin is spent
 * while an asset of its batch stays unspent. Coinbase outputs are included.
 * vinCoins matches tx.vin and is empty for a coinbase.
 */
bool CheckPQAnchorBind(const CTransaction& tx, const std::vector<Coin>& vinCoins,
                       const CAnchorBindView& view, int pqActivationHeight, int nHeight,
                       bool fEnforce, CValidationState& state);

/** Record new batches and remove spent batch outputs. */
bool ApplyPQAnchorBind(const CTransaction& tx, const std::vector<Coin>& vinCoins,
                       CAnchorBindView& view, int pqActivationHeight, int nHeight,
                       std::string& strError);

/** Copy the inputs this transaction spends. A coinbase contributes none. */
void AnchorBindInputCoins(const CTransaction& tx, const CCoinsViewCache& view, std::vector<Coin>& coins);

#endif
