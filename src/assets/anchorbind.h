// Copyright (c) 2026 The Ravencoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef RAVEN_ASSETS_ANCHORBIND_H
#define RAVEN_ASSETS_ANCHORBIND_H

#include "consensus/pqanchorbind.h"
#include "dbwrapper.h"
#include "uint256.h"

#include <map>
#include <vector>

/** Previous counts for one program, recorded when a block changes them. */
struct CAnchorBindUndo
{
    CAnchorBindKey key;
    bool fExisted;
    CAnchorBindState state;

    CAnchorBindUndo() : fExisted(false) {}

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(key);
        READWRITE(fExisted);
        if (fExisted)
            READWRITE(state);
    }
};

struct CAnchorBindBlockUndo
{
    std::vector<CAnchorBindUndo> vPrograms;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(vPrograms);
    }
};

class CAnchorBindDB : public CDBWrapper
{
public:
    explicit CAnchorBindDB(size_t nCacheSize, bool fMemory = false, bool fWipe = false);

    bool ReadState(const CAnchorBindKey& key, CAnchorBindState& state);
    bool WriteState(const CAnchorBindKey& key, const CAnchorBindState& state);
    bool EraseState(const CAnchorBindKey& key);

    bool ReadBlockUndo(const uint256& blockHash, CAnchorBindBlockUndo& undo);
    bool WriteBlockUndo(const uint256& blockHash, const CAnchorBindBlockUndo& undo);
    bool EraseBlockUndo(const uint256& blockHash);

    bool ReadBest(uint256& hash) const;
    bool WriteBest(const uint256& hash);
    bool EraseBest();

    bool WriteChanges(const std::map<CAnchorBindKey, std::pair<bool, CAnchorBindState>>& states,
                      const std::map<uint256, std::pair<bool, CAnchorBindBlockUndo>>& undos,
                      bool fBestDirty, const uint256& best);
    bool Wipe();
};

/**
 * In-memory layer over the anchor-bind database or another cache.
 * Block validation commits this layer only after the block is valid.
 */
class CAnchorBindCache : public CAnchorBindView
{
public:
    explicit CAnchorBindCache(CAnchorBindDB* db);
    explicit CAnchorBindCache(CAnchorBindCache* parent);

    bool Get(const CAnchorBindKey& key, CAnchorBindState& state) const override;
    void Set(const CAnchorBindKey& key, const CAnchorBindState& state) override;

    bool ReadBlockUndo(const uint256& blockHash, CAnchorBindBlockUndo& undo) const;
    bool WriteBlockUndo(const uint256& blockHash, const CAnchorBindBlockUndo& undo);
    bool EraseBlockUndo(const uint256& blockHash);
    bool BuildUndo(CAnchorBindBlockUndo& undo) const;

    void SetBestBlock(const uint256& hash);
    bool BestBlock(uint256& hash) const;

    bool Flush();
    bool Wipe();
    bool IsDirty() const;

private:
    CAnchorBindDB* db;
    CAnchorBindCache* parent;
    // key -> (erased, state)
    std::map<CAnchorBindKey, std::pair<bool, CAnchorBindState>> mapState;
    // block hash -> (erased, undo)
    std::map<uint256, std::pair<bool, CAnchorBindBlockUndo>> mapUndo;
    uint256 best;
    bool fHaveBest;
    bool fBestDirty;
};

extern CAnchorBindDB* panchorbinddb;
extern CAnchorBindCache* panchorbindcache;

#endif
