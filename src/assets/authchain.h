// Copyright (c) 2026 The Ravencoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef RAVEN_ASSETS_AUTHCHAIN_H
#define RAVEN_ASSETS_AUTHCHAIN_H

#include "consensus/authchain.h"
#include "dbwrapper.h"

#include <map>
#include <string>

struct CAuthOwnerUndo
{
    std::string name;
    bool fExisted;
    CAuthOwnerPlace place;

    CAuthOwnerUndo() : fExisted(false) {}

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(name);
        READWRITE(fExisted);
        if (fExisted)
            READWRITE(place);
    }
};

struct CAuthPreimageUndo
{
    uint256 program;
    bool fExisted;
    CAssetAuthPreimage preimage;

    CAuthPreimageUndo() : fExisted(false) {}

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(program);
        READWRITE(fExisted);
        if (fExisted)
            READWRITE(preimage);
    }
};

struct CAuthChainBlockUndo
{
    std::vector<CAuthOwnerUndo> vOwners;
    std::vector<CAuthPreimageUndo> vPreimages;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(vOwners);
        READWRITE(vPreimages);
    }
};

class CAuthChainDB : public CDBWrapper
{
public:
    explicit CAuthChainDB(size_t nCacheSize, bool fMemory = false, bool fWipe = false);

    bool ReadOwner(const std::string& name, CAuthOwnerPlace& place);
    bool WriteOwner(const std::string& name, const CAuthOwnerPlace& place);
    bool EraseOwner(const std::string& name);

    bool ReadPreimage(const uint256& program, CAssetAuthPreimage& preimage);
    bool WritePreimage(const uint256& program, const CAssetAuthPreimage& preimage);
    bool ErasePreimage(const uint256& program);

    bool ReadBlockUndo(const uint256& blockHash, CAuthChainBlockUndo& undo);
    bool WriteBlockUndo(const uint256& blockHash, const CAuthChainBlockUndo& undo);
    bool EraseBlockUndo(const uint256& blockHash);

    bool ReadBest(uint256& hash) const;
    bool WriteBest(const uint256& hash);
    bool EraseBest();
    bool Wipe();

    bool WriteChanges(const std::map<std::string, std::pair<bool, CAuthOwnerPlace>>& owners,
                      const std::map<uint256, std::pair<bool, CAssetAuthPreimage>>& preimages,
                      const std::map<uint256, std::pair<bool, CAuthChainBlockUndo>>& undos,
                      bool fBestDirty, const uint256& best);
};

/**
 * In-memory layer over the authorization-chain database or another cache.
 * The database-backed cache loads every owner and preimage so a walk does
 * not miss a record that is only on disk. Block validation commits the
 * layer only after the block is valid.
 */
class CAuthChainCache : public CAuthChainView
{
public:
    explicit CAuthChainCache(CAuthChainDB* db);
    explicit CAuthChainCache(CAuthChainCache* parent);

    bool Load();

    bool GetOwner(const std::string& name, CAuthOwnerPlace& place) const override;
    void SetOwner(const std::string& name, const CAuthOwnerPlace& place) override;
    bool GetPreimage(const uint256& program, CAssetAuthPreimage& preimage) const override;
    void SetPreimage(const uint256& program, const CAssetAuthPreimage& preimage) override;
    void ErasePreimage(const uint256& program);
    void ForEachOwner(const std::function<void(const std::string&, const CAuthOwnerPlace&)>& visit) const override;

    bool ReadBlockUndo(const uint256& blockHash, CAuthChainBlockUndo& undo) const;
    bool WriteBlockUndo(const uint256& blockHash, const CAuthChainBlockUndo& undo);
    bool EraseBlockUndo(const uint256& blockHash);
    bool BuildUndo(CAuthChainBlockUndo& undo) const;

    void SetBestBlock(const uint256& hash);
    bool BestBlock(uint256& hash) const;

    bool Flush();
    bool Wipe();
    bool IsDirty() const;

private:
    CAuthChainDB* db;
    CAuthChainCache* parent;
    std::map<std::string, CAuthOwnerPlace> loadedOwners;
    std::map<uint256, CAssetAuthPreimage> loadedPreimages;
    // erased, value
    std::map<std::string, std::pair<bool, CAuthOwnerPlace>> dirtyOwners;
    std::map<uint256, std::pair<bool, CAssetAuthPreimage>> dirtyPreimages;
    std::map<uint256, std::pair<bool, CAuthChainBlockUndo>> mapUndo;
    uint256 best;
    bool fHaveBest;
    bool fBestDirty;
};

extern CAuthChainDB* pauthchaindb;
extern CAuthChainCache* pauthchaincache;

#endif
