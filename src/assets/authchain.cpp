// Copyright (c) 2026 The Ravencoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "assets/authchain.h"

#include "util.h"

#include <vector>

// Owner places gained the pinned flag in 5.0.1. New prefixes make records from
// an earlier 5.0.1 development build look empty, so startup rebuilds them.
static const char AUTH_CHAIN_OWNER = 'o';
static const char AUTH_CHAIN_PREIMAGE = 'P';
static const char AUTH_CHAIN_UNDO = 'u';
static const char AUTH_CHAIN_BEST = 't';
static const char AUTH_CHAIN_LEGACY_OWNER = 'O';
static const char AUTH_CHAIN_LEGACY_UNDO = 'U';
static const char AUTH_CHAIN_LEGACY_BEST = 'T';

CAuthChainDB* pauthchaindb = nullptr;
CAuthChainCache* pauthchaincache = nullptr;

CAuthChainDB::CAuthChainDB(size_t nCacheSize, bool fMemory, bool fWipe)
    : CDBWrapper(GetDataDir() / "assets" / "authchain", nCacheSize, fMemory, fWipe)
{
}

bool CAuthChainDB::ReadOwner(const std::string& name, CAuthOwnerPlace& place)
{
    return Read(std::make_pair(AUTH_CHAIN_OWNER, name), place);
}

bool CAuthChainDB::WriteOwner(const std::string& name, const CAuthOwnerPlace& place)
{
    return Write(std::make_pair(AUTH_CHAIN_OWNER, name), place, true);
}

bool CAuthChainDB::EraseOwner(const std::string& name)
{
    return Erase(std::make_pair(AUTH_CHAIN_OWNER, name), true);
}

bool CAuthChainDB::ReadPreimage(const uint256& program, CAssetAuthPreimage& preimage)
{
    return Read(std::make_pair(AUTH_CHAIN_PREIMAGE, program), preimage);
}

bool CAuthChainDB::WritePreimage(const uint256& program, const CAssetAuthPreimage& preimage)
{
    return Write(std::make_pair(AUTH_CHAIN_PREIMAGE, program), preimage, true);
}

bool CAuthChainDB::ErasePreimage(const uint256& program)
{
    return Erase(std::make_pair(AUTH_CHAIN_PREIMAGE, program), true);
}

bool CAuthChainDB::ReadBlockUndo(const uint256& blockHash, CAuthChainBlockUndo& undo)
{
    return Read(std::make_pair(AUTH_CHAIN_UNDO, blockHash), undo);
}

bool CAuthChainDB::WriteBlockUndo(const uint256& blockHash, const CAuthChainBlockUndo& undo)
{
    return Write(std::make_pair(AUTH_CHAIN_UNDO, blockHash), undo, true);
}

bool CAuthChainDB::EraseBlockUndo(const uint256& blockHash)
{
    return Erase(std::make_pair(AUTH_CHAIN_UNDO, blockHash), true);
}

bool CAuthChainDB::ReadBest(uint256& hash) const
{
    return Read(std::make_pair(AUTH_CHAIN_BEST, uint256()), hash);
}

bool CAuthChainDB::WriteBest(const uint256& hash)
{
    return Write(std::make_pair(AUTH_CHAIN_BEST, uint256()), hash, true);
}

bool CAuthChainDB::EraseBest()
{
    return Erase(std::make_pair(AUTH_CHAIN_BEST, uint256()), true);
}

bool CAuthChainDB::WriteChanges(const std::map<std::string, std::pair<bool, CAuthOwnerPlace>>& owners,
                                const std::map<uint256, std::pair<bool, CAssetAuthPreimage>>& preimages,
                                const std::map<uint256, std::pair<bool, CAuthChainBlockUndo>>& undos,
                                bool fBestDirty, const uint256& best)
{
    CDBBatch batch(*this);
    for (const auto& entry : owners) {
        if (entry.second.first || !entry.second.second.IsPresent())
            batch.Erase(std::make_pair(AUTH_CHAIN_OWNER, entry.first));
        else
            batch.Write(std::make_pair(AUTH_CHAIN_OWNER, entry.first), entry.second.second);
    }
    for (const auto& entry : preimages) {
        if (entry.second.first)
            batch.Erase(std::make_pair(AUTH_CHAIN_PREIMAGE, entry.first));
        else
            batch.Write(std::make_pair(AUTH_CHAIN_PREIMAGE, entry.first), entry.second.second);
    }
    for (const auto& entry : undos) {
        if (entry.second.first)
            batch.Erase(std::make_pair(AUTH_CHAIN_UNDO, entry.first));
        else
            batch.Write(std::make_pair(AUTH_CHAIN_UNDO, entry.first), entry.second.second);
    }
    if (fBestDirty)
        batch.Write(std::make_pair(AUTH_CHAIN_BEST, uint256()), best);
    return WriteBatch(batch, true);
}

bool CAuthChainDB::Wipe()
{
    std::unique_ptr<CDBIterator> cursor(NewIterator());
    std::vector<std::pair<char, std::string>> owners;
    std::vector<std::pair<char, uint256>> blocks;
    cursor->SeekToFirst();
    while (cursor->Valid()) {
        std::pair<char, std::string> ownerKey;
        if (cursor->GetKey(ownerKey) &&
            (ownerKey.first == AUTH_CHAIN_OWNER || ownerKey.first == AUTH_CHAIN_LEGACY_OWNER)) {
            owners.push_back(ownerKey);
            cursor->Next();
            continue;
        }
        std::pair<char, uint256> blockKey;
        if (cursor->GetKey(blockKey) &&
            (blockKey.first == AUTH_CHAIN_PREIMAGE || blockKey.first == AUTH_CHAIN_UNDO ||
             blockKey.first == AUTH_CHAIN_BEST || blockKey.first == AUTH_CHAIN_LEGACY_UNDO ||
             blockKey.first == AUTH_CHAIN_LEGACY_BEST))
            blocks.push_back(blockKey);
        cursor->Next();
    }
    CDBBatch batch(*this);
    for (const auto& key : owners)
        batch.Erase(key);
    for (const auto& key : blocks)
        batch.Erase(key);
    return WriteBatch(batch, true);
}

CAuthChainCache::CAuthChainCache(CAuthChainDB* dbIn)
    : db(dbIn), parent(nullptr), fHaveBest(false), fBestDirty(false)
{
}

CAuthChainCache::CAuthChainCache(CAuthChainCache* parentIn)
    : db(nullptr), parent(parentIn), fHaveBest(false), fBestDirty(false)
{
}

bool CAuthChainCache::Load()
{
    if (!db)
        return true;
    std::unique_ptr<CDBIterator> cursor(db->NewIterator());
    cursor->SeekToFirst();
    while (cursor->Valid()) {
        std::pair<char, std::string> ownerKey;
        if (cursor->GetKey(ownerKey) && ownerKey.first == AUTH_CHAIN_OWNER) {
            CAuthOwnerPlace place;
            if (!cursor->GetValue(place))
                return false;
            if (place.IsPresent())
                loadedOwners[ownerKey.second] = place;
            cursor->Next();
            continue;
        }
        std::pair<char, uint256> blockKey;
        if (cursor->GetKey(blockKey) && blockKey.first == AUTH_CHAIN_PREIMAGE) {
            CAssetAuthPreimage preimage;
            if (!cursor->GetValue(preimage))
                return false;
            loadedPreimages[blockKey.second] = preimage;
        }
        cursor->Next();
    }
    return true;
}

bool CAuthChainCache::GetOwner(const std::string& name, CAuthOwnerPlace& place) const
{
    std::map<std::string, std::pair<bool, CAuthOwnerPlace>>::const_iterator dirty = dirtyOwners.find(name);
    if (dirty != dirtyOwners.end()) {
        if (dirty->second.first || !dirty->second.second.IsPresent())
            return false;
        place = dirty->second.second;
        return true;
    }
    if (parent)
        return parent->GetOwner(name, place);
    std::map<std::string, CAuthOwnerPlace>::const_iterator loaded = loadedOwners.find(name);
    if (loaded != loadedOwners.end()) {
        place = loaded->second;
        return true;
    }
    return db && db->ReadOwner(name, place);
}

void CAuthChainCache::SetOwner(const std::string& name, const CAuthOwnerPlace& place)
{
    dirtyOwners[name] = std::make_pair(!place.IsPresent(), place);
}

bool CAuthChainCache::GetPreimage(const uint256& program, CAssetAuthPreimage& preimage) const
{
    std::map<uint256, std::pair<bool, CAssetAuthPreimage>>::const_iterator dirty = dirtyPreimages.find(program);
    if (dirty != dirtyPreimages.end()) {
        if (dirty->second.first)
            return false;
        preimage = dirty->second.second;
        return true;
    }
    if (parent)
        return parent->GetPreimage(program, preimage);
    std::map<uint256, CAssetAuthPreimage>::const_iterator loaded = loadedPreimages.find(program);
    if (loaded != loadedPreimages.end()) {
        preimage = loaded->second;
        return true;
    }
    return db && db->ReadPreimage(program, preimage);
}

void CAuthChainCache::SetPreimage(const uint256& program, const CAssetAuthPreimage& preimage)
{
    dirtyPreimages[program] = std::make_pair(false, preimage);
}

void CAuthChainCache::ErasePreimage(const uint256& program)
{
    dirtyPreimages[program] = std::make_pair(true, CAssetAuthPreimage());
}

void CAuthChainCache::ForEachOwner(const std::function<void(const std::string&, const CAuthOwnerPlace&)>& visit) const
{
    std::set<std::string> seen;
    for (const auto& item : dirtyOwners) {
        seen.insert(item.first);
        if (!item.second.first && item.second.second.IsPresent())
            visit(item.first, item.second.second);
    }
    if (parent) {
        parent->ForEachOwner([&](const std::string& name, const CAuthOwnerPlace& place) {
            if (!seen.count(name))
                visit(name, place);
        });
        return;
    }
    for (const auto& item : loadedOwners) {
        if (!seen.count(item.first))
            visit(item.first, item.second);
    }
}

bool CAuthChainCache::ReadBlockUndo(const uint256& blockHash, CAuthChainBlockUndo& undo) const
{
    std::map<uint256, std::pair<bool, CAuthChainBlockUndo>>::const_iterator found = mapUndo.find(blockHash);
    if (found != mapUndo.end()) {
        if (found->second.first)
            return false;
        undo = found->second.second;
        return true;
    }
    if (parent)
        return parent->ReadBlockUndo(blockHash, undo);
    return db && db->ReadBlockUndo(blockHash, undo);
}

bool CAuthChainCache::WriteBlockUndo(const uint256& blockHash, const CAuthChainBlockUndo& undo)
{
    mapUndo[blockHash] = std::make_pair(false, undo);
    return true;
}

bool CAuthChainCache::EraseBlockUndo(const uint256& blockHash)
{
    mapUndo[blockHash] = std::make_pair(true, CAuthChainBlockUndo());
    return true;
}

bool CAuthChainCache::BuildUndo(CAuthChainBlockUndo& undo) const
{
    undo.vOwners.clear();
    undo.vPreimages.clear();
    undo.vOwners.reserve(dirtyOwners.size());
    for (const auto& entry : dirtyOwners) {
        CAuthOwnerUndo item;
        item.name = entry.first;
        CAuthOwnerPlace previous;
        if (parent)
            item.fExisted = parent->GetOwner(entry.first, previous);
        else if (db)
            item.fExisted = db->ReadOwner(entry.first, previous);
        else {
            std::map<std::string, CAuthOwnerPlace>::const_iterator loaded = loadedOwners.find(entry.first);
            item.fExisted = loaded != loadedOwners.end();
            if (item.fExisted)
                previous = loaded->second;
        }
        if (item.fExisted)
            item.place = previous;
        undo.vOwners.push_back(item);
    }
    undo.vPreimages.reserve(dirtyPreimages.size());
    for (const auto& entry : dirtyPreimages) {
        CAuthPreimageUndo item;
        item.program = entry.first;
        CAssetAuthPreimage previous;
        if (parent)
            item.fExisted = parent->GetPreimage(entry.first, previous);
        else if (db)
            item.fExisted = db->ReadPreimage(entry.first, previous);
        else {
            std::map<uint256, CAssetAuthPreimage>::const_iterator loaded = loadedPreimages.find(entry.first);
            item.fExisted = loaded != loadedPreimages.end();
            if (item.fExisted)
                previous = loaded->second;
        }
        if (item.fExisted)
            item.preimage = previous;
        undo.vPreimages.push_back(item);
    }
    return true;
}

void CAuthChainCache::SetBestBlock(const uint256& hash)
{
    best = hash;
    fHaveBest = true;
    fBestDirty = true;
}

bool CAuthChainCache::BestBlock(uint256& hash) const
{
    if (fHaveBest) {
        hash = best;
        return true;
    }
    if (parent)
        return parent->BestBlock(hash);
    return db && db->ReadBest(hash);
}

bool CAuthChainCache::Flush()
{
    if (!IsDirty())
        return true;
    if (db) {
        if (!db->WriteChanges(dirtyOwners, dirtyPreimages, mapUndo, fBestDirty, best))
            return false;
        for (const auto& entry : dirtyOwners) {
            if (entry.second.first || !entry.second.second.IsPresent())
                loadedOwners.erase(entry.first);
            else
                loadedOwners[entry.first] = entry.second.second;
        }
        for (const auto& entry : dirtyPreimages) {
            if (entry.second.first)
                loadedPreimages.erase(entry.first);
            else
                loadedPreimages[entry.first] = entry.second.second;
        }
    } else if (parent) {
        for (const auto& entry : dirtyOwners)
            parent->SetOwner(entry.first, entry.second.first ? CAuthOwnerPlace() : entry.second.second);
        for (const auto& entry : dirtyPreimages) {
            if (entry.second.first)
                parent->ErasePreimage(entry.first);
            else
                parent->SetPreimage(entry.first, entry.second.second);
        }
        for (const auto& entry : mapUndo) {
            const bool ok = entry.second.first ? parent->EraseBlockUndo(entry.first)
                                               : parent->WriteBlockUndo(entry.first, entry.second.second);
            if (!ok)
                return false;
        }
        if (fBestDirty)
            parent->SetBestBlock(best);
    } else {
        for (const auto& entry : dirtyOwners) {
            if (entry.second.first || !entry.second.second.IsPresent())
                loadedOwners.erase(entry.first);
            else
                loadedOwners[entry.first] = entry.second.second;
        }
        for (const auto& entry : dirtyPreimages) {
            if (entry.second.first)
                loadedPreimages.erase(entry.first);
            else
                loadedPreimages[entry.first] = entry.second.second;
        }
    }
    dirtyOwners.clear();
    dirtyPreimages.clear();
    mapUndo.clear();
    fBestDirty = false;
    return true;
}

bool CAuthChainCache::Wipe()
{
    loadedOwners.clear();
    loadedPreimages.clear();
    dirtyOwners.clear();
    dirtyPreimages.clear();
    mapUndo.clear();
    best.SetNull();
    fHaveBest = false;
    fBestDirty = false;
    if (db)
        return db->Wipe();
    if (parent)
        return parent->Wipe();
    return true;
}

bool CAuthChainCache::IsDirty() const
{
    return !dirtyOwners.empty() || !dirtyPreimages.empty() || !mapUndo.empty() || fBestDirty;
}
