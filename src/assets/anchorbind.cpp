// Copyright (c) 2026 The Ravencoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "assets/anchorbind.h"

#include "util.h"

#include <vector>

// Records are keyed by the pin's transaction and program. New prefixes make a
// database written by an earlier 5.0.1 development build look empty, so
// startup rebuilds it instead of reading the old layout.
static const char ANCHOR_BIND_STATE = 'p';
static const char ANCHOR_BIND_UNDO = 'w';
static const char ANCHOR_BIND_BEST = 'x';
static const char ANCHOR_BIND_LEGACY_STATE = 'S';
static const char ANCHOR_BIND_LEGACY_UNDO = 'U';
static const char ANCHOR_BIND_LEGACY_BEST = 'T';

CAnchorBindDB* panchorbinddb = nullptr;
CAnchorBindCache* panchorbindcache = nullptr;

CAnchorBindDB::CAnchorBindDB(size_t nCacheSize, bool fMemory, bool fWipe)
    : CDBWrapper(GetDataDir() / "assets" / "anchorbind", nCacheSize, fMemory, fWipe)
{
}

bool CAnchorBindDB::ReadState(const CAnchorBindKey& key, CAnchorBindState& state)
{
    return Read(std::make_pair(ANCHOR_BIND_STATE, key), state);
}

bool CAnchorBindDB::WriteState(const CAnchorBindKey& key, const CAnchorBindState& state)
{
    return Write(std::make_pair(ANCHOR_BIND_STATE, key), state, true);
}

bool CAnchorBindDB::EraseState(const CAnchorBindKey& key)
{
    return Erase(std::make_pair(ANCHOR_BIND_STATE, key), true);
}

bool CAnchorBindDB::ReadBlockUndo(const uint256& blockHash, CAnchorBindBlockUndo& undo)
{
    return Read(std::make_pair(ANCHOR_BIND_UNDO, blockHash), undo);
}

bool CAnchorBindDB::WriteBlockUndo(const uint256& blockHash, const CAnchorBindBlockUndo& undo)
{
    return Write(std::make_pair(ANCHOR_BIND_UNDO, blockHash), undo, true);
}

bool CAnchorBindDB::EraseBlockUndo(const uint256& blockHash)
{
    return Erase(std::make_pair(ANCHOR_BIND_UNDO, blockHash), true);
}

bool CAnchorBindDB::ReadBest(uint256& hash) const
{
    return Read(std::make_pair(ANCHOR_BIND_BEST, uint256()), hash);
}

bool CAnchorBindDB::WriteBest(const uint256& hash)
{
    return Write(std::make_pair(ANCHOR_BIND_BEST, uint256()), hash, true);
}

bool CAnchorBindDB::EraseBest()
{
    return Erase(std::make_pair(ANCHOR_BIND_BEST, uint256()), true);
}

bool CAnchorBindDB::WriteChanges(const std::map<CAnchorBindKey, std::pair<bool, CAnchorBindState>>& states,
                                 const std::map<uint256, std::pair<bool, CAnchorBindBlockUndo>>& undos,
                                 bool fBestDirty, const uint256& best)
{
    CDBBatch batch(*this);
    for (const auto& entry : states) {
        if (entry.second.first || entry.second.second.IsEmpty())
            batch.Erase(std::make_pair(ANCHOR_BIND_STATE, entry.first));
        else
            batch.Write(std::make_pair(ANCHOR_BIND_STATE, entry.first), entry.second.second);
    }
    for (const auto& entry : undos) {
        if (entry.second.first)
            batch.Erase(std::make_pair(ANCHOR_BIND_UNDO, entry.first));
        else
            batch.Write(std::make_pair(ANCHOR_BIND_UNDO, entry.first), entry.second.second);
    }
    if (fBestDirty)
        batch.Write(std::make_pair(ANCHOR_BIND_BEST, uint256()), best);
    return WriteBatch(batch, true);
}

bool CAnchorBindDB::Wipe()
{
    std::unique_ptr<CDBIterator> cursor(NewIterator());
    std::vector<std::pair<char, CAnchorBindKey>> states;
    std::vector<std::pair<char, uint256>> blocks;
    cursor->SeekToFirst();
    while (cursor->Valid()) {
        std::pair<char, CAnchorBindKey> stateKey;
        if (cursor->GetKey(stateKey) &&
            (stateKey.first == ANCHOR_BIND_STATE || stateKey.first == ANCHOR_BIND_LEGACY_STATE)) {
            states.push_back(stateKey);
            cursor->Next();
            continue;
        }
        std::pair<char, uint256> blockKey;
        if (cursor->GetKey(blockKey) &&
            (blockKey.first == ANCHOR_BIND_UNDO || blockKey.first == ANCHOR_BIND_BEST ||
             blockKey.first == ANCHOR_BIND_LEGACY_UNDO || blockKey.first == ANCHOR_BIND_LEGACY_BEST))
            blocks.push_back(blockKey);
        cursor->Next();
    }
    CDBBatch batch(*this);
    for (const auto& key : states)
        batch.Erase(key);
    for (const auto& key : blocks)
        batch.Erase(key);
    return WriteBatch(batch, true);
}

CAnchorBindCache::CAnchorBindCache(CAnchorBindDB* dbIn)
    : db(dbIn), parent(nullptr), fHaveBest(false), fBestDirty(false)
{
}

CAnchorBindCache::CAnchorBindCache(CAnchorBindCache* parentIn)
    : db(nullptr), parent(parentIn), fHaveBest(false), fBestDirty(false)
{
}

bool CAnchorBindCache::Get(const CAnchorBindKey& key, CAnchorBindState& state) const
{
    auto found = mapState.find(key);
    if (found != mapState.end()) {
        if (found->second.first || found->second.second.IsEmpty())
            return false;
        state = found->second.second;
        return true;
    }
    if (parent)
        return parent->Get(key, state);
    return db && db->ReadState(key, state);
}

void CAnchorBindCache::Set(const CAnchorBindKey& key, const CAnchorBindState& state)
{
    mapState[key] = std::make_pair(state.IsEmpty(), state);
}

bool CAnchorBindCache::ReadBlockUndo(const uint256& blockHash, CAnchorBindBlockUndo& undo) const
{
    auto found = mapUndo.find(blockHash);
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

bool CAnchorBindCache::WriteBlockUndo(const uint256& blockHash, const CAnchorBindBlockUndo& undo)
{
    mapUndo[blockHash] = std::make_pair(false, undo);
    return true;
}

bool CAnchorBindCache::EraseBlockUndo(const uint256& blockHash)
{
    mapUndo[blockHash] = std::make_pair(true, CAnchorBindBlockUndo());
    return true;
}

bool CAnchorBindCache::BuildUndo(CAnchorBindBlockUndo& undo) const
{
    undo.vPrograms.clear();
    undo.vPrograms.reserve(mapState.size());
    for (const auto& entry : mapState) {
        CAnchorBindUndo item;
        item.key = entry.first;
        CAnchorBindState previous;
        if (parent)
            item.fExisted = parent->Get(entry.first, previous);
        else if (db)
            item.fExisted = db->ReadState(entry.first, previous);
        if (item.fExisted)
            item.state = previous;
        undo.vPrograms.push_back(item);
    }
    return true;
}

void CAnchorBindCache::SetBestBlock(const uint256& hash)
{
    best = hash;
    fHaveBest = true;
    fBestDirty = true;
}

bool CAnchorBindCache::BestBlock(uint256& hash) const
{
    if (fHaveBest) {
        hash = best;
        return true;
    }
    if (parent)
        return parent->BestBlock(hash);
    return db && db->ReadBest(hash);
}

bool CAnchorBindCache::Flush()
{
    if (!IsDirty())
        return true;
    if (db) {
        if (!db->WriteChanges(mapState, mapUndo, fBestDirty, best))
            return false;
    } else if (parent) {
        for (const auto& entry : mapState)
            parent->Set(entry.first, entry.second.first ? CAnchorBindState() : entry.second.second);
        for (const auto& entry : mapUndo) {
            const bool ok = entry.second.first ? parent->EraseBlockUndo(entry.first)
                                               : parent->WriteBlockUndo(entry.first, entry.second.second);
            if (!ok)
                return false;
        }
        if (fBestDirty)
            parent->SetBestBlock(best);
    } else {
        return false;
    }
    mapState.clear();
    mapUndo.clear();
    fBestDirty = false;
    return true;
}

bool CAnchorBindCache::Wipe()
{
    mapState.clear();
    mapUndo.clear();
    best.SetNull();
    fHaveBest = false;
    fBestDirty = false;
    return db ? db->Wipe() : (parent ? parent->Wipe() : false);
}

bool CAnchorBindCache::IsDirty() const
{
    return !mapState.empty() || !mapUndo.empty() || fBestDirty;
}
