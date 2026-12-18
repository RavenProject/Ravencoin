// Copyright (c) 2026 The Ravencoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "assets/mineabledb.h"
#include "validation.h"

static const char SCHEDULE_FLAG = 'M';
static const char BLOCK_UNDO_FLAG = 'U';

CMineableAssetsCache* pmineablecache = nullptr;

CMineableAssetsDB::CMineableAssetsDB(size_t nCacheSize, bool fMemory, bool fWipe)
    : CDBWrapper(GetDataDir() / "assets" / "mineable", nCacheSize, fMemory, fWipe)
{
}

bool CMineableAssetsDB::WriteSchedule(const CMineableSchedule& schedule)
{
    return Write(std::make_pair(SCHEDULE_FLAG, schedule.strMineableAsset), schedule);
}

bool CMineableAssetsDB::ReadSchedule(const std::string& assetName, CMineableSchedule& schedule)
{
    return Read(std::make_pair(SCHEDULE_FLAG, assetName), schedule);
}

bool CMineableAssetsDB::EraseSchedule(const std::string& assetName)
{
    return Erase(std::make_pair(SCHEDULE_FLAG, assetName));
}

bool CMineableAssetsDB::ListSchedules(std::vector<CMineableSchedule>& schedules)
{
    schedules.clear();
    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    pcursor->Seek(std::make_pair(SCHEDULE_FLAG, std::string()));

    while (pcursor->Valid()) {
        std::pair<char, std::string> key;
        if (!pcursor->GetKey(key) || key.first != SCHEDULE_FLAG)
            break;
        CMineableSchedule schedule;
        if (!pcursor->GetValue(schedule))
            return false;
        if (schedule.fActive)
            schedules.push_back(schedule);
        pcursor->Next();
    }
    return true;
}

bool CMineableAssetsDB::ReadBlockUndo(const uint256& blockHash, CMineableBlockUndo& undo)
{
    return Read(std::make_pair(BLOCK_UNDO_FLAG, blockHash), undo);
}

bool CMineableAssetsDB::WriteBlockUndo(const uint256& blockHash, const CMineableBlockUndo& undo)
{
    return Write(std::make_pair(BLOCK_UNDO_FLAG, blockHash), undo);
}

bool CMineableAssetsDB::EraseBlockUndo(const uint256& blockHash)
{
    return Erase(std::make_pair(BLOCK_UNDO_FLAG, blockHash));
}

bool CMineableAssetsDB::WriteChanges(const std::map<std::string, std::pair<bool, CMineableSchedule>>& schedules,
                                     const std::map<uint256, std::pair<bool, CMineableBlockUndo>>& undos)
{
    CDBBatch batch(*this);
    for (const auto& entry : schedules) {
        if (entry.second.first)
            batch.Erase(std::make_pair(SCHEDULE_FLAG, entry.first));
        else
            batch.Write(std::make_pair(SCHEDULE_FLAG, entry.first), entry.second.second);
    }
    for (const auto& entry : undos) {
        if (entry.second.first)
            batch.Erase(std::make_pair(BLOCK_UNDO_FLAG, entry.first));
        else
            batch.Write(std::make_pair(BLOCK_UNDO_FLAG, entry.first), entry.second.second);
    }
    return WriteBatch(batch, true);
}

bool CMineableAssetsDB::Flush()
{
    return CDBWrapper::Flush();
}

bool CMineableAssetsCache::ReadSchedule(const std::string& assetName, CMineableSchedule& schedule)
{
    auto it = mapSchedules.find(assetName);
    if (it != mapSchedules.end()) {
        if (it->second.first)
            return false;
        schedule = it->second.second;
        return true;
    }
    return base && base->ReadSchedule(assetName, schedule);
}

bool CMineableAssetsCache::WriteSchedule(const CMineableSchedule& schedule)
{
    mapSchedules[schedule.strMineableAsset] = std::make_pair(false, schedule);
    return true;
}

bool CMineableAssetsCache::EraseSchedule(const std::string& assetName)
{
    mapSchedules[assetName] = std::make_pair(true, CMineableSchedule());
    return true;
}

bool CMineableAssetsCache::ListSchedules(std::vector<CMineableSchedule>& schedules)
{
    std::map<std::string, CMineableSchedule> merged;
    if (base) {
        std::vector<CMineableSchedule> baseSchedules;
        if (!base->ListSchedules(baseSchedules))
            return false;
        for (const auto& schedule : baseSchedules)
            merged[schedule.strMineableAsset] = schedule;
    }
    for (const auto& entry : mapSchedules) {
        if (entry.second.first || !entry.second.second.fActive)
            merged.erase(entry.first);
        else
            merged[entry.first] = entry.second.second;
    }
    schedules.clear();
    for (const auto& entry : merged)
        schedules.push_back(entry.second);
    return true;
}

bool CMineableAssetsCache::ReadBlockUndo(const uint256& blockHash, CMineableBlockUndo& undo)
{
    auto it = mapUndos.find(blockHash);
    if (it != mapUndos.end()) {
        if (it->second.first)
            return false;
        undo = it->second.second;
        return true;
    }
    return base && base->ReadBlockUndo(blockHash, undo);
}

bool CMineableAssetsCache::WriteBlockUndo(const uint256& blockHash, const CMineableBlockUndo& undo)
{
    mapUndos[blockHash] = std::make_pair(false, undo);
    return true;
}

bool CMineableAssetsCache::EraseBlockUndo(const uint256& blockHash)
{
    mapUndos[blockHash] = std::make_pair(true, CMineableBlockUndo());
    return true;
}

bool CMineableAssetsCache::BuildUndo(CMineableBlockUndo& undo)
{
    undo.vSchedules.clear();
    for (const auto& entry : mapSchedules) {
        CMineableScheduleUndo item;
        item.strMineableAsset = entry.first;
        item.fExisted = base && base->ReadSchedule(entry.first, item.schedule);
        undo.vSchedules.push_back(item);
    }
    return true;
}

bool CMineableAssetsCache::Flush()
{
    if (!base)
        return false;
    if (!IsDirty())
        return true;

    if (CMineableAssetsDB* db = dynamic_cast<CMineableAssetsDB*>(base)) {
        if (!db->WriteChanges(mapSchedules, mapUndos))
            return false;
    } else {
        for (const auto& entry : mapSchedules) {
            const bool ok = entry.second.first ? base->EraseSchedule(entry.first)
                                               : base->WriteSchedule(entry.second.second);
            if (!ok)
                return false;
        }
        for (const auto& entry : mapUndos) {
            const bool ok = entry.second.first ? base->EraseBlockUndo(entry.first)
                                               : base->WriteBlockUndo(entry.first, entry.second.second);
            if (!ok)
                return false;
        }
    }
    mapSchedules.clear();
    mapUndos.clear();
    return true;
}
