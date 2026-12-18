// Copyright (c) 2026 The Ravencoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef RAVENCOIN_MINEABLEDB_H
#define RAVENCOIN_MINEABLEDB_H

#include "assets/mineable.h"
#include <dbwrapper.h>
#include <map>
#include <string>
#include <utility>
#include <vector>

/** Previous state of one schedule, recorded when a block changes it. */
struct CMineableScheduleUndo
{
    std::string strMineableAsset;
    bool fExisted;
    CMineableSchedule schedule;

    CMineableScheduleUndo() : fExisted(false) {}

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(strMineableAsset);
        READWRITE(fExisted);
        if (fExisted)
            READWRITE(schedule);
    }
};

/** Everything DisconnectBlock needs to restore the mineable state of a block. */
struct CMineableBlockUndo
{
    std::vector<CMineableScheduleUndo> vSchedules;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(vSchedules);
    }
};

/** Read/write access to mineable schedules and their per-block undo records. */
class CMineableAssetsView
{
public:
    virtual ~CMineableAssetsView() {}

    virtual bool ReadSchedule(const std::string& assetName, CMineableSchedule& schedule) = 0;
    virtual bool WriteSchedule(const CMineableSchedule& schedule) = 0;
    virtual bool EraseSchedule(const std::string& assetName) = 0;
    /** Active schedules, ordered by asset name. */
    virtual bool ListSchedules(std::vector<CMineableSchedule>& schedules) = 0;

    virtual bool ReadBlockUndo(const uint256& blockHash, CMineableBlockUndo& undo) = 0;
    virtual bool WriteBlockUndo(const uint256& blockHash, const CMineableBlockUndo& undo) = 0;
    virtual bool EraseBlockUndo(const uint256& blockHash) = 0;
};

class CMineableAssetsDB : public CDBWrapper, public CMineableAssetsView
{
public:
    explicit CMineableAssetsDB(size_t nCacheSize, bool fMemory = false, bool fWipe = false);

    CMineableAssetsDB(const CMineableAssetsDB&) = delete;
    CMineableAssetsDB& operator=(const CMineableAssetsDB&) = delete;

    bool WriteSchedule(const CMineableSchedule& schedule) override;
    bool ReadSchedule(const std::string& assetName, CMineableSchedule& schedule) override;
    bool EraseSchedule(const std::string& assetName) override;
    bool ListSchedules(std::vector<CMineableSchedule>& schedules) override;

    bool ReadBlockUndo(const uint256& blockHash, CMineableBlockUndo& undo) override;
    bool WriteBlockUndo(const uint256& blockHash, const CMineableBlockUndo& undo) override;
    bool EraseBlockUndo(const uint256& blockHash) override;

    /** Write a set of schedule and undo changes in one LevelDB batch. */
    bool WriteChanges(const std::map<std::string, std::pair<bool, CMineableSchedule>>& schedules,
                      const std::map<uint256, std::pair<bool, CMineableBlockUndo>>& undos);

    bool Flush();
};

/**
 * In-memory layer over another view. Block validation works on a child of the
 * tip cache and only flushes it after the block connected or disconnected, so
 * template checks, failed blocks and reorgs never leave partial state behind.
 * The tip cache is written to LevelDB together with the asset cache.
 */
class CMineableAssetsCache : public CMineableAssetsView
{
public:
    explicit CMineableAssetsCache(CMineableAssetsView* baseIn) : base(baseIn) {}

    bool ReadSchedule(const std::string& assetName, CMineableSchedule& schedule) override;
    bool WriteSchedule(const CMineableSchedule& schedule) override;
    bool EraseSchedule(const std::string& assetName) override;
    bool ListSchedules(std::vector<CMineableSchedule>& schedules) override;

    bool ReadBlockUndo(const uint256& blockHash, CMineableBlockUndo& undo) override;
    bool WriteBlockUndo(const uint256& blockHash, const CMineableBlockUndo& undo) override;
    bool EraseBlockUndo(const uint256& blockHash) override;

    /** Previous state, in the base view, of every schedule changed in this layer. */
    bool BuildUndo(CMineableBlockUndo& undo);

    /** Push the changes of this layer into the base view and clear the layer. */
    bool Flush();

    bool IsDirty() const { return !mapSchedules.empty() || !mapUndos.empty(); }
    size_t DirtyEntries() const { return mapSchedules.size() + mapUndos.size(); }

private:
    CMineableAssetsView* base;
    // asset name -> (erased, schedule)
    std::map<std::string, std::pair<bool, CMineableSchedule>> mapSchedules;
    // block hash -> (erased, undo)
    std::map<uint256, std::pair<bool, CMineableBlockUndo>> mapUndos;
};

/** Tip-level cache over pmineabledb, flushed by FlushStateToDisk. */
extern CMineableAssetsCache* pmineablecache;

#endif // RAVENCOIN_MINEABLEDB_H
