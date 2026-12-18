// Copyright (c) 2019 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef ASSETSNAPSHOTDB_H
#define ASSETSNAPSHOTDB_H

#include <map>
#include <set>

#include <dbwrapper.h>
#include "amount.h"
#include "uint256.h"

//  The form a holder's coins of the asset had when the snapshot was taken
class CSnapshotHolderForm
{
public:
    //  The holder's coins don't show one form it can be paid at, so it isn't paid
    static const int UNPROVEN = -1;

    int nVersion;       //!< 2 PQ key, 3 PQ script, 4 P2AH, or UNPROVEN
    uint256 program;

    CSnapshotHolderForm() : nVersion(UNPROVEN) {}
    CSnapshotHolderForm(int p_nVersion, const uint256& p_program) : nVersion(p_nVersion), program(p_program) {}

    ADD_SERIALIZE_METHODS;

    template<typename Stream, typename Operation>
    inline void SerializationOp(Stream &s, Operation ser_action)
    {
        READWRITE(nVersion);
        READWRITE(program);
    }
};

class CAssetSnapshotDBEntry
{
public:
    int height;
    std::string assetName;
    std::set<std::pair<std::string, CAmount>> ownersAndAmounts;

    //  Owners held in anything but a classical P2PKH coin. An owner listed in
    //  ownersAndAmounts and not here held only classical coins, so its address is real.
    std::map<std::string, CSnapshotHolderForm> holderForms;

    //  Used as the DB key for the snapshot
    std::string heightAndName;

    CAssetSnapshotDBEntry();
    CAssetSnapshotDBEntry(
        const std::string & p_assetName, const int p_snapshotHeight,
        const std::set<std::pair<std::string, CAmount>> & p_ownersAndAmounts
    );

    void SetNull()
    {
        height = 0;
        assetName = "";
        ownersAndAmounts.clear();
        holderForms.clear();

        heightAndName = "";
    }

    bool operator<(const CAssetSnapshotDBEntry &rhs) const
    {
        return heightAndName < rhs.heightAndName;
    }

    // Serialization methods
    ADD_SERIALIZE_METHODS;

    template<typename Stream, typename Operation>
    inline void SerializationOp(Stream &s, Operation ser_action)
    {
        READWRITE(height);
        READWRITE(assetName);
        READWRITE(ownersAndAmounts);
        READWRITE(heightAndName);
        READWRITE(holderForms);
    }
};

class CAssetSnapshotDB  : public CDBWrapper {
public:
    explicit CAssetSnapshotDB(size_t nCacheSize, bool fMemory = false, bool fWipe = false);

    CAssetSnapshotDB(const CAssetSnapshotDB&) = delete;
    CAssetSnapshotDB& operator=(const CAssetSnapshotDB&) = delete;

    //  Add an entry to the snapshot at the specified height
    bool AddAssetOwnershipSnapshot(
        const std::string & p_assetName, int p_height);

    //  Read all of the entries at a specified height
    bool RetrieveOwnershipSnapshot(
        const std::string & p_assetName, int p_height,
        CAssetSnapshotDBEntry & p_snapshotEntry);

    //  Remove the asset snapshot at the specified height
    bool RemoveOwnershipSnapshot(
        const std::string & p_assetName, int p_height);
};


#endif //ASSETSNAPSHOTDB_H
