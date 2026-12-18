// Copyright (c) 2017-2019 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef RAVENCOIN_REWARDS_H
#define RAVENCOIN_REWARDS_H

#include "amount.h"
#include "pubkey.h"
#include "tinyformat.h"
#include "assettypes.h"

#include <string>
#include <cstddef>
#include <set>
#include <map>
#include <unordered_map>
#include <list>


class CAssetSnapshotDBEntry;
class CRewardSnapshot;
class CWallet;
class CRewardSnapshot;

extern std::map<uint256, CRewardSnapshot> mapRewardSnapshots;

//  Addresses are delimited by commas
static const std::string ADDRESS_COMMA_DELIMITER = ",";
const int MAX_PAYMENTS_PER_TRANSACTION = 1000;

inline size_t CountRewardBatches(size_t recipientCount)
{
    return recipientCount / MAX_PAYMENTS_PER_TRANSACTION +
           (recipientCount % MAX_PAYMENTS_PER_TRANSACTION != 0);
}

//  Individual payment record
struct OwnerAndAmount
{
    std::string address;
    CAmount amount;

    OwnerAndAmount(
            const std::string & p_address,
            CAmount p_rewardAmt
    )
    {
        address = p_address;
        amount = p_rewardAmt;
    }

    bool operator<(const OwnerAndAmount &rhs) const
    {
        return address < rhs.address;
    }
};

class CRewardTransaction {
    uint256 txid;
    int nHeight;

    CRewardTransaction() {
        SetNull();
    }

    CRewardTransaction(const uint256& p_txid, const int& p_nBatch) {
        SetNull();
        txid = p_txid;

    }

    void SetNull() {
        txid.SetNull();
        nHeight = 0;
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(nHeight);
        READWRITE(txid);
    }


};

class CRewardSnapshot {
public:
    enum {
        REWARD_ERROR = 0,
        PROCESSING = 1,
        COMPLETE = 2,
        LOW_FUNDS = 3,
        NOT_ENOUGH_FEE = 4,
        LOW_REWARDS = 5,
        STUCK_TX = 6,
        NETWORK_ERROR = 7,
        FAILED_CREATE_TRANSACTION = 8,
        FAILED_COMMIT_TRANSACTION = 9,
        INVALIDATED_SNAPSHOT = 10,
        NO_RECIPIENTS = 11              // Every holder is excluded, burned or skipped: nothing to send
    };

    std::string strOwnershipAsset;
    std::string strDistributionAsset;
    std::string strExceptionAddresses;
    CAmount nDistributionAmount;
    uint32_t nHeight;
    int nStatus;

    CRewardSnapshot() {
        SetNull();
    }

    CRewardSnapshot(const std::string& p_strOwnershipAsset, const std::string& p_strDistributionAsset, const std::string& p_strExceptionAddresses, const CAmount& p_nDistributionAmount, const uint32_t& p_nHeight) {
        SetNull();
        strOwnershipAsset = p_strOwnershipAsset;
        strDistributionAsset = p_strDistributionAsset;
        strExceptionAddresses = p_strExceptionAddresses;
        nDistributionAmount = p_nDistributionAmount;
        nHeight = p_nHeight;
        nStatus = PROCESSING;
    }

    void SetNull() {
        strOwnershipAsset = "";
        strDistributionAsset = "";
        strExceptionAddresses = "";
        nDistributionAmount = 0;
        nHeight = 0;
        nStatus = REWARD_ERROR;
    }

    uint256 GetHash() const;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(strOwnershipAsset);
        READWRITE(strDistributionAsset);
        READWRITE(strExceptionAddresses);
        READWRITE(nDistributionAmount);
        READWRITE(nHeight);
        // We don't want to add the status when computing the hash because it changes as the distribution is sent out
        if (!(s.GetType() & SER_GETHASH))
            READWRITE(nStatus);
    }
};

// Persist separately from CRewardSnapshot so legacy requests remain readable
// but cannot be retried without an explicit wallet binding.
class CRewardWalletBinding {
public:
    static const uint32_t CURRENT_VERSION = 1;

    uint32_t nVersion{CURRENT_VERSION};
    std::string walletName;
    CKeyID walletKeyId;
    uint256 genesisHash;
    uint256 snapshotBlockHash;
    uint256 snapshotContentHash;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(nVersion);
        READWRITE(walletName);
        READWRITE(walletKeyId);
        READWRITE(genesisHash);
        READWRITE(snapshotBlockHash);
        READWRITE(snapshotContentHash);
    }
};

#ifdef ENABLE_WALLET
extern std::map<uint256, CRewardWalletBinding> mapRewardWalletBindings;
#endif

enum {
    FAILED_GETTING_DISTRIBUTION_LIST = 1,
    FAILED_
};

/** Read an exclusion list into the holder IDs a snapshot lists. Every entry has to be understood. */
bool ParseRewardExceptions(const std::string& p_strExceptions, std::set<std::string>& p_holderIDs, std::string& p_strError);
bool GenerateDistributionList(const CRewardSnapshot& p_rewardSnapshot, std::vector<OwnerAndAmount>& vecDistributionList);
#ifdef ENABLE_WALLET
bool AddDistributeRewardSnapshot(CWallet* p_wallet, CRewardSnapshot& p_rewardSnapshot);
/** The shares this distribution doesn't send: under the dust limit, or to a holder with no proven destination. */
bool GetRewardSkippedShares(const CRewardSnapshot& p_rewardSnapshot, std::vector<OwnerAndAmount>& p_dust, std::vector<OwnerAndAmount>& p_withheld);
#endif

#ifdef ENABLE_WALLET
void DistributeRewardSnapshot(CWallet * p_wallet, const CRewardSnapshot& p_rewardSnapshot);

bool BuildTransaction(
        CWallet * const p_walletPtr, const CRewardSnapshot& p_rewardSnapshot,
        const CAssetSnapshotDBEntry& p_snapshotEntry,
        const std::vector<OwnerAndAmount> & p_pendingPayments, const int& start,
        const int& batchNumber,
        std::string& change_address, uint256& retTxid);

void CheckRewardDistributions();
#endif //ENABLE_WALLET








#endif //RAVENCOIN_REWARDS_H
