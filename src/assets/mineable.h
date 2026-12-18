// Copyright (c) 2026 The Ravencoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef RAVENCOIN_MINEABLE_H
#define RAVENCOIN_MINEABLE_H

#include "amount.h"
#include "assets/assettypes.h"
#include "primitives/transaction.h"
#include "script/standard.h"
#include "uint256.h"

#include <string>

class CMineableAssetsDB;
class CMineableAssetsView;

#define MINEABLE_CHAR '&'
#define MIN_MINEABLE_ISSUANCE_COST (500 * COIN)
#define MINEABLE_COST_PER_PERIOD (1 * COIN)

class CAssetsCache;
class CCoinsViewCache;
class CValidationState;

/** Schedule registered by issuemineable. */
class CMineableSchedule
{
public:
    std::string strRootAsset;
    std::string strMineableAsset;
    CAmount nTotalQty;
    CAmount nPerBlock;
    int nNthBlock;
    CAmount nFundAmt;
    int8_t nUnits;
    int8_t nHasIPFS;
    std::string strIPFSHash;
    /**
     * Height the next period counts from: the issue height, then the height the
     * last period matured at. An extension confirmed after the funded periods ran
     * out moves it to its own block, so the time on hold is never paid out.
     */
    int nResumeHeight;
    int nMaturedPeriods;
    int nClaimedPeriods;
    CAmount nTotalMinted;
    uint256 issuanceTxid;
    bool fActive;
    /** When false, nothing can be added after issuance. Rate, nth, fund share and units never change. */
    bool fAllowExtension;
    /** Hard cap on total mineable qty (>= nTotalQty). nTotalQty is the part paid for so far. */
    CAmount nMaxTotalQty;

    CMineableSchedule();

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(strRootAsset);
        READWRITE(strMineableAsset);
        READWRITE(nTotalQty);
        READWRITE(nPerBlock);
        READWRITE(nNthBlock);
        READWRITE(nFundAmt);
        READWRITE(nUnits);
        READWRITE(nHasIPFS);
        if (nHasIPFS == 1) {
            ReadWriteAssetHash(s, ser_action, strIPFSHash);
        } else if (ser_action.ForRead()) {
            strIPFSHash.clear();
        }
        READWRITE(nResumeHeight);
        READWRITE(nMaturedPeriods);
        READWRITE(nClaimedPeriods);
        READWRITE(nTotalMinted);
        READWRITE(issuanceTxid);
        READWRITE(fActive);
        READWRITE(fAllowExtension);
        READWRITE(nMaxTotalQty);
    }

    int GetTotalPeriods() const;
    void UpdateMaturity(int nHeight);
    CAmount GetAccruedAmount() const;
    CAmount GetAccruedFundAmount() const;
    CAmount GetAccruedMinerAmount() const;
    bool IsComplete() const;
    /** Whether at least one more period can still be funded. */
    bool CanExtend() const;
    /** Every funded period has matured and more can be funded: nothing accrues until they are. */
    bool IsOnHold() const;
};

/** Payload in issuemineable transactions (rvnm script). */
class CIssueMineable
{
public:
    std::string strRootAsset;
    std::string strMineableAsset;
    CAmount nTotalQty;
    CAmount nPerBlock;
    int nNthBlock;
    CAmount nFundAmt;
    int8_t nUnits;
    int8_t nHasIPFS;
    std::string strIPFSHash;
    /** When true, root owner may extend schedule up to nMaxTotalQty. */
    bool fAllowExtension;
    /** Maximum total qty (0 = fixed at nTotalQty). */
    CAmount nMaxTotalQty;

    CIssueMineable();

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(strRootAsset);
        READWRITE(strMineableAsset);
        READWRITE(nTotalQty);
        READWRITE(nPerBlock);
        READWRITE(nNthBlock);
        READWRITE(nFundAmt);
        READWRITE(nUnits);
        READWRITE(nHasIPFS);
        if (nHasIPFS == 1) {
            ReadWriteAssetHash(s, ser_action, strIPFSHash);
        } else if (ser_action.ForRead()) {
            strIPFSHash.clear();
        }
        READWRITE(fAllowExtension);
        READWRITE(nMaxTotalQty);
    }

    void ConstructTransaction(CScript& script) const;
    bool IsNull() const;
};

/** Schedule extension (reissuemineable). Funds more periods at the same rate, up to the maximum. */
class CReissueMineableSchedule
{
public:
    std::string strMineableAsset;
    CAmount nAddQty;

    CReissueMineableSchedule();

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(strMineableAsset);
        READWRITE(nAddQty);
    }

    void ConstructTransaction(CScript& script) const;
    bool IsNull() const;
};

bool IsMineableAssetName(const std::string& name);
std::string MineableAssetNameFromRoot(const std::string& rootAsset);

CAmount CalculateMineableIssuanceCost(const CIssueMineable& issue);
void GetMineableIssuanceEstimate(const CIssueMineable& issue, CAmount& cost, int& days, int& months);

CAmount CalculateMineableExtensionCost(const CMineableSchedule& schedule, CAmount nAddQty);

/** Program of the P2AH that receives a root's fund share: SHA256 of the canonical 1-of-1 preimage over ROOT!. */
uint256 GetMineableFundProgram(const std::string& rootAsset);
/** Whether the 25-byte prefix of a schedule output is OP_1 OP_4 <Hash160(fund program)> OP_DROP OP_DROP. */
bool IsMineableFundPrefix(const CScript& script, const std::string& rootAsset);

bool CheckIssueMineable(const CIssueMineable& issue, std::string& strError);
bool ContextualCheckIssueMineable(CAssetsCache* assetCache, CMineableAssetsView* view, const CIssueMineable& issue,
                                  const std::string& address, int nHeight, std::string& strError);
/** Burn and schedule checks of a reissuemineable transaction against the current schedule. */
bool ContextualCheckReissueMineableTx(const CTransaction& tx, CMineableAssetsView& db, std::string& strError);
/**
 * Deployment and owner rules of a schedule transaction. Refuses a schedule until the PQ asset
 * rules are active, a fund share until P2AH can operate too, and any ROOT! input that is not
 * already protected and created under the PQ asset rules. inputs must hold the spent coins.
 */
bool CheckMineableOwnerRules(const CTransaction& tx, const CCoinsViewCache& inputs, bool fAssetAuthActive,
                             int pqAssetActivationHeight, std::string& strError);

bool IssueMineableFromScript(const CScript& script, CIssueMineable& issue, std::string& address);
bool IssueMineableFromTransaction(const CTransaction& tx, CIssueMineable& issue, std::string& address);

bool CheckReissueMineableSchedule(const CReissueMineableSchedule& reissue, std::string& strError);
bool ContextualCheckReissueMineableSchedule(CAssetsCache* assetCache, CMineableAssetsView& db,
                                            const CReissueMineableSchedule& reissue,
                                            const std::string& address, std::string& strError);
bool ReissueMineableFromScript(const CScript& script, CReissueMineableSchedule& reissue, std::string& address);
bool ReissueMineableFromTransaction(const CTransaction& tx, CReissueMineableSchedule& reissue, std::string& address);
bool ApplyScheduleExtension(CMineableSchedule& schedule, CAmount nAddQty, int nHeight, std::string& strError);
bool ExtendMineableScheduleFromTx(const CTransaction& tx, int nHeight, CMineableAssetsView& db);

bool IsMineableCoinbaseAssetOutput(const CTxOut& out, CAssetTransfer& transfer, std::string& address);

bool ProcessMineableMaturityAtHeight(int nHeight, CMineableAssetsView& db);
bool ValidateMineableCoinbaseClaims(const CTransaction& coinbase, int nHeight,
                                    CAssetsCache* assetCache, CMineableAssetsView& db,
                                    CValidationState& state);
bool ApplyMineableCoinbaseClaims(const CTransaction& coinbase, int nHeight,
                                 CAssetsCache* assetCache, CMineableAssetsView& db);
bool RegisterMineableScheduleFromTx(const CTransaction& tx, int nHeight, const uint256& blockHash,
                                    CMineableAssetsView& db, CAssetsCache* assetsCache);

struct CMineableAccrualInfo
{
    int funded_periods;
    int max_periods;
    bool on_hold;
    /** P2AH that receives the fund share. Empty without a fund share. */
    std::string fund_address;
    int matured_periods;
    int claimed_periods;
    int delta_periods;
    CAmount accrued_amount;
    CAmount accrued_miner;
    CAmount accrued_fund;
};

bool GetMineableAccrualForAsset(const std::string& assetName, int nHeight,
                                CMineableAssetsView& db, CMineableAccrualInfo& info);

#endif // RAVENCOIN_MINEABLE_H
