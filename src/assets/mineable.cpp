// Copyright (c) 2026 The Ravencoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "assets/mineable.h"
#include "assets/mineabledb.h"
#include "assets/assets.h"
#include "base58.h"
#include "consensus/validation.h"
#include "assets/assetdb.h"
#include "coins.h"
#include "hash.h"
#include "validation.h"

#include <algorithm>
#include <limits>

CMineableSchedule::CMineableSchedule()
{
    strRootAsset.clear();
    strMineableAsset.clear();
    nTotalQty = 0;
    nPerBlock = 0;
    nNthBlock = 10;
    nFundAmt = 0;
    nUnits = 0;
    nHasIPFS = 0;
    strIPFSHash.clear();
    nResumeHeight = 0;
    nMaturedPeriods = 0;
    nClaimedPeriods = 0;
    nTotalMinted = 0;
    issuanceTxid.SetNull();
    fActive = false;
    fAllowExtension = false;
    nMaxTotalQty = 0;
}

int CMineableSchedule::GetTotalPeriods() const
{
    if (nPerBlock <= 0)
        return 0;
    return static_cast<int>(nTotalQty / nPerBlock);
}

void CMineableSchedule::UpdateMaturity(int nHeight)
{
    if (!fActive || nHeight <= nResumeHeight || nNthBlock <= 0)
        return;
    const int remaining = GetTotalPeriods() - nMaturedPeriods;
    if (remaining <= 0)
        return;

    const int periods = std::min(remaining, (nHeight - nResumeHeight) / nNthBlock);
    nMaturedPeriods += periods;
    nResumeHeight += periods * nNthBlock;
}

CAmount CMineableSchedule::GetAccruedAmount() const
{
    const int delta = nMaturedPeriods - nClaimedPeriods;
    if (delta <= 0)
        return 0;
    CAmount remaining = nTotalQty - nTotalMinted;
    if (remaining <= 0)
        return 0;
    CAmount accrued = delta * nPerBlock;
    return std::min(accrued, remaining);
}

CAmount CMineableSchedule::GetAccruedFundAmount() const
{
    const int delta = nMaturedPeriods - nClaimedPeriods;
    if (delta <= 0 || nFundAmt <= 0)
        return 0;
    return delta * nFundAmt;
}

CAmount CMineableSchedule::GetAccruedMinerAmount() const
{
    CAmount total = GetAccruedAmount();
    CAmount fund = GetAccruedFundAmount();
    if (total <= fund)
        return 0;
    return total - fund;
}

bool CMineableSchedule::IsComplete() const
{
    return nTotalMinted >= nTotalQty || nClaimedPeriods >= GetTotalPeriods();
}

bool CMineableSchedule::CanExtend() const
{
    return fAllowExtension && nPerBlock > 0 && nTotalQty + nPerBlock <= nMaxTotalQty;
}

bool CMineableSchedule::IsOnHold() const
{
    return fActive && nMaturedPeriods >= GetTotalPeriods() && CanExtend();
}

CIssueMineable::CIssueMineable()
{
    strRootAsset.clear();
    strMineableAsset.clear();
    nTotalQty = 0;
    nPerBlock = 0;
    nNthBlock = 10;
    nFundAmt = 0;
    nUnits = 0;
    nHasIPFS = 0;
    strIPFSHash.clear();
    fAllowExtension = false;
    nMaxTotalQty = 0;
}

CReissueMineableSchedule::CReissueMineableSchedule()
{
    strMineableAsset.clear();
    nAddQty = 0;
}

void CIssueMineable::ConstructTransaction(CScript& script) const
{
    CDataStream ssIssue(SER_NETWORK, PROTOCOL_VERSION);
    ssIssue << *this;

    std::vector<unsigned char> vchMessage;
    vchMessage.push_back(RVN_R);
    vchMessage.push_back(RVN_V);
    vchMessage.push_back(RVN_N);
    vchMessage.push_back(RVN_M);
    vchMessage.insert(vchMessage.end(), ssIssue.begin(), ssIssue.end());
    script << OP_RVN_ASSET << ToByteVector(vchMessage) << OP_DROP;
}

void CReissueMineableSchedule::ConstructTransaction(CScript& script) const
{
    CDataStream ssReissue(SER_NETWORK, PROTOCOL_VERSION);
    ssReissue << *this;

    std::vector<unsigned char> vchMessage;
    vchMessage.push_back(RVN_R);
    vchMessage.push_back(RVN_V);
    vchMessage.push_back(RVN_N);
    vchMessage.push_back(RVN_E);
    vchMessage.insert(vchMessage.end(), ssReissue.begin(), ssReissue.end());
    script << OP_RVN_ASSET << ToByteVector(vchMessage) << OP_DROP;
}

bool CReissueMineableSchedule::IsNull() const
{
    return strMineableAsset.empty() || nAddQty <= 0;
}

bool CIssueMineable::IsNull() const
{
    return strRootAsset.empty() || nTotalQty <= 0 || nPerBlock <= 0;
}

bool IsMineableAssetName(const std::string& name)
{
    return name.size() >= 4 && name[0] == MINEABLE_CHAR;
}

std::string MineableAssetNameFromRoot(const std::string& rootAsset)
{
    return std::string(1, MINEABLE_CHAR) + rootAsset;
}

CAmount CalculateMineableIssuanceCost(const CIssueMineable& issue)
{
    if (issue.nPerBlock <= 0)
        return MIN_MINEABLE_ISSUANCE_COST;
    const CAmount periods = issue.nTotalQty / issue.nPerBlock;
    if (periods > MAX_MONEY / MINEABLE_COST_PER_PERIOD)
        return MAX_MONEY;
    const CAmount cost = periods * MINEABLE_COST_PER_PERIOD;
    return std::max(MIN_MINEABLE_ISSUANCE_COST, cost);
}

void GetMineableIssuanceEstimate(const CIssueMineable& issue, CAmount& cost, int& days, int& months)
{
    cost = CalculateMineableIssuanceCost(issue);
    days = 0;
    months = 0;
    if (issue.nPerBlock <= 0 || issue.nNthBlock <= 0)
        return;
    const CAmount periods = std::min<CAmount>(issue.nTotalQty / issue.nPerBlock,
                                              std::numeric_limits<int>::max());
    const CAmount blocks = periods * issue.nNthBlock;
    days = static_cast<int>(std::min<CAmount>(blocks / (60 * 24), std::numeric_limits<int>::max()));
    months = days / 30;
}

bool CheckIssueMineable(const CIssueMineable& issue, std::string& strError)
{
    strError.clear();
    if (issue.strRootAsset.empty()) {
        strError = "bad-txns-mineable-empty-root";
        return false;
    }
    if (issue.strMineableAsset != MineableAssetNameFromRoot(issue.strRootAsset)) {
        strError = "bad-txns-mineable-name-mismatch";
        return false;
    }
    if (issue.nTotalQty <= 0 || issue.nTotalQty > MAX_MONEY) {
        strError = "bad-txns-mineable-qty";
        return false;
    }
    if (issue.nPerBlock <= 0 || issue.nTotalQty % issue.nPerBlock != 0) {
        strError = "bad-txns-mineable-per-block";
        return false;
    }
    if (issue.nTotalQty / issue.nPerBlock > std::numeric_limits<int>::max()) {
        strError = "bad-txns-mineable-periods";
        return false;
    }
    if (issue.nNthBlock < 1 || issue.nNthBlock > 10080) {
        strError = "bad-txns-mineable-nth-block";
        return false;
    }
    if (issue.nFundAmt < 0 || issue.nFundAmt > issue.nPerBlock) {
        strError = "bad-txns-mineable-fund-amt";
        return false;
    }
    if (issue.nUnits < MIN_UNIT || issue.nUnits > MAX_UNIT) {
        strError = "bad-txns-mineable-units";
        return false;
    }
    if (issue.nMaxTotalQty < 0 || issue.nMaxTotalQty > MAX_MONEY) {
        strError = "bad-txns-mineable-max-qty";
        return false;
    }
    if (issue.fAllowExtension) {
        // Extendable means a fixed distribution with a stated maximum.
        if (issue.nMaxTotalQty == 0) {
            strError = "bad-txns-mineable-max-required";
            return false;
        }
        if (issue.nMaxTotalQty / issue.nPerBlock > std::numeric_limits<int>::max()) {
            strError = "bad-txns-mineable-periods";
            return false;
        }
        if (issue.nMaxTotalQty < issue.nTotalQty) {
            strError = "bad-txns-mineable-max-below-total";
            return false;
        }
    } else if (issue.nMaxTotalQty > 0 && issue.nMaxTotalQty != issue.nTotalQty) {
        strError = "bad-txns-mineable-max-without-extension";
        return false;
    }
    // A claim has to be movable, so every amount a schedule can produce respects its units.
    if (!CheckAmountWithUnits(issue.nTotalQty, issue.nUnits) || !CheckAmountWithUnits(issue.nPerBlock, issue.nUnits) ||
        !CheckAmountWithUnits(issue.nFundAmt, issue.nUnits) || !CheckAmountWithUnits(issue.nMaxTotalQty, issue.nUnits)) {
        strError = "bad-txns-mineable-units-amount";
        return false;
    }
    if (issue.nHasIPFS != 0 && issue.nHasIPFS != 1) {
        strError = "bad-txns-mineable-has-ipfs";
        return false;
    }
    AssetType rootType;
    if (!IsAssetNameValid(issue.strRootAsset, rootType) || rootType != AssetType::ROOT) {
        strError = "bad-txns-mineable-root-invalid";
        return false;
    }
    return true;
}

CAmount CalculateMineableExtensionCost(const CMineableSchedule& schedule, CAmount nAddQty)
{
    if (nAddQty <= 0 || schedule.nPerBlock <= 0)
        return 0;
    const CAmount addPeriods = nAddQty / schedule.nPerBlock;
    if (addPeriods > MAX_MONEY / MINEABLE_COST_PER_PERIOD)
        return MAX_MONEY;
    return addPeriods * MINEABLE_COST_PER_PERIOD;
}

uint256 GetMineableFundProgram(const std::string& rootAsset)
{
    return CAssetAuthPreimage(1, {rootAsset + OWNER_TAG}).GetHash();
}

bool IsMineableFundPrefix(const CScript& script, const std::string& rootAsset)
{
    const uint256 program = GetMineableFundProgram(rootAsset);
    const uint160 holder = Hash160(program.begin(), program.end());
    return script.size() >= 25 && script[0] == OP_1 && script[1] == OP_4 && script[2] == 20 &&
           std::equal(holder.begin(), holder.end(), script.begin() + 3) &&
           script[23] == OP_DROP && script[24] == OP_DROP;
}

bool CheckReissueMineableSchedule(const CReissueMineableSchedule& reissue, std::string& strError)
{
    strError.clear();
    if (!IsMineableAssetName(reissue.strMineableAsset)) {
        strError = "bad-txns-mineable-reissue-name";
        return false;
    }
    if (reissue.nAddQty < 0 || reissue.nAddQty > MAX_MONEY) {
        strError = "bad-txns-mineable-reissue-qty";
        return false;
    }
    if (reissue.nAddQty == 0) {
        strError = "bad-txns-mineable-reissue-empty";
        return false;
    }
    return true;
}

bool ApplyScheduleExtension(CMineableSchedule& schedule, CAmount nAddQty, int nHeight, std::string& strError)
{
    strError.clear();
    if (nAddQty <= 0 || schedule.nPerBlock <= 0 || nAddQty % schedule.nPerBlock != 0) {
        strError = "bad-txns-mineable-reissue-per-block";
        return false;
    }
    if (schedule.nTotalQty + nAddQty > schedule.nMaxTotalQty) {
        strError = "bad-txns-mineable-reissue-cap";
        return false;
    }

    // With funded periods left the schedule simply continues. Without any it was on
    // hold, and accrual resumes from this block: the time on hold is not paid out.
    schedule.UpdateMaturity(nHeight);
    if (schedule.nMaturedPeriods >= schedule.GetTotalPeriods())
        schedule.nResumeHeight = nHeight;
    schedule.nTotalQty += nAddQty;
    return true;
}

bool ContextualCheckReissueMineableSchedule(CAssetsCache* assetCache, CMineableAssetsView& db,
                                            const CReissueMineableSchedule& reissue,
                                            const std::string& address, std::string& strError)
{
    if (!CheckReissueMineableSchedule(reissue, strError))
        return false;

    CMineableSchedule schedule;
    if (!db.ReadSchedule(reissue.strMineableAsset, schedule) || !schedule.fActive) {
        strError = "bad-txns-mineable-reissue-unknown";
        return false;
    }
    if (!schedule.fAllowExtension) {
        strError = "bad-txns-mineable-reissue-not-extendable";
        return false;
    }
    if (reissue.nAddQty > 0 && schedule.nPerBlock > 0 && reissue.nAddQty % schedule.nPerBlock != 0) {
        strError = "bad-txns-mineable-reissue-per-block";
        return false;
    }
    if (reissue.nAddQty > 0 && schedule.nTotalQty + reissue.nAddQty > schedule.nMaxTotalQty) {
        strError = "bad-txns-mineable-reissue-cap";
        return false;
    }
    if (CalculateMineableExtensionCost(schedule, reissue.nAddQty) >= MAX_MONEY) {
        strError = "bad-txns-mineable-reissue-cost";
        return false;
    }

    // Ownership is proven by the transaction itself: VerifyReissueMineable
    // requires a transfer of the root owner token and CheckTxAssets requires
    // that token among the inputs. Reading the owner balance from the address
    // index made validity depend on -assetindex.
    (void)assetCache;
    (void)address;
    return true;
}

bool ContextualCheckIssueMineable(CAssetsCache* assetCache, CMineableAssetsView* view, const CIssueMineable& issue,
                                  const std::string& address, int nHeight, std::string& strError)
{
    if (!CheckIssueMineable(issue, strError))
        return false;

    if (!assetCache) {
        strError = "bad-txns-mineable-no-cache";
        return false;
    }

    CNewAsset root;
    if (!assetCache->GetAssetMetaDataIfExists(issue.strRootAsset, root)) {
        strError = "bad-txns-mineable-root-missing";
        return false;
    }

    // One schedule per root. A second issuance used to overwrite the
    // schedule and reset its minted and claimed counters, which minted past
    // nMaxTotalQty. Extensions go through reissuemineable.
    if (!view) {
        strError = "bad-txns-mineable-no-schedule-view";
        return false;
    }
    CMineableSchedule existing;
    if (view->ReadSchedule(issue.strMineableAsset, existing) ||
        assetCache->CheckIfAssetExists(issue.strMineableAsset)) {
        strError = "bad-txns-mineable-schedule-exists";
        return false;
    }

    (void)address;
    (void)nHeight;
    return true;
}

bool ContextualCheckReissueMineableTx(const CTransaction& tx, CMineableAssetsView& db, std::string& strError)
{
    CReissueMineableSchedule reissue;
    std::string address;
    if (!ReissueMineableFromTransaction(tx, reissue, address)) {
        strError = "bad-txns-mineable-reissue-serialization-failed";
        return false;
    }
    if (!ContextualCheckReissueMineableSchedule(nullptr, db, reissue, address, strError))
        return false;

    CMineableSchedule schedule;
    if (!db.ReadSchedule(reissue.strMineableAsset, schedule) || !schedule.fActive) {
        strError = "bad-txns-mineable-reissue-unknown";
        return false;
    }
    // The fund destination is fixed: an extension can't name another one.
    if (schedule.nFundAmt > 0) {
        for (const auto& out : tx.vout) {
            if (IsScriptReissueMineableAsset(out.scriptPubKey) && !IsMineableFundPrefix(out.scriptPubKey, schedule.strRootAsset)) {
                strError = "bad-txns-mineable-fund-destination";
                return false;
            }
        }
    }
    const CAmount expectedBurn = CalculateMineableExtensionCost(schedule, reissue.nAddQty);
    const CScript burnScript = GetScriptForDestination(DecodeDestination(GetParams().IssueAssetBurnAddress()));
    bool foundBurn = false;
    for (const auto& out : tx.vout) {
        if (out.scriptPubKey == burnScript && out.nValue == expectedBurn)
            foundBurn = true;
    }
    if (!foundBurn) {
        strError = "bad-txns-mineable-reissue-burn";
        return false;
    }
    return true;
}

bool CheckMineableOwnerRules(const CTransaction& tx, const CCoinsViewCache& inputs, bool fAssetAuthActive,
                             int pqAssetActivationHeight, std::string& strError)
{
    std::string strRoot;
    bool fFundShare = false;
    std::string address;
    if (tx.IsIssueMineableAsset()) {
        CIssueMineable issue;
        if (!IssueMineableFromTransaction(tx, issue, address)) {
            strError = "bad-txns-mineable-serialization-failed";
            return false;
        }
        strRoot = issue.strRootAsset;
        fFundShare = issue.nFundAmt > 0;
    } else if (tx.IsReissueMineableAsset()) {
        CReissueMineableSchedule reissue;
        if (!ReissueMineableFromTransaction(tx, reissue, address) || !IsMineableAssetName(reissue.strMineableAsset)) {
            strError = "bad-txns-mineable-reissue-serialization-failed";
            return false;
        }
        strRoot = reissue.strMineableAsset.substr(1);
    } else {
        return true;
    }

    if (pqAssetActivationHeight < 0) {
        strError = "bad-txns-mineable-pq-rules-inactive";
        return false;
    }
    // The fund share goes to a P2AH, so it would pile up unspendable on a chain without them.
    if (fFundShare && !fAssetAuthActive) {
        strError = "bad-txns-mineable-fund-needs-p2ah";
        return false;
    }

    // The token's output is protected already: CheckTxPQAssets refuses any other new
    // asset output. Its input has to be too, or a classical key signs for the schedule.
    bool fFound = false;
    for (const CTxIn& input : tx.vin) {
        const Coin& coin = inputs.AccessCoin(input.prevout);
        std::string strName;
        CAmount nAmount = 0;
        if (coin.IsSpent() || !coin.IsAsset() || !GetAssetInfoFromScript(coin.out.scriptPubKey, strName, nAmount) ||
            strName != strRoot + OWNER_TAG)
            continue;
        uint256 program;
        int nVersion = 0;
        if (!GetPQAssetProgramVersion(coin.out.scriptPubKey, program, nVersion) || coin.out.scriptPubKey[0] != OP_1 ||
            nVersion < 2 || coin.nHeight < static_cast<uint32_t>(pqAssetActivationHeight)) {
            strError = "bad-txns-mineable-owner-not-protected";
            return false;
        }
        fFound = true;
    }
    if (!fFound) {
        strError = "bad-txns-mineable-owner-not-protected";
        return false;
    }
    return true;
}


//! Whether a coinbase asset output pays a root's fund: held by exactly its P2AH.
static bool IsFundClaimOutput(const std::string& rootAsset, const CTxOut& out)
{
    uint256 program;
    int nVersion = 0;
    return GetPQAssetProgramVersion(out.scriptPubKey, program, nVersion) && out.scriptPubKey[0] == OP_1 &&
           nVersion == 4 && program == GetMineableFundProgram(rootAsset);
}

bool RegisterMineableScheduleFromTx(const CTransaction& tx, int nHeight, const uint256& blockHash,
                                    CMineableAssetsView& db, CAssetsCache* assetsCache)
{
    CIssueMineable issue;
    std::string address;
    if (!IssueMineableFromTransaction(tx, issue, address))
        return false;

    CMineableSchedule schedule;
    schedule.strRootAsset = issue.strRootAsset;
    schedule.strMineableAsset = issue.strMineableAsset;
    schedule.nTotalQty = issue.nTotalQty;
    schedule.nPerBlock = issue.nPerBlock;
    schedule.nNthBlock = issue.nNthBlock;
    schedule.nFundAmt = issue.nFundAmt;
    schedule.nUnits = issue.nUnits;
    schedule.nHasIPFS = issue.nHasIPFS;
    schedule.strIPFSHash = issue.strIPFSHash;
    schedule.nResumeHeight = nHeight;
    schedule.nMaturedPeriods = 0;
    schedule.nClaimedPeriods = 0;
    schedule.nTotalMinted = 0;
    schedule.issuanceTxid = tx.GetHash();
    schedule.fActive = true;
    schedule.fAllowExtension = issue.fAllowExtension;
    schedule.nMaxTotalQty = issue.nMaxTotalQty > 0 ? issue.nMaxTotalQty : issue.nTotalQty;

    if (!assetsCache)
        return false;

    CMineableSchedule existing;
    if (db.ReadSchedule(issue.strMineableAsset, existing))
        return error("%s: mineable schedule %s already exists", __func__, issue.strMineableAsset);

    CNewAsset asset(issue.strMineableAsset, 0, issue.nUnits, 0, issue.nHasIPFS, issue.strIPFSHash);
    if (!assetsCache->CheckIfAssetExists(issue.strMineableAsset)) {
        if (!assetsCache->AddNewAsset(asset, address, nHeight, blockHash))
            return error("%s: failed to register mineable asset metadata", __func__);
    }

    return db.WriteSchedule(schedule);
}

bool ExtendMineableScheduleFromTx(const CTransaction& tx, int nHeight, CMineableAssetsView& db)
{
    CReissueMineableSchedule reissue;
    std::string address;
    if (!ReissueMineableFromTransaction(tx, reissue, address))
        return false;

    CMineableSchedule schedule;
    if (!db.ReadSchedule(reissue.strMineableAsset, schedule) || !schedule.fActive)
        return false;

    std::string strError;
    if (!ContextualCheckReissueMineableSchedule(nullptr, db, reissue, address, strError))
        return false;

    if (!ApplyScheduleExtension(schedule, reissue.nAddQty, nHeight, strError))
        return false;

    return db.WriteSchedule(schedule);
}

static bool DeserializeIssueMineableFromScript(const CScript& script, CIssueMineable& issue, std::string& address)
{
    int nType = 0;
    bool fIsOwner = false;
    int nStartingIndex = 0;
    if (!script.IsAssetScript(nType, fIsOwner, nStartingIndex) || nType != TX_ISSUE_MINEABLE)
        return false;

    std::vector<unsigned char> vchAsset;
    vchAsset.insert(vchAsset.end(), script.begin() + nStartingIndex, script.end());
    CDataStream ssAsset(vchAsset, SER_NETWORK, PROTOCOL_VERSION);
    try {
        ssAsset >> issue;
    } catch (const std::exception&) {
        return false;
    }

    txnouttype type;
    std::vector<CTxDestination> vDest;
    int nRequired = 0;
    if (!ExtractDestinations(script, type, vDest, nRequired) || vDest.empty())
        return false;
    address = EncodeDestination(vDest[0]);
    return true;
}

bool IssueMineableFromScript(const CScript& script, CIssueMineable& issue, std::string& address)
{
    return DeserializeIssueMineableFromScript(script, issue, address);
}

bool IssueMineableFromTransaction(const CTransaction& tx, CIssueMineable& issue, std::string& address)
{
    for (const auto& out : tx.vout) {
        if (IsScriptIssueMineableAsset(out.scriptPubKey))
            return IssueMineableFromScript(out.scriptPubKey, issue, address);
    }
    return false;
}

static bool DeserializeReissueMineableFromScript(const CScript& script, CReissueMineableSchedule& reissue, std::string& address)
{
    int nType = 0;
    bool fIsOwner = false;
    int nStartingIndex = 0;
    if (!script.IsAssetScript(nType, fIsOwner, nStartingIndex) || nType != TX_REISSUE_MINEABLE)
        return false;

    std::vector<unsigned char> vchAsset;
    vchAsset.insert(vchAsset.end(), script.begin() + nStartingIndex, script.end());
    CDataStream ssAsset(vchAsset, SER_NETWORK, PROTOCOL_VERSION);
    try {
        ssAsset >> reissue;
    } catch (const std::exception&) {
        return false;
    }

    txnouttype type;
    std::vector<CTxDestination> vDest;
    int nRequired = 0;
    if (!ExtractDestinations(script, type, vDest, nRequired) || vDest.empty())
        return false;
    address = EncodeDestination(vDest[0]);
    return true;
}

bool ReissueMineableFromScript(const CScript& script, CReissueMineableSchedule& reissue, std::string& address)
{
    return DeserializeReissueMineableFromScript(script, reissue, address);
}

bool ReissueMineableFromTransaction(const CTransaction& tx, CReissueMineableSchedule& reissue, std::string& address)
{
    for (const auto& out : tx.vout) {
        if (IsScriptReissueMineableAsset(out.scriptPubKey))
            return ReissueMineableFromScript(out.scriptPubKey, reissue, address);
    }
    return false;
}

bool IsMineableCoinbaseAssetOutput(const CTxOut& out, CAssetTransfer& transfer, std::string& address)
{
    // The caller checks the block-contextual deployment state.
    if (!TransferAssetFromScript(out.scriptPubKey, transfer, address))
        return false;
    return IsMineableAssetName(transfer.strName);
}

bool ProcessMineableMaturityAtHeight(int nHeight, CMineableAssetsView& db)
{
    // The caller checks the block-contextual deployment state.
    std::vector<CMineableSchedule> schedules;
    if (!db.ListSchedules(schedules))
        return false;

    for (auto& schedule : schedules) {
        const int nBefore = schedule.nMaturedPeriods;
        schedule.UpdateMaturity(nHeight);
        if (schedule.nMaturedPeriods == nBefore)
            continue;
        if (!db.WriteSchedule(schedule))
            return false;
    }
    return true;
}

bool GetMineableAccrualForAsset(const std::string& assetName, int nHeight,
                                CMineableAssetsView& db, CMineableAccrualInfo& info)
{
    CMineableSchedule schedule;
    if (!db.ReadSchedule(assetName, schedule) || !schedule.fActive)
        return false;

    schedule.UpdateMaturity(nHeight);
    info.funded_periods = schedule.GetTotalPeriods();
    info.max_periods = static_cast<int>(schedule.nMaxTotalQty / schedule.nPerBlock);
    info.on_hold = schedule.IsOnHold();
    info.fund_address = schedule.nFundAmt > 0 ? EncodeDestination(CAssetAuthID(GetMineableFundProgram(schedule.strRootAsset))) : "";
    info.matured_periods = schedule.nMaturedPeriods;
    info.claimed_periods = schedule.nClaimedPeriods;
    info.delta_periods = schedule.nMaturedPeriods - schedule.nClaimedPeriods;
    info.accrued_amount = schedule.GetAccruedAmount();
    info.accrued_fund = schedule.GetAccruedFundAmount();
    info.accrued_miner = schedule.GetAccruedMinerAmount();
    return true;
}

bool ValidateMineableCoinbaseClaims(const CTransaction& coinbase, int nHeight,
                                    CAssetsCache* assetCache, CMineableAssetsView& db,
                                    CValidationState& state)
{
    // The caller checks the block-contextual deployment state.
    if (!coinbase.IsCoinBase())
        return state.DoS(100, false, REJECT_INVALID, "bad-mineable-not-coinbase");

    struct Claim {
        bool fHasMiner = false;
        CAmount nMiner = 0;
        CAmount nFund = 0;
    };
    std::map<std::string, Claim> claims;

    for (const auto& out : coinbase.vout) {
        CAssetTransfer transfer;
        std::string address;
        if (!IsMineableCoinbaseAssetOutput(out, transfer, address))
            continue;

        CMineableSchedule schedule;
        if (!db.ReadSchedule(transfer.strName, schedule) || !schedule.fActive) {
            return state.DoS(100, false, REJECT_INVALID, "bad-mineable-unknown-schedule");
        }

        // Coinbases skip the amount checks of CheckTxAssets, so make them here. Without
        // them, negative or wrapping fund outputs can sum to the fund share while
        // creating any amount of the asset. A share of zero has no output at all.
        if (transfer.nAmount <= 0 || transfer.nAmount > MAX_MONEY)
            return state.DoS(100, false, REJECT_INVALID, "bad-mineable-claim-range");
        if (!CheckAmountWithUnits(transfer.nAmount, schedule.nUnits))
            return state.DoS(100, false, REJECT_INVALID, "bad-mineable-claim-units");

        Claim& claim = claims[transfer.strName];
        if (schedule.nFundAmt > 0 && IsFundClaimOutput(schedule.strRootAsset, out)) {
            if (transfer.nAmount > MAX_MONEY - claim.nFund)
                return state.DoS(100, false, REJECT_INVALID, "bad-mineable-claim-range");
            claim.nFund += transfer.nAmount;
        } else {
            if (claim.fHasMiner) {
                return state.DoS(100, false, REJECT_INVALID, "bad-mineable-duplicate-claim");
            }
            claim.fHasMiner = true;
            claim.nMiner = transfer.nAmount;
        }
    }

    for (const auto& entry : claims) {
        CMineableSchedule schedule;
        if (!db.ReadSchedule(entry.first, schedule))
            return state.DoS(100, false, REJECT_INVALID, "bad-mineable-unknown-schedule");
        schedule.UpdateMaturity(nHeight);

        if (schedule.GetAccruedAmount() <= 0) {
            return state.DoS(100, false, REJECT_INVALID, "bad-mineable-nothing-accrued");
        }
        if (entry.second.nMiner != schedule.GetAccruedMinerAmount()) {
            return state.DoS(100, false, REJECT_INVALID, "bad-mineable-claim-amount");
        }
        if (entry.second.nFund != schedule.GetAccruedFundAmount()) {
            return state.DoS(100, false, REJECT_INVALID, "bad-mineable-fund-amount");
        }
    }
    (void)assetCache;

    return true;
}

bool ApplyMineableCoinbaseClaims(const CTransaction& coinbase, int nHeight,
                                 CAssetsCache* assetCache, CMineableAssetsView& db)
{
    // The caller checks the block-contextual deployment state.
    std::set<std::string> claimed;

    for (const auto& out : coinbase.vout) {
        CAssetTransfer transfer;
        std::string address;
        if (!IsMineableCoinbaseAssetOutput(out, transfer, address))
            continue;
        if (claimed.count(transfer.strName))
            continue;

        CMineableSchedule schedule;
        if (!db.ReadSchedule(transfer.strName, schedule))
            return false;

        schedule.UpdateMaturity(nHeight);
        const CAmount accrued = schedule.GetAccruedAmount();
        if (accrued <= 0)
            continue;

        schedule.nClaimedPeriods = schedule.nMaturedPeriods;
        schedule.nTotalMinted += accrued;
        // A completed schedule with room under its maximum stays open for extensions.
        if (schedule.IsComplete() && !schedule.CanExtend())
            schedule.fActive = false;

        if (!db.WriteSchedule(schedule))
            return false;

        claimed.insert(transfer.strName);
        (void)assetCache;
    }

    return true;
}
