// Copyright (c) 2017-2020 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <utilstrencodings.h>
#include <hash.h>
#include <validation.h>
#include <boost/algorithm/string/classification.hpp>
#include <boost/algorithm/string/split.hpp>
#include <boost/algorithm/string/trim.hpp>
#include <chainparams.h>
#include <univalue/include/univalue.h>
#include <core_io.h>
#include <net.h>
#include <base58.h>
#include <consensus/validation.h>
#include <wallet/coincontrol.h>
#include <utilmoneystr.h>
#include <policy/policy.h>
#include "assets/rewards.h"
#include "assetsnapshotdb.h"
#include "wallet/wallet.h"
#include "txdb.h"
#include "assets/assets.h"

std::map<uint256, CRewardSnapshot> mapRewardSnapshots;
#ifdef ENABLE_WALLET
std::map<uint256, CRewardWalletBinding> mapRewardWalletBindings;
#endif

uint256 CRewardSnapshot::GetHash() const
{
    return SerializeHash(*this, SER_GETHASH);
}

#ifdef ENABLE_WALLET
bool AddDistributeRewardSnapshot(CWallet* p_wallet, CRewardSnapshot& p_rewardSnapshot)
{
    AssertLockHeld(cs_main);
    if (!p_wallet || !pDistributeSnapshotDb || !pAssetSnapshotDb ||
        p_rewardSnapshot.nHeight > static_cast<uint32_t>(chainActive.Height()) ||
        !chainActive[p_rewardSnapshot.nHeight])
        return false;
    auto hash = p_rewardSnapshot.GetHash();
    if (pDistributeSnapshotDb->ContainsDistributeSnapshotRequest(hash)) {
        return false;
    }

    CAssetSnapshotDBEntry snapshotEntry;
    if (!pAssetSnapshotDb->RetrieveOwnershipSnapshot(p_rewardSnapshot.strOwnershipAsset,
                                                     p_rewardSnapshot.nHeight, snapshotEntry))
        return false;

    CPubKey walletKey;
    if (!p_wallet->GetKeyFromPool(walletKey) || !walletKey.IsValid())
        return false;

    CRewardWalletBinding binding;
    binding.walletName = p_wallet->GetName();
    binding.walletKeyId = walletKey.GetID();
    binding.genesisHash = GetParams().GenesisBlock().GetHash();
    binding.snapshotBlockHash = chainActive[p_rewardSnapshot.nHeight]->GetBlockHash();
    binding.snapshotContentHash = SerializeHash(snapshotEntry, SER_GETHASH);
    if (binding.walletName.empty() || !p_wallet->HaveKey(binding.walletKeyId) ||
        !pDistributeSnapshotDb->AddDistributeSnapshot(hash, p_rewardSnapshot, binding))
        return false;

    mapRewardWalletBindings[hash] = binding;
    mapRewardSnapshots[hash] = p_rewardSnapshot;
    return true;
}
#endif

bool ParseRewardExceptions(const std::string& p_strExceptions, std::set<std::string>& p_holderIDs, std::string& p_strError)
{
    p_holderIDs.clear();

    std::vector<std::string> entries;
    boost::split(entries, p_strExceptions, boost::is_any_of(ADDRESS_COMMA_DELIMITER));
    for (std::string& entry : entries) {
        boost::trim(entry);
        if (entry.empty())
            continue;

        // Snapshots list holders by 20-byte ID. Users know a holder by its descriptor,
        // its PQ address or its P2AH address as well, so accept those.
        CKeyID holderID;
        uint256 holderProgram;
        if (DecodeProtectedAssetDestination(entry, holderID, holderProgram) ||
            DecodePQAssetDestination(entry, holderID, holderProgram)) {
            p_holderIDs.insert(EncodeDestination(holderID));
            continue;
        }

        const CTxDestination dest = DecodeDestination(entry);
        if (const WitnessV2PQDestination* key = boost::get<WitnessV2PQDestination>(&dest)) {
            holderProgram = key->witnessProgram;
        } else if (const WitnessV3PQScriptDestination* script = boost::get<WitnessV3PQScriptDestination>(&dest)) {
            holderProgram = script->scriptHash;
        } else if (const CAssetAuthID* auth = boost::get<CAssetAuthID>(&dest)) {
            holderProgram = *auth;
        } else if (IsValidDestination(dest)) {
            p_holderIDs.insert(EncodeDestination(dest));
            continue;
        } else {
            p_strError = strprintf("Invalid exception address: %s", entry);
            return false;
        }
        p_holderIDs.insert(EncodeDestination(CKeyID(Hash160(holderProgram.begin(), holderProgram.end()))));
    }
    return true;
}

bool GenerateDistributionList(const CRewardSnapshot& p_rewardSnapshot, std::vector<OwnerAndAmount>& vecDistributionList)
{
    vecDistributionList.clear();

    if (passets == nullptr) {
        LogPrint(BCLog::REWARDS, "%s: Invalid assets cache!\n", __func__);
        return false;
    }
    if (pSnapshotRequestDb == nullptr) {
        LogPrint(BCLog::REWARDS, "%s: Invalid Snapshot Request cache!\n", __func__);
        return false;
    }
    if (pAssetSnapshotDb == nullptr) {
        LogPrint(BCLog::REWARDS, "%s: Invalid asset snapshot cache!\n", __func__);
        return false;
    }

    //  Get details on the specified source asset
    CNewAsset distributionAsset;
    UNUSED_VAR bool srcIsIndivisible = false;
    CAmount srcUnitDivisor = COIN;  //  Default to divisor for RVN
    const int8_t COIN_DIGITS_PAST_DECIMAL = 8;

    //  This value is in indivisible units of the source asset
    CAmount modifiedPaymentInAssetUnits = p_rewardSnapshot.nDistributionAmount;

    if (p_rewardSnapshot.strDistributionAsset != "RVN") {
        if (!passets->GetAssetMetaDataIfExists(p_rewardSnapshot.strDistributionAsset, distributionAsset)) {
            LogPrint(BCLog::REWARDS, "%s: Failed to retrieve asset details for '%s'\n", __func__, p_rewardSnapshot.strDistributionAsset.c_str());
            return false;
        }

        //  If the token is indivisible, signal this to later code with a zero divisor
        if (distributionAsset.units == 0) {
            srcIsIndivisible = true;
        }

        srcUnitDivisor = static_cast<CAmount>(pow(10, distributionAsset.units));

        CAmount srcDivisor = pow(10, COIN_DIGITS_PAST_DECIMAL - distributionAsset.units);
        modifiedPaymentInAssetUnits /= srcDivisor;

        LogPrint(BCLog::REWARDS, "%s: Distribution asset '%s' has units %d and divisor %d\n", __func__,
                 p_rewardSnapshot.strDistributionAsset.c_str(), distributionAsset.units, srcUnitDivisor);
    }
    else {
        LogPrint(BCLog::REWARDS, "%s: Distribution is RVN with divisor %d\n", __func__, srcUnitDivisor);
    }

    LogPrint(BCLog::REWARDS, "%s: Scaled payment amount in %s is %d\n", __func__,
             p_rewardSnapshot.strDistributionAsset.c_str(), modifiedPaymentInAssetUnits);

    //  Get details on the ownership asset
    CNewAsset ownershipAsset;
    CAmount tgtUnitDivisor = 0;
    if (!passets->GetAssetMetaDataIfExists(p_rewardSnapshot.strOwnershipAsset, ownershipAsset)) {
        LogPrint(BCLog::REWARDS, "%s: Failed to retrieve asset details for '%s'\n", __func__, p_rewardSnapshot.strOwnershipAsset.c_str());
        return false;
    }

    //  Save the ownership asset's divisor
    tgtUnitDivisor = static_cast<CAmount>(pow(10, COIN_DIGITS_PAST_DECIMAL - ownershipAsset.units));

    LogPrint(BCLog::REWARDS, "%s: Ownership asset '%s' has units %d and divisor %d\n", __func__,
             p_rewardSnapshot.strOwnershipAsset.c_str(), ownershipAsset.units, tgtUnitDivisor);

    //  Remove exception addresses & amounts from the list
    std::set<std::string> exceptionAddressSet;
    std::string strExceptionError;
    if (!ParseRewardExceptions(p_rewardSnapshot.strExceptionAddresses, exceptionAddressSet, strExceptionError)) {
        // Paying could reach a holder that was meant to be excluded
        LogPrint(BCLog::REWARDS, "%s: %s\n", __func__, strExceptionError);
        return false;
    }

    std::set<OwnerAndAmount> nonExceptionOwnerships;
    CAmount totalAmtOwned = 0;

    CAssetSnapshotDBEntry snapshotEntry;
    if (!pAssetSnapshotDb->RetrieveOwnershipSnapshot(p_rewardSnapshot.strOwnershipAsset, p_rewardSnapshot.nHeight, snapshotEntry)) {
        LogPrint(BCLog::REWARDS, "%s: Failed to retrieve ownership snapshot list!\n", __func__);
        return false;
    }

    for (auto const & currPair : snapshotEntry.ownersAndAmounts) {
        //  Ignore exception and burn addresses
        if (
                exceptionAddressSet.find(currPair.first) == exceptionAddressSet.end()
                && !GetParams().IsBurnAddress(currPair.first)
                ) {
            //  Address is valid so add it to the payment list
            nonExceptionOwnerships.insert(OwnerAndAmount(currPair.first, currPair.second));
            totalAmtOwned += currPair.second;
        }
    }

    //  Make sure we have some addresses to pay to
    if (nonExceptionOwnerships.size() == 0) {
        LogPrint(BCLog::REWARDS, "%s: Ownership of '%s' includes only exception/burn addresses.\n", __func__,
                 p_rewardSnapshot.strOwnershipAsset.c_str());
        return true;
    }

    LogPrint(BCLog::REWARDS, "%s: Total amount owned %d\n", __func__,
             totalAmtOwned);

    LogPrint(BCLog::REWARDS, "%s: Total payout amount %d\n", __func__,
             modifiedPaymentInAssetUnits);

    CAmount totalSentAsRewards = 0;
    //  Loop through asset owners
    for (auto & ownership : nonExceptionOwnerships) {
        // Get percentage of total ownership
        long double percent = (long double)ownership.amount / (long double)totalAmtOwned;
        // Caculate the reward with potentional unit inaccurancies e.g with units 4, 90054100 satoshis = 0.90054100
        CAmount rewardAmt = percent * modifiedPaymentInAssetUnits * static_cast<CAmount>(pow(10, COIN_DIGITS_PAST_DECIMAL - distributionAsset.units));
        // Remove all none accurate units e.g with units 4 90054100 => 9005
        rewardAmt /= static_cast<CAmount>(pow(10, COIN_DIGITS_PAST_DECIMAL - distributionAsset.units));
        // Replace all none accurate units back with zeros e.g with units 4 9005 => 90050000 satoshis = 0.90050000
        rewardAmt *= static_cast<CAmount>(pow(10, COIN_DIGITS_PAST_DECIMAL - distributionAsset.units));

        totalSentAsRewards += rewardAmt;

        LogPrint(BCLog::REWARDS, "%s: Found ownership address for '%s': '%s' owns %d => reward %d\n", __func__,
                 p_rewardSnapshot.strOwnershipAsset.c_str(), ownership.address.c_str(),
                 ownership.amount, rewardAmt);

        //  Save it into our list if the reward payment is above zero
        if (rewardAmt > 0)
            vecDistributionList.push_back(OwnerAndAmount(ownership.address, rewardAmt));
    }

    CAmount change = totalAmtOwned - totalSentAsRewards;
    if (change > 0) {
        LogPrint(BCLog::REWARDS, "%s: Found change amount of %u\n", __func__, change);
    }

    return true;
}

#ifdef ENABLE_WALLET

enum class RewardShare { PAY, DUST, WITHHELD };

/**
 * Where one share goes. The form comes from the coins the holder had at the
 * snapshot (see CAssetSnapshotDBEntry::holderForms), so it doesn't matter what
 * the holder has done since. A holder ID is the P2PKH encoding of a hash nobody
 * has a key to, so a holder without a proven form is never paid at that encoding.
 *
 * A share is decided on its own and stays at its place in the list, so the
 * contents of a batch can't move when the dust limit or the wallet's funds change.
 */
static RewardShare GetRewardShare(const CRewardSnapshot& p_rewardSnapshot, const CAssetSnapshotDBEntry& p_snapshotEntry,
                                  const OwnerAndAmount& p_share, CScript& p_script, std::string& p_strDestination)
{
    CTxDestination dest = DecodeDestination(p_share.address);
    p_strDestination = p_share.address;

    auto form = p_snapshotEntry.holderForms.find(p_share.address);
    if (form != p_snapshotEntry.holderForms.end()) {
        const CSnapshotHolderForm& holder = form->second;
        if (holder.nVersion == 3)
            dest = WitnessV3PQScriptDestination(holder.program);
        else if (holder.nVersion == 4)
            dest = CAssetAuthID(holder.program);
        else if (holder.nVersion == 2)
            dest = WitnessV2PQDestination(holder.program);
        else
            return RewardShare::WITHHELD;
        p_strDestination = EncodeProtectedAssetDestination(holder.nVersion, holder.program);
    }

    p_script = GetScriptForDestination(dest);
    if (p_rewardSnapshot.strDistributionAsset == "RVN" && IsDust(CTxOut(p_share.amount, p_script), ::dustRelayFee))
        return RewardShare::DUST;
    return RewardShare::PAY;
}

static void SetRewardStatus(const uint256& hash, int nStatus)
{
    auto reward = mapRewardSnapshots.find(hash);
    if (reward == mapRewardSnapshots.end() || reward->second.nStatus == nStatus)
        return;
    reward->second.nStatus = nStatus;
    pDistributeSnapshotDb->OverrideDistributeSnapshot(hash, reward->second);
}

/**
 * CheckRewardDistributions runs while a block is connecting: the mempool has
 * already dropped its transactions and the wallet hears of the block later, so
 * the wallet alone can't tell that a transaction just confirmed. Its unspent
 * outputs can. If every output is already spent, as it may be in the same block,
 * the wallet answers when the next block connects.
 */
static bool IsRewardTransactionConfirmed(const CWalletTx* p_walletTx, const uint256& txid)
{
    if (p_walletTx && p_walletTx->GetDepthInMainChain() > 0)
        return true;

    // A batch has its payments, plus the RVN and asset change
    const uint32_t nOutputs = p_walletTx ? p_walletTx->tx->vout.size() : MAX_PAYMENTS_PER_TRANSACTION + 2;
    for (uint32_t n = 0; n < nOutputs; n++) {
        if (pcoinsTip->HaveCoin(COutPoint(txid, n)))
            return true;
    }
    return false;
}

bool GetRewardSkippedShares(const CRewardSnapshot& p_rewardSnapshot, std::vector<OwnerAndAmount>& p_dust, std::vector<OwnerAndAmount>& p_withheld)
{
    AssertLockHeld(cs_main);
    CAssetSnapshotDBEntry snapshotEntry;
    std::vector<OwnerAndAmount> shares;
    if (!pAssetSnapshotDb->RetrieveOwnershipSnapshot(p_rewardSnapshot.strOwnershipAsset, p_rewardSnapshot.nHeight, snapshotEntry) ||
        !GenerateDistributionList(p_rewardSnapshot, shares))
        return false;

    for (const OwnerAndAmount& share : shares) {
        CScript script;
        std::string strDestination;
        const RewardShare result = GetRewardShare(p_rewardSnapshot, snapshotEntry, share, script, strDestination);
        if (result == RewardShare::DUST)
            p_dust.push_back(share);
        else if (result == RewardShare::WITHHELD)
            p_withheld.push_back(share);
    }
    return true;
}

void DistributeRewardSnapshot(CWallet * p_wallet, const CRewardSnapshot& p_rewardSnapshot)
{
    if (p_wallet->IsLocked()) {
        LogPrint(BCLog::REWARDS, "Skipping distribution: Wallet is locked!\n");
        return;
    }

    if (IsInitialBlockDownload()) {
        LogPrint(BCLog::REWARDS, "Skipping distribution: Syncing Chain!\n");
        return;
    }

    //  Retrieve the asset snapshot entry for the target asset at the specified height
    CAssetSnapshotDBEntry snapshotEntry;

    if (!pAssetSnapshotDb->RetrieveOwnershipSnapshot(p_rewardSnapshot.strOwnershipAsset, p_rewardSnapshot.nHeight, snapshotEntry)) {
        LogPrint(BCLog::REWARDS, "Failed to retrieve ownership snapshot!\n");
        return;
    }

    const uint256 rewardHash = p_rewardSnapshot.GetHash();

    //  Generate payment transactions and store in the payments DB
    std::vector<OwnerAndAmount> paymentDetails;
    if (!GenerateDistributionList(p_rewardSnapshot, paymentDetails)) {
        LogPrint(BCLog::REWARDS, "Failed to generate payment details!\n");
        SetRewardStatus(rewardHash, CRewardSnapshot::REWARD_ERROR);
        return;
    }

    size_t nNumberOfTransactions = CountRewardBatches(paymentDetails.size());
    bool fAnyPayment = false;
    bool fAllConfirmed = true;
    for (size_t i = 0; i < nNumberOfTransactions; i++) {
        uint256 txid;
        if (pDistributeSnapshotDb->GetDistributeTransaction(rewardHash, i, txid)) {
            fAnyPayment = true;
            const CWalletTx* walletTx = p_wallet->GetWalletTx(txid);
            if (IsRewardTransactionConfirmed(walletTx, txid)) {
                LogPrint(BCLog::REWARDS, "Tx is in a block %s!\n", txid.GetHex());
                continue;
            }
            // A batch with a recorded transaction is never built again, so whichever
            // of these it is, later blocks look at it again and nothing pays twice.
            if (!walletTx) {
                LogPrint(BCLog::REWARDS, "Reward batch %d has durable intent %s but no wallet transaction; refusing automatic retry\n",
                         i, txid.GetHex());
                SetRewardStatus(rewardHash, CRewardSnapshot::STUCK_TX);
                return;
            }
            int depth = walletTx->GetDepthInMainChain();
            if (depth < 0) {
                LogPrint(BCLog::REWARDS, "Failed distribution: Tx conflict with another tx: %s: number of block back %d!\n", txid.GetHex(), depth);
                SetRewardStatus(rewardHash, CRewardSnapshot::STUCK_TX);
                return;
            }
            if (!walletTx->InMempool()) {
                LogPrint(BCLog::REWARDS, "Reward transaction %s is unconfirmed and absent from the mempool; refusing automatic retry\n", txid.GetHex());
                SetRewardStatus(rewardHash, CRewardSnapshot::STUCK_TX);
                return;
            }
            LogPrint(BCLog::REWARDS, "Reward transaction remains in the mempool: %s\n", txid.GetHex());
            // A batch waiting for funds keeps saying so while the one before it confirms
            const int nStatus = mapRewardSnapshots[rewardHash].nStatus;
            if (nStatus == CRewardSnapshot::STUCK_TX || nStatus == CRewardSnapshot::COMPLETE)
                SetRewardStatus(rewardHash, CRewardSnapshot::PROCESSING);
            return;
        } else if (pDistributeSnapshotDb->ContainsDistributeTransaction(rewardHash, i)) {
            LogPrint(BCLog::REWARDS, "Reward batch %d has an unreadable durable intent; refusing automatic retry\n", i);
            SetRewardStatus(rewardHash, CRewardSnapshot::STUCK_TX);
            return;
        } else {
            LogPrint(BCLog::REWARDS, "Didn't find transaction in database creating new transaction: %s %s %d %d\n", p_rewardSnapshot.strOwnershipAsset, p_rewardSnapshot.strDistributionAsset, p_rewardSnapshot.nDistributionAmount, i);
            // Create a new transaction and database it
            int start = i * MAX_PAYMENTS_PER_TRANSACTION;

            bool fBatchHasPayment = false;
            for (int n = start; n < (int)paymentDetails.size() && n < start + MAX_PAYMENTS_PER_TRANSACTION && !fBatchHasPayment; n++) {
                CScript script;
                std::string strDestination;
                fBatchHasPayment = GetRewardShare(p_rewardSnapshot, snapshotEntry, paymentDetails[n], script, strDestination) == RewardShare::PAY;
            }
            if (!fBatchHasPayment)
                continue;

            uint256 retTxid;
            std::string change = "";
            if (!BuildTransaction(p_wallet, p_rewardSnapshot, snapshotEntry, paymentDetails, start, i, change, retTxid)) {
                LogPrint(BCLog::REWARDS, "Failed to build Tx: distribute: %s, amount: %d\n", p_rewardSnapshot.strDistributionAsset, p_rewardSnapshot.nDistributionAmount);
                return;
            }
            fAnyPayment = true;
            fAllConfirmed = false;
        }
    }

    if (!fAnyPayment)
        SetRewardStatus(rewardHash, CRewardSnapshot::NO_RECIPIENTS);
    else if (fAllConfirmed)
        SetRewardStatus(rewardHash, CRewardSnapshot::COMPLETE);
    else
        SetRewardStatus(rewardHash, CRewardSnapshot::PROCESSING);
}

bool BuildTransaction(
        CWallet * const p_walletPtr, const CRewardSnapshot& p_rewardSnapshot,
        const CAssetSnapshotDBEntry& p_snapshotEntry,
        const std::vector<OwnerAndAmount> & p_pendingPayments,const int& start,
        const int& batchNumber,
        std::string& change_address, uint256& retTxid)
{
    int expectedCount = 0;
    int actualCount = 0;
    CValidationState state;

    int stop = start + MAX_PAYMENTS_PER_TRANSACTION;
    CRewardSnapshot copyRewardSnapshot = p_rewardSnapshot;
    auto rewardSnapshotHash = p_rewardSnapshot.GetHash();

    LogPrint(BCLog::REWARDS, "Generating transactions for payments...\n");

    //  Transfer the specified amount of the asset from the source to the target
    CCoinControl ctrl;
    ctrl.destChange = DecodeDestination(change_address);
    ctrl.assetDestChange = DecodeDestination(change_address);
    std::shared_ptr<CWalletTx> txnPtr = std::make_shared<CWalletTx>();
    std::shared_ptr<CReserveKey> reserveKeyPtr = std::make_shared<CReserveKey>(p_walletPtr);
    std::shared_ptr<UniValue> batchResult = std::make_shared<UniValue>(UniValue::VOBJ);
    CAmount nFeeRequired = 0;
    CAmount totalPaymentAmt = 0;

    // Store the batch identity before any wallet side effect. A crash after
    // this write can stop a retry, but cannot silently pay the batch twice.
    const auto commitRewardTransaction = [&]() {
        const uint256 txid = txnPtr->GetHash();
        if (!pDistributeSnapshotDb->AddDistributeTransaction(rewardSnapshotHash, batchNumber, txid)) {
            LogPrint(BCLog::REWARDS, "Failed to persist reward batch intent before transaction commit\n");
            return false;
        }

        if (p_walletPtr->CommitTransaction(*txnPtr.get(), *reserveKeyPtr.get(), g_connman.get(), state))
            return true;

        // Wallet abandonment and the rewards database are separate stores.
        // A failed wallet database write can revive this transaction after a
        // crash, so never remove its durable intent for an automatic retry.
        mapRewardSnapshots[rewardSnapshotHash].nStatus = CRewardSnapshot::STUCK_TX;
        pDistributeSnapshotDb->OverrideDistributeSnapshot(rewardSnapshotHash,
                                                           mapRewardSnapshots.at(rewardSnapshotHash));
        LogPrint(BCLog::REWARDS, "Reward commit failed for %s: %s; automatic retry blocked\n",
                 txid.GetHex(), state.GetRejectReason());
        return false;
    };


    //  Handle payouts using RVN differently from those using an asset
    if (p_rewardSnapshot.strDistributionAsset == "RVN") {
        // Check amount
        // Bound PQ anchors are in the balance but can't fund a payout.
        CAmount curBalance = p_walletPtr->GetAvailableBalance();

        if (p_walletPtr->GetBroadcastTransactions() && !g_connman) {
            mapRewardSnapshots[rewardSnapshotHash].nStatus = CRewardSnapshot::NETWORK_ERROR;
            pDistributeSnapshotDb->OverrideDistributeSnapshot(rewardSnapshotHash, mapRewardSnapshots.at(rewardSnapshotHash));
            LogPrint(BCLog::REWARDS, "Error: Peer-to-peer functionality missing or disabled\n");
            return false;
        }

        std::vector<CRecipient> vDestinations;

        //  This should (due to external logic) only include pending payments
        for (int i = start; i < (int)p_pendingPayments.size() && i < stop; i++) {
            // Paid at the form the holder had at the snapshot, or skipped
            CScript scriptPubKey;
            std::string strDestination;
            if (GetRewardShare(p_rewardSnapshot, p_snapshotEntry, p_pendingPayments[i], scriptPubKey, strDestination) != RewardShare::PAY)
                continue;
            expectedCount++;

            CRecipient recipient = {scriptPubKey, p_pendingPayments[i].amount, false};
            vDestinations.emplace_back(recipient);

            totalPaymentAmt += p_pendingPayments[i].amount;
            actualCount++;
        }

        //  Verify funds
        if (totalPaymentAmt > curBalance) {
            mapRewardSnapshots[rewardSnapshotHash].nStatus = CRewardSnapshot::LOW_FUNDS;
            pDistributeSnapshotDb->OverrideDistributeSnapshot(rewardSnapshotHash, mapRewardSnapshots[rewardSnapshotHash]);
            LogPrint(BCLog::REWARDS, "Insufficient funds: total payment %lld > available balance %lld\n",
                     totalPaymentAmt, curBalance);
            return false;
        }

        // Create and send the transaction
        std::string strError;
        int nChangePosRet = -1;

        if (!p_walletPtr->CreateTransaction(vDestinations, *txnPtr.get(), *reserveKeyPtr.get(), nFeeRequired, nChangePosRet, strError, ctrl)) {
            if (totalPaymentAmt + nFeeRequired > curBalance) {
                mapRewardSnapshots[rewardSnapshotHash].nStatus = CRewardSnapshot::NOT_ENOUGH_FEE;
                pDistributeSnapshotDb->OverrideDistributeSnapshot(rewardSnapshotHash, mapRewardSnapshots.at(rewardSnapshotHash));
                strError = strprintf("Error: This transaction requires a transaction fee of at least %s",
                                     FormatMoney(nFeeRequired));
            } else {
                mapRewardSnapshots[rewardSnapshotHash].nStatus = CRewardSnapshot::FAILED_CREATE_TRANSACTION;
                pDistributeSnapshotDb->OverrideDistributeSnapshot(rewardSnapshotHash, mapRewardSnapshots.at(rewardSnapshotHash));
            }

            LogPrint(BCLog::REWARDS, "%s\n", strError.c_str());
            return false;
        }

        if (!commitRewardTransaction()) {
            return false;
        }
    }
    else {
        std::pair<int, std::string> error;
        std::vector< std::pair<CAssetTransfer, std::string> > vDestinations;
        CAmount nTotalAssetAmount = 0;

        // Get the total amount of distribution assets this wallet has
        CAmount totalAssetBalance = 0;
        GetMyAssetBalance(p_walletPtr, p_rewardSnapshot.strDistributionAsset, totalAssetBalance, 0);

        //  This should (due to external logic) only include pending payments
        for (int i = start; i < (int)p_pendingPayments.size() && i < stop; i++) {
            // A protected holder must receive assets at its descriptor
            CScript scriptPubKey;
            std::string strDestination;
            if (GetRewardShare(p_rewardSnapshot, p_snapshotEntry, p_pendingPayments[i], scriptPubKey, strDestination) != RewardShare::PAY)
                continue;
            expectedCount++;

            vDestinations.emplace_back(std::make_pair(
                    CAssetTransfer(p_rewardSnapshot.strDistributionAsset, p_pendingPayments[i].amount, DecodeAssetData(""), 0), strDestination));

            nTotalAssetAmount += p_pendingPayments[i].amount;
            actualCount++;
        }

        if (nTotalAssetAmount > totalAssetBalance) {
            mapRewardSnapshots[rewardSnapshotHash].nStatus = CRewardSnapshot::LOW_REWARDS;
            pDistributeSnapshotDb->OverrideDistributeSnapshot(rewardSnapshotHash, mapRewardSnapshots[rewardSnapshotHash]);
            LogPrint(BCLog::REWARDS, "Insufficient asset funds: total payment %lld > available balance %lld\n",
                     nTotalAssetAmount, totalAssetBalance);
            return false;
        }

        // Create the Transaction (this also verifies dest address)
        if (!CreateTransferAssetTransaction(p_walletPtr, ctrl, vDestinations, "", error, *txnPtr.get(), *reserveKeyPtr.get(), nFeeRequired)) {
            mapRewardSnapshots[rewardSnapshotHash].nStatus = CRewardSnapshot::FAILED_CREATE_TRANSACTION;
            pDistributeSnapshotDb->OverrideDistributeSnapshot(rewardSnapshotHash, mapRewardSnapshots.at(rewardSnapshotHash));
            LogPrint(BCLog::REWARDS, "Failed to create transfer asset transaction: %s\n", error.second.c_str());
            return false;
        }

        if (!commitRewardTransaction()) {
            return false;
        }
    }

    retTxid = txnPtr->GetHash();
    LogPrint(BCLog::REWARDS, "Transaction generation succeeded : %s\n", retTxid.GetHex());

    return true;
}

void CheckRewardDistributions()
{
    AssertLockHeld(cs_main);
    for (const auto& item : mapRewardSnapshots) {
        // Any other status can still change: a stuck transaction can confirm, and a
        // paid snapshot can be reorganized away.
        if (item.second.nStatus == CRewardSnapshot::INVALIDATED_SNAPSHOT)
            continue;
        const auto owner = mapRewardWalletBindings.find(item.first);
        if (owner == mapRewardWalletBindings.end()) {
            LogPrint(BCLog::REWARDS, "Skipping reward %s without a wallet binding\n",
                     item.first.GetHex());
            continue;
        }

        const CRewardWalletBinding& binding = owner->second;
        if (binding.nVersion != CRewardWalletBinding::CURRENT_VERSION ||
            binding.walletName.empty() || binding.walletKeyId.IsNull() ||
            binding.genesisHash != GetParams().GenesisBlock().GetHash() ||
            item.second.nHeight > static_cast<uint32_t>(chainActive.Height()) ||
            !chainActive[item.second.nHeight]) {
            LogPrint(BCLog::REWARDS, "Skipping reward %s with invalid wallet or chain binding\n",
                     item.first.GetHex());
            continue;
        }

        if (binding.snapshotBlockHash != chainActive[item.second.nHeight]->GetBlockHash()) {
            LogPrint(BCLog::REWARDS, "Reward %s snapshot block was replaced; automatic retry blocked\n",
                     item.first.GetHex());
            mapRewardSnapshots[item.first].nStatus = CRewardSnapshot::INVALIDATED_SNAPSHOT;
            pDistributeSnapshotDb->OverrideDistributeSnapshot(item.first, mapRewardSnapshots.at(item.first));
            continue;
        }

        CAssetSnapshotDBEntry snapshotEntry;
        if (!pAssetSnapshotDb ||
            !pAssetSnapshotDb->RetrieveOwnershipSnapshot(item.second.strOwnershipAsset,
                                                         item.second.nHeight, snapshotEntry)) {
            LogPrint(BCLog::REWARDS, "Skipping reward %s with changed ownership snapshot\n",
                     item.first.GetHex());
            continue;
        }
        if (binding.snapshotContentHash != SerializeHash(snapshotEntry, SER_GETHASH)) {
            LogPrint(BCLog::REWARDS, "Reward %s snapshot contents changed; automatic retry blocked\n",
                     item.first.GetHex());
            mapRewardSnapshots[item.first].nStatus = CRewardSnapshot::INVALIDATED_SNAPSHOT;
            pDistributeSnapshotDb->OverrideDistributeSnapshot(item.first, mapRewardSnapshots.at(item.first));
            continue;
        }

        CWallet* wallet = nullptr;
        int identityMatches = 0;
        for (const CWalletRef& loaded : vpwallets) {
            if (loaded && loaded->HaveKey(binding.walletKeyId)) {
                ++identityMatches;
                if (loaded->GetName() == binding.walletName)
                    wallet = loaded;
            }
        }
        if (!wallet || identityMatches != 1) {
            LogPrint(BCLog::REWARDS, "Skipping reward %s without a unique loaded wallet\n",
                     item.first.GetHex());
            continue;
        }
        DistributeRewardSnapshot(wallet, item.second);
    }
}

#endif //ENABLE_WALLET
