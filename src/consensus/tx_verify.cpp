// Copyright (c) 2017-2017 The Bitcoin Core developers
// Copyright (c) 2017-2021 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <assets/assets.h>
#include <assets/mineable.h>
#include <assets/mineabledb.h>
#include <script/standard.h>
#include <util.h>
#include <validation.h>
#include "tx_verify.h"
#include "chainparams.h"

#include "consensus.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "validation.h"
#include <algorithm>
#include <cmath>
#include <wallet/wallet.h>
#include <base58.h>
#include <tinyformat.h>

// TODO remove the following dependencies
#include "chain.h"
#include "coins.h"
#include "utilmoneystr.h"

bool IsFinalTx(const CTransaction &tx, int nBlockHeight, int64_t nBlockTime)
{
    if (tx.nLockTime == 0)
        return true;
    if ((int64_t)tx.nLockTime < ((int64_t)tx.nLockTime < LOCKTIME_THRESHOLD ? (int64_t)nBlockHeight : nBlockTime))
        return true;
    for (const auto& txin : tx.vin) {
        if (!(txin.nSequence == CTxIn::SEQUENCE_FINAL))
            return false;
    }
    return true;
}

std::pair<int, int64_t> CalculateSequenceLocks(const CTransaction &tx, int flags, std::vector<int>* prevHeights, const CBlockIndex& block)
{
    assert(prevHeights->size() == tx.vin.size());

    // Will be set to the equivalent height- and time-based nLockTime
    // values that would be necessary to satisfy all relative lock-
    // time constraints given our view of block chain history.
    // The semantics of nLockTime are the last invalid height/time, so
    // use -1 to have the effect of any height or time being valid.
    int nMinHeight = -1;
    int64_t nMinTime = -1;

    // tx.nVersion is signed integer so requires cast to unsigned otherwise
    // we would be doing a signed comparison and half the range of nVersion
    // wouldn't support BIP 68.
    bool fEnforceBIP68 = static_cast<uint32_t>(tx.nVersion) >= 2
                      && flags & LOCKTIME_VERIFY_SEQUENCE;

    // Do not enforce sequence numbers as a relative lock time
    // unless we have been instructed to
    if (!fEnforceBIP68) {
        return std::make_pair(nMinHeight, nMinTime);
    }

    for (size_t txinIndex = 0; txinIndex < tx.vin.size(); txinIndex++) {
        const CTxIn& txin = tx.vin[txinIndex];

        // Sequence numbers with the most significant bit set are not
        // treated as relative lock-times, nor are they given any
        // consensus-enforced meaning at this point.
        if (txin.nSequence & CTxIn::SEQUENCE_LOCKTIME_DISABLE_FLAG) {
            // The height of this input is not relevant for sequence locks
            (*prevHeights)[txinIndex] = 0;
            continue;
        }

        int nCoinHeight = (*prevHeights)[txinIndex];

        if (txin.nSequence & CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG) {
            int64_t nCoinTime = block.GetAncestor(std::max(nCoinHeight-1, 0))->GetMedianTimePast();
            // NOTE: Subtract 1 to maintain nLockTime semantics
            // BIP 68 relative lock times have the semantics of calculating
            // the first block or time at which the transaction would be
            // valid. When calculating the effective block time or height
            // for the entire transaction, we switch to using the
            // semantics of nLockTime which is the last invalid block
            // time or height.  Thus we subtract 1 from the calculated
            // time or height.

            // Time-based relative lock-times are measured from the
            // smallest allowed timestamp of the block containing the
            // txout being spent, which is the median time past of the
            // block prior.
            nMinTime = std::max(nMinTime, nCoinTime + (int64_t)((txin.nSequence & CTxIn::SEQUENCE_LOCKTIME_MASK) << CTxIn::SEQUENCE_LOCKTIME_GRANULARITY) - 1);
        } else {
            nMinHeight = std::max(nMinHeight, nCoinHeight + (int)(txin.nSequence & CTxIn::SEQUENCE_LOCKTIME_MASK) - 1);
        }
    }

    return std::make_pair(nMinHeight, nMinTime);
}

bool EvaluateSequenceLocks(const CBlockIndex& block, std::pair<int, int64_t> lockPair)
{
    assert(block.pprev);
    int64_t nBlockTime = block.pprev->GetMedianTimePast();
    if (lockPair.first >= block.nHeight || lockPair.second >= nBlockTime)
        return false;

    return true;
}

bool SequenceLocks(const CTransaction &tx, int flags, std::vector<int>* prevHeights, const CBlockIndex& block)
{
    return EvaluateSequenceLocks(block, CalculateSequenceLocks(tx, flags, prevHeights, block));
}

unsigned int GetLegacySigOpCount(const CTransaction& tx)
{
    unsigned int nSigOps = 0;
    for (const auto& txin : tx.vin)
    {
        nSigOps += txin.scriptSig.GetSigOpCount(false);
    }
    for (const auto& txout : tx.vout)
    {
        nSigOps += txout.scriptPubKey.GetSigOpCount(false);
    }
    return nSigOps;
}

unsigned int GetP2SHSigOpCount(const CTransaction& tx, const CCoinsViewCache& inputs)
{
    if (tx.IsCoinBase())
        return 0;

    unsigned int nSigOps = 0;
    for (unsigned int i = 0; i < tx.vin.size(); i++)
    {
        const Coin& coin = inputs.AccessCoin(tx.vin[i].prevout);
        assert(!coin.IsSpent());
        const CTxOut &prevout = coin.out;
        if (prevout.scriptPubKey.IsPayToScriptHash())
            nSigOps += prevout.scriptPubKey.GetSigOpCount(tx.vin[i].scriptSig);
    }
    return nSigOps;
}

int64_t GetTransactionSigOpCost(const CTransaction& tx, const CCoinsViewCache& inputs, int flags)
{
    int64_t nSigOps = GetLegacySigOpCount(tx) * WITNESS_SCALE_FACTOR;

    if (tx.IsCoinBase())
        return nSigOps;

    if (flags & SCRIPT_VERIFY_P2SH) {
        nSigOps += GetP2SHSigOpCount(tx, inputs) * WITNESS_SCALE_FACTOR;
    }

    for (unsigned int i = 0; i < tx.vin.size(); i++)
    {
        const Coin& coin = inputs.AccessCoin(tx.vin[i].prevout);
        assert(!coin.IsSpent());
        const CTxOut &prevout = coin.out;
        nSigOps += CountWitnessSigOps(tx.vin[i].scriptSig, prevout.scriptPubKey, &tx.vin[i].scriptWitness, flags);
    }
    return nSigOps;
}

bool CheckTransaction(const CTransaction& tx, CValidationState &state, bool fCheckDuplicateInputs, bool fMempoolCheck, bool fBlockCheck, const TxAssetDeploymentContext* pAssetContext, bool fContextFreeBlockCheck)
{
    // Basic checks that don't depend on any context
    if (tx.vin.empty())
        return state.DoS(10, false, REJECT_INVALID, "bad-txns-vin-empty");
    if (tx.vout.empty())
        return state.DoS(10, false, REJECT_INVALID, "bad-txns-vout-empty");
    // Size limits (this doesn't take the witness into account, as that hasn't been checked for malleability)
    if (::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS) * WITNESS_SCALE_FACTOR > GetMaxBlockWeight())
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-oversize");

    // Check for negative or overflow output values
    CAmount nValueOut = 0;
    std::set<std::string> setAssetTransferNames;
    std::map<std::pair<std::string, std::string>, int> mapNullDataTxCount; // (asset_name, address) -> int
    std::set<std::string> setNullGlobalAssetChanges;
    bool fContainsNewRestrictedAsset = false;
    bool fContainsRestrictedAssetReissue = false;
    bool fContainsNullAssetVerifierTx = false;
    // The typed (push21) null asset data form is opaque to Core 4.8.x. Only
    // interpret it where P2AH is active for the candidate block. Context-free
    // block checks never interpret it; ContextualCheckBlock repeats the check.
    const bool fTypedNullAssetData = !fContextFreeBlockCheck &&
        (pAssetContext ? pAssetContext->fAssetAuthDeployed : AreAssetAuthDeployed());
    const bool fMineable = !fContextFreeBlockCheck &&
        (pAssetContext ? pAssetContext->fMineableAssetsDeployed : IsMineableAssetsDeployed());
    int nCountAddTagOuts = 0;
    for (const auto& txout : tx.vout)
    {
        if (txout.nValue < 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-vout-negative");
        if (txout.nValue > MAX_MONEY)
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-vout-toolarge");
        nValueOut += txout.nValue;
        if (!MoneyRange(nValueOut))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-txouttotal-toolarge");

        /** RVN START */
        // Find and handle all new OP_RVN_ASSET null data transactions.
        // Core 4.8.x relays and mines the typed (push21) tag form as an
        // opaque output, so it is only interpreted where P2AH is active for
        // the candidate block. Context-free block checks defer it.
        if (txout.scriptPubKey.IsNullAsset(fTypedNullAssetData)) {
            CNullAssetTxData data;
            std::string address;
            std::string strError = "";

            if (txout.scriptPubKey.IsNullAssetTxDataScript(fTypedNullAssetData)) {
                if (!AssetNullDataFromScript(txout.scriptPubKey, data, address))
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-null-asset-data-serialization");

                if (data.asset_name.empty())
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-null-data-asset-name-empty");

                if (!VerifyNullAssetDataFlag(data.flag, strError))
                    return state.DoS(100, false, REJECT_INVALID, strError);

                auto pair = std::make_pair(data.asset_name, address);
                if(!mapNullDataTxCount.count(pair)){
                    mapNullDataTxCount.insert(std::make_pair(pair, 0));
                }

                mapNullDataTxCount.at(pair)++;

                if (mapNullDataTxCount.at(pair) > 1)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-null-data-only-one-change-per-asset-address");

                // For each qualifier that is added, there is a burn fee
                if (IsAssetNameAQualifier(data.asset_name)) {
                    if (data.flag == (int)QualifierType::ADD_QUALIFIER) {
                        nCountAddTagOuts++;
                    }
                }

            } else if (txout.scriptPubKey.IsNullGlobalRestrictionAssetTxDataScript()) {
                if (!GlobalAssetNullDataFromScript(txout.scriptPubKey, data))
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-null-global-asset-data-serialization");

                if (!VerifyNullAssetDataFlag(data.flag, strError))
                    return state.DoS(100, false, REJECT_INVALID, strError);

                if (setNullGlobalAssetChanges.count(data.asset_name)) {
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-null-data-only-one-global-change-per-asset-name");
                }

                setNullGlobalAssetChanges.insert(data.asset_name);

            } else if (txout.scriptPubKey.IsNullAssetVerifierTxDataScript()) {

                if (!CheckVerifierAssetTxOut(txout, strError))
                    return state.DoS(100, false, REJECT_INVALID, strError);

                if (fContainsNullAssetVerifierTx)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-null-data-only-one-verifier-per-tx");

                fContainsNullAssetVerifierTx = true;
            }
        }
        /** RVN END */

        /** RVN START */
        bool isAsset = false;
        int nType;
        bool fIsOwner;
        if (fMempoolCheck && !fMineable &&
            (txout.scriptPubKey.IsIssueMineableAsset() || txout.scriptPubKey.IsReissueMineableAsset()))
            return state.Invalid(false, REJECT_NONSTANDARD, "bad-txns-mineable-not-active");

        if (txout.scriptPubKey.IsAssetScript(nType, fIsOwner, fMineable))
            isAsset = true;
        
        // Check for transfers that don't meet the assets units only if the assetCache is not null
        if (isAsset) {
            // Get the transfer transaction data from the scriptPubKey
            if (nType == TX_TRANSFER_ASSET) {
                // The candidate parent is not known in CheckBlock. Defer all
                // transfer payload checks to ContextualCheckBlock there.
                if (fContextFreeBlockCheck)
                    continue;
                CAssetTransfer transfer;
                std::string address;
                const bool fTransferScriptsSizeDeployed =
                    pAssetContext ? pAssetContext->fTransferScriptsSizeDeployed : AreTransferScriptsSizeDeployed();
                if (!TransferAssetFromScript(txout.scriptPubKey, transfer, address, fTransferScriptsSizeDeployed))
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-asset-bad-deserialize");

                // insert into set, so that later on we can check asset null data transactions
                setAssetTransferNames.insert(transfer.strName);

                // Check asset name validity and get type
                AssetType assetType;
                if (!IsAssetNameValid(transfer.strName, assetType)) {
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-asset-name-invalid");
                }

                // If the transfer is an ownership asset. Check to make sure that it is OWNER_ASSET_AMOUNT
                if (IsAssetNameAnOwner(transfer.strName)) {
                    if (transfer.nAmount != OWNER_ASSET_AMOUNT)
                        return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-owner-amount-was-not-1");
                }

                // If the transfer is a unique asset. Check to make sure that it is UNIQUE_ASSET_AMOUNT
                if (assetType == AssetType::UNIQUE) {
                    if (transfer.nAmount != UNIQUE_ASSET_AMOUNT)
                        return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-unique-amount-was-not-1");
                }

                // If the transfer is a restricted channel asset.
                if (assetType == AssetType::RESTRICTED) {
                    // TODO add checks here if any
                }

                // If the transfer is a qualifier channel asset.
                if (assetType == AssetType::QUALIFIER || assetType == AssetType::SUB_QUALIFIER) {
                    if (transfer.nAmount < QUALIFIER_ASSET_MIN_AMOUNT || transfer.nAmount > QUALIFIER_ASSET_MAX_AMOUNT)
                        return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-qualifier-amount-must be between 1 - 100");
                }
                
                // Specific check and error message to go with to make sure the amount is 0
                if (txout.nValue != 0)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-asset-transfer-amount-isn't-zero");
            } else if (nType == TX_NEW_ASSET) {
                // Specific check and error message to go with to make sure the amount is 0
                if (txout.nValue != 0)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-asset-issued-amount-isn't-zero");
            } else if (nType == TX_REISSUE_ASSET) {
                // Specific check and error message to go with to make sure the amount is 0
                if (!fContextFreeBlockCheck &&
                    (pAssetContext ? pAssetContext->fEnforcedValuesDeployed : AreEnforcedValuesDeployed())) {
                    // We only want to not accept these txes when checking them from CheckBlock.
                    // We don't want to change the behavior when reading transactions from the database
                    // when AreEnforcedValuesDeployed return true
                    if (fBlockCheck) {
                        if (txout.nValue != 0) {
                            return state.DoS(0, false, REJECT_INVALID, "bad-txns-asset-reissued-amount-isn't-zero");
                        }
                    }
                }

                if (fMempoolCheck) {
                    // Don't accept to the mempool no matter what on these types of transactions
                    if (txout.nValue != 0) {
                        return state.DoS(0, false, REJECT_INVALID, "bad-mempool-txns-asset-reissued-amount-isn't-zero");
                    }
                }
            } else if (nType == TX_ISSUE_MINEABLE || nType == TX_REISSUE_MINEABLE) {
                if (txout.nValue != 0)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-mineable-amount-isn't-zero");
            } else {
                return state.DoS(0, false, REJECT_INVALID, "bad-asset-type-not-any-of-the-main-three");
            }
        }
    }

    // Check for Add Tag Burn Fee. The burn must match the number of tags
    // exactly, and a context-free block check doesn't count typed (P2AH) tags,
    // so it leaves a transaction holding one to ContextualCheckBlock.
    bool fDeferredTypedTag = false;
    if (fContextFreeBlockCheck) {
        for (const auto& txout : tx.vout) {
            if (txout.scriptPubKey.IsTypedNullAssetTxDataScript()) {
                fDeferredTypedTag = true;
                break;
            }
        }
    }
    if (nCountAddTagOuts && !fDeferredTypedTag) {
        if (!tx.CheckAddingTagBurnFee(nCountAddTagOuts))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-tx-doesn't-contain-required-burn-fee-for-adding-tags");
    }

    if (!fContextFreeBlockCheck) {
        for (auto entry: mapNullDataTxCount) {
            if (entry.first.first.front() == RESTRICTED_CHAR) {
                std::string ownerToken = entry.first.first.substr(1,  entry.first.first.size()); // $TOKEN into TOKEN
                if (!setAssetTransferNames.count(ownerToken + OWNER_TAG)) {
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-tx-contains-restricted-asset-null-tx-without-asset-transfer");
                }
            } else { // must be a qualifier asset QUALIFIER_CHAR
                if (!setAssetTransferNames.count(entry.first.first)) {
                    return state.DoS(100, false, REJECT_INVALID,
                                     "bad-txns-tx-contains-qualifier-asset-null-tx-without-asset-transfer");
                }
            }
        }

        for (auto name: setNullGlobalAssetChanges) {
            if (name.size() == 0)
                return state.DoS(100, false, REJECT_INVALID,"bad-txns-tx-contains-global-asset-null-tx-with-null-asset-name");

            std::string rootName = name.substr(1,  name.size()); // $TOKEN into TOKEN
            if (!setAssetTransferNames.count(rootName + OWNER_TAG)) {
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-tx-contains-global-asset-null-tx-without-asset-transfer");
            }
        }
    }

    /** RVN END */

    if (fCheckDuplicateInputs) {
        std::set<COutPoint> vInOutPoints;
        for (const auto& txin : tx.vin)
        {
            if (!vInOutPoints.insert(txin.prevout).second)
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-inputs-duplicate");
        }
    }

    if (tx.IsCoinBase())
    {
        if (tx.vin[0].scriptSig.size() < 2 || tx.vin[0].scriptSig.size() > 100)
            return state.DoS(100, false, REJECT_INVALID, "bad-cb-length");

        if (!fContextFreeBlockCheck &&
            (pAssetContext ? pAssetContext->fCoinbaseCheckAssetsDeployed : AreCoinbaseCheckAssetsDeployed())) {
            for (auto vout : tx.vout) {
                if (vout.scriptPubKey.IsAssetScript(fMineable) || vout.scriptPubKey.IsNullAsset(fTypedNullAssetData)) {
                    if (fMineable) {
                        CAssetTransfer transfer;
                        std::string address;
                        if (IsMineableCoinbaseAssetOutput(vout, transfer, address))
                            continue;
                    }
                    return state.DoS(0, error("%s: coinbase contains asset transaction", __func__),
                                     REJECT_INVALID, "bad-txns-coinbase-contains-asset-txes");
                }
            }
        }
    }
    else
    {
        for (const auto& txin : tx.vin)
            if (txin.prevout.IsNull())
                return state.DoS(10, false, REJECT_INVALID, "bad-txns-prevout-null");
    }

    // Asset validity depends on the candidate parent. CheckBlock performs
    // only structural checks; ContextualCheckBlock repeats this check with
    // the candidate parent's deployment state.
    if (fContextFreeBlockCheck)
        return true;

    // A mineable data output must be the transaction's only asset operation:
    // the branches below validate one operation each, so a second one would
    // go unchecked while the connect path still applies it.
    if (fMineable) {
        std::string strShapeError;
        if (!CheckMineableTransactionShape(tx, strShapeError))
            return state.DoS(100, false, REJECT_INVALID, strShapeError);
    }

    /** RVN START */
    if (tx.IsNewAsset()) {
        /** Verify the reissue assets data */
        std::string strError = "";
        if(!tx.VerifyNewAsset(strError, pAssetContext ? pAssetContext->fTransferScriptsSizeDeployed : AreTransferScriptsSizeDeployed()))
            return state.DoS(100, false, REJECT_INVALID, strError);

        CNewAsset asset;
        std::string strAddress;
        if (!AssetFromTransaction(tx, asset, strAddress))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-asset-from-transaction");

        // Validate the new assets information
        if (!IsNewOwnerTxValid(tx, asset.strName, strAddress, strError))
            return state.DoS(100, false, REJECT_INVALID, strError);

        if(!CheckNewAsset(asset, strError))
            return state.DoS(100, false, REJECT_INVALID, strError);

    } else if (tx.IsReissueAsset()) {

        /** Verify the reissue assets data */
        std::string strError;
        if (!tx.VerifyReissueAsset(strError, pAssetContext ? pAssetContext->fTransferScriptsSizeDeployed : AreTransferScriptsSizeDeployed()))
            return state.DoS(100, false, REJECT_INVALID, strError);

        CReissueAsset reissue;
        std::string strAddress;
        if (!ReissueAssetFromTransaction(tx, reissue, strAddress))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-reissue-asset");

        if (!CheckReissueAsset(reissue, strError))
            return state.DoS(100, false, REJECT_INVALID, strError);

        // Get the assetType
        AssetType type;
        IsAssetNameValid(reissue.strName, type);

        // If this is a reissuance of a restricted asset, mark it as such, so we can check to make sure only valid verifier string tx are added to the chain
        if (type == AssetType::RESTRICTED) {
            CNullAssetTxVerifierString new_verifier;
            bool fNotFound = false;

            // Try and get the verifier string if it was changed
            if (!tx.GetVerifierStringFromTx(new_verifier, strError, fNotFound)) {
                // If it return false for any other reason besides not being found, fail the transaction check
                if (!fNotFound) {
                    return state.DoS(100, false, REJECT_INVALID,
                                     "bad-txns-reissue-restricted-verifier-" + strError);
                }
            }

            fContainsRestrictedAssetReissue = true;
        }

    } else if (fMineable && tx.IsIssueMineableAsset()) {
        std::string strError;
        if (!tx.VerifyIssueMineable(strError))
            return state.DoS(100, false, REJECT_INVALID, strError);

        CIssueMineable issue;
        std::string strAddress;
        if (!IssueMineableFromTransaction(tx, issue, strAddress))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-mineable-from-transaction");

        if (!CheckIssueMineable(issue, strError))
            return state.DoS(100, false, REJECT_INVALID, strError);

    } else if (fMineable && tx.IsReissueMineableAsset()) {
        std::string strError;
        if (!tx.VerifyReissueMineable(strError))
            return state.DoS(100, false, REJECT_INVALID, strError);

        CReissueMineableSchedule reissue;
        std::string strAddress;
        if (!ReissueMineableFromTransaction(tx, reissue, strAddress))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-mineable-reissue-from-transaction");

        if (!CheckReissueMineableSchedule(reissue, strError))
            return state.DoS(100, false, REJECT_INVALID, strError);

    } else if (tx.IsNewUniqueAsset()) {

        /** Verify the unique assets data */
        std::string strError = "";
        if (!tx.VerifyNewUniqueAsset(strError, pAssetContext ? pAssetContext->fTransferScriptsSizeDeployed : AreTransferScriptsSizeDeployed())) {
            return state.DoS(100, false, REJECT_INVALID, strError);
        }


        for (auto out : tx.vout)
        {
            if (IsScriptNewUniqueAsset(out.scriptPubKey))
            {
                CNewAsset asset;
                std::string strAddress;
                if (!AssetFromScript(out.scriptPubKey, asset, strAddress))
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-check-transaction-issue-unique-asset-serialization");

                if (!CheckNewAsset(asset, strError))
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-unique" + strError);
            }
        }
    } else if (tx.IsNewMsgChannelAsset()) {
        /** Verify the msg channel assets data */
        std::string strError = "";
        if(!tx.VerifyNewMsgChannelAsset(strError, pAssetContext ? pAssetContext->fTransferScriptsSizeDeployed : AreTransferScriptsSizeDeployed()))
            return state.DoS(100, false, REJECT_INVALID, strError);

        CNewAsset asset;
        std::string strAddress;
        if (!MsgChannelAssetFromTransaction(tx, asset, strAddress))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-msgchannel-from-transaction");

        if (!CheckNewAsset(asset, strError))
            return state.DoS(100, error("%s: %s", __func__, strError), REJECT_INVALID, "bad-txns-issue-msgchannel" + strError);

    } else if (tx.IsNewQualifierAsset()) {
        /** Verify the qualifier channel assets data */
        std::string strError = "";
        if(!tx.VerifyNewQualfierAsset(strError, pAssetContext ? pAssetContext->fTransferScriptsSizeDeployed : AreTransferScriptsSizeDeployed()))
            return state.DoS(100, false, REJECT_INVALID, strError);

        CNewAsset asset;
        std::string strAddress;
        if (!QualifierAssetFromTransaction(tx, asset, strAddress))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-qualifier-from-transaction");

        if (!CheckNewAsset(asset, strError))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-qualfier" + strError);

    } else if (tx.IsNewRestrictedAsset()) {
        /** Verify the restricted assets data. */
        std::string strError = "";
        if(!tx.VerifyNewRestrictedAsset(strError, pAssetContext ? pAssetContext->fTransferScriptsSizeDeployed : AreTransferScriptsSizeDeployed()))
            return state.DoS(100, false, REJECT_INVALID, strError);

        // Get asset data
        CNewAsset asset;
        std::string strAddress;
        if (!RestrictedAssetFromTransaction(tx, asset, strAddress))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-restricted-from-transaction");

        if (!CheckNewAsset(asset, strError))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-restricted" + strError);

        // Get verifier string
        CNullAssetTxVerifierString verifier;
        if (!tx.GetVerifierStringFromTx(verifier, strError))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-restricted-verifier-search-" + strError);

        // Mark that this transaction has a restricted asset issuance, for checks later with the verifier string tx
        fContainsNewRestrictedAsset = true;
    }
    else {
        // Fail if transaction contains any non-transfer asset scripts and hasn't conformed to one of the
        // above transaction types.  Also fail if it contains OP_RVN_ASSET opcode but wasn't a valid script.
        for (auto out : tx.vout) {
            int nType;
            bool _isOwner;
            if (out.scriptPubKey.IsAssetScript(nType, _isOwner, fMineable)) {
                if (nType != TX_TRANSFER_ASSET) {
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-bad-asset-transaction");
                }
            } else {
                if (out.scriptPubKey.Find(OP_RVN_ASSET)) {
                    if (out.scriptPubKey[0] != OP_RVN_ASSET) {
                        return state.DoS(100, false, REJECT_INVALID,
                                         "bad-txns-op-rvn-asset-not-in-right-script-location");
                    }
                }
            }
        }
    }

    // Check to make sure that if there is a verifier string, that there is also a issue or reissuance of a restricted asset
    if (fContainsNullAssetVerifierTx && !fContainsRestrictedAssetReissue && !fContainsNewRestrictedAsset)
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-tx-cointains-verifier-string-without-restricted-asset-issuance-or-reissuance");

    // If there is a restricted asset issuance, verify that there is a verifier tx associated with it.
    if (fContainsNewRestrictedAsset && !fContainsNullAssetVerifierTx) {
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-tx-cointains-restricted-asset-issuance-without-verifier");
    }

    // we allow restricted asset reissuance without having a verifier string transaction, we don't force it to be update
    /** RVN END */

    return true;
}

bool Consensus::CheckTxInputs(const CTransaction& tx, CValidationState& state, const CCoinsViewCache& inputs, int nSpendHeight, CAmount& txfee, const TxAssetDeploymentContext* pAssetContext)
{
    // are the actual inputs available?
    if (!inputs.HaveInputs(tx)) {
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-inputs-missingorspent", false,
                         strprintf("%s: inputs missing/spent", __func__), tx.GetHash());
    }

    CAmount nValueIn = 0;
    for (unsigned int i = 0; i < tx.vin.size(); ++i) {
        const COutPoint &prevout = tx.vin[i].prevout;
        const Coin& coin = inputs.AccessCoin(prevout);
        assert(!coin.IsSpent());

        // If prev is coinbase, check that it's matured
        if (coin.IsCoinBase() && nSpendHeight - coin.nHeight < COINBASE_MATURITY) {
            return state.Invalid(false,
                REJECT_INVALID, "bad-txns-premature-spend-of-coinbase",
                strprintf("tried to spend coinbase at depth %d", nSpendHeight - coin.nHeight));
        }

        // Check for negative or overflow input values
        nValueIn += coin.out.nValue;
        if (!MoneyRange(coin.out.nValue) || !MoneyRange(nValueIn)) {
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-inputvalues-outofrange", false, "", tx.GetHash());
        }
    }

    const CAmount value_out = tx.GetValueOut(pAssetContext ? pAssetContext->fEnforcedValuesDeployed : AreEnforcedValuesDeployed());
    if (nValueIn < value_out) {
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-in-belowout", false,
            strprintf("value in (%s) < value out (%s)", FormatMoney(nValueIn), FormatMoney(value_out)), tx.GetHash());
    }

    // Tally transaction fees
    const CAmount txfee_aux = nValueIn - value_out;
    if (!MoneyRange(txfee_aux)) {
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-fee-out-of-range", false, "", tx.GetHash());
    }

    txfee = txfee_aux;
    return true;
}

bool Consensus::CheckTxPQAssets(const CTransaction& tx, CValidationState& state,
                                const CCoinsViewCache& inputs, int activationHeight,
                                bool* pHasProtectedInput, bool fAssetAuthActive)
{
    if (pHasProtectedInput)
        *pHasProtectedInput = false;
    if (activationHeight < 0)
        return true;

    // Every new asset output must be in protected PQ form, held at a PQ key
    // (version 2), a PQ script (version 3) or, once P2AH is active, a P2AH
    // (version 4). The parser recognizes historical P2PKH tags too (version 0);
    // those are not allowed for new outputs.
    for (const CTxOut& output : tx.vout) {
        if (!output.scriptPubKey.IsAssetScript(false))
            continue;
        uint256 program;
        int nVersion = 0;
        if (!GetPQAssetProgramVersion(output.scriptPubKey, program, nVersion) ||
            output.scriptPubKey[0] != OP_1 || nVersion < 2 || (nVersion == 4 && !fAssetAuthActive))
            return state.DoS(100, false, REJECT_INVALID, "bad-pq-asset-output");
    }

    // Mineable schedules (RVNM issue, RVNE extension) take their fund address
    // from the 25-byte prefix of the schedule output, and fund claims must be
    // protected outputs whose 20-byte holder ID matches it. Only a protected
    // prefix (OP_1 OP_1 / OP_1 OP_3 / OP_1 OP_4 <id> OP_DROP OP_DROP) can ever
    // match, so require one: a classical fund address would make the fund
    // share unclaimable.
    for (const CTxOut& output : tx.vout) {
        const CScript& script = output.scriptPubKey;
        if (!IsScriptIssueMineableAsset(script) && !IsScriptReissueMineableAsset(script))
            continue;
        const bool fProtectedPrefix = script.size() >= 25 && script[0] == OP_1 &&
            (script[1] == OP_1 || script[1] == OP_3 || (script[1] == OP_4 && fAssetAuthActive)) &&
            script[2] == 20 && script[23] == OP_DROP && script[24] == OP_DROP;
        if (!fProtectedPrefix)
            return state.DoS(100, false, REJECT_INVALID, "bad-pq-mineable-fund-destination");
    }

    if (tx.IsCoinBase())
        return true;
    if (!inputs.HaveInputs(tx))
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-inputs-missingorspent");

    // Protected asset inputs held at a PQ key or PQ script need an anchor: a
    // spent native witness input of the same version and program, whose
    // signature or script execution authorizes the move. P2AH-held inputs
    // carry their preimage in the scriptSig instead; CheckTxAssetAuthInputs
    // checks it and the owner movement it requires.
    std::set<std::pair<int, uint256>> requiredPrograms;
    std::set<std::pair<int, uint256>> anchorPrograms;
    bool fHasP2AHHeldInput = false;
    for (const CTxIn& input : tx.vin) {
        const Coin& coin = inputs.AccessCoin(input.prevout);
        int witnessVersion = -1;
        std::vector<unsigned char> witnessProgram;
        if (coin.out.scriptPubKey.IsWitnessProgram(witnessVersion, witnessProgram) &&
            (witnessVersion == 2 || witnessVersion == 3) && witnessProgram.size() == 32) {
            uint256 program;
            std::copy(witnessProgram.begin(), witnessProgram.end(), program.begin());
            anchorPrograms.insert(std::make_pair(witnessVersion, program));
        }

        if (coin.nHeight < static_cast<uint32_t>(activationHeight) ||
            !coin.IsAsset())
            continue;
        uint256 program;
        int nVersion = 0;
        if (!GetPQAssetProgramVersion(coin.out.scriptPubKey, program, nVersion) ||
            coin.out.scriptPubKey[0] != OP_1 || nVersion < 2)
            return state.DoS(100, false, REJECT_INVALID, "bad-pq-asset-prevout");
        if (nVersion == 4) {
            if (!fAssetAuthActive)
                return state.DoS(100, false, REJECT_INVALID, "bad-pq-asset-prevout");
            fHasP2AHHeldInput = true;
            continue;
        }
        if (!input.scriptSig.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-pq-asset-scriptsig");
        requiredPrograms.insert(std::make_pair(nVersion, program));
    }

    for (const auto& required : requiredPrograms) {
        if (anchorPrograms.count(required) == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-pq-asset-anchor");
    }
    if (pHasProtectedInput)
        *pHasProtectedInput = !requiredPrograms.empty() || fHasP2AHHeldInput;
    return true;
}

//! Check to make sure that the inputs and outputs CAmount match exactly.
/** Mineable schedule changes are validated against the tip, not against each
 *  other, so two pending operations on one schedule (an issue chained through
 *  the returned owner token, or RVNEs that exceed the cap together) could each
 *  pass alone and make the block that includes both invalid. Allow one pending
 *  mineable operation per schedule, as reissues already do. The pending map
 *  is mempool state only; block validation (fCheckMempool false) ignores it. */
static bool TrackPendingMineableOperation(const std::string& strMineableAsset, const CTransaction& tx, bool fCheckMempool,
                                          std::vector<std::pair<std::string, uint256> >& vPairReissueAssets, CValidationState& state)
{
    if (fCheckMempool && mapReissuedAssets.count(strMineableAsset)) {
        if (mapReissuedAssets.at(strMineableAsset) != tx.GetHash())
            return state.DoS(0, false, REJECT_INVALID, "bad-tx-mineable-chaining-not-allowed", false, "", tx.GetHash());
    } else {
        vPairReissueAssets.emplace_back(std::make_pair(strMineableAsset, tx.GetHash()));
    }
    return true;
}

bool Consensus::CheckTxAssets(const CTransaction& tx, CValidationState& state, const CCoinsViewCache& inputs, CAssetsCache* assetCache, bool fCheckMempool, std::vector<std::pair<std::string, uint256> >& vPairReissueAssets, const bool fTransferOverflowActive, const bool fRunningUnitTests, std::set<CMessage>* setMessages, int64_t nBlocktime,   std::vector<std::pair<std::string, CNullAssetTxData>>* myNullAssetData, const TxAssetDeploymentContext* pAssetContext, bool fAssetAuthDeployed, CMineableAssetsView* pMineableView)
{
    // are the actual inputs available?
    if (!inputs.HaveInputs(tx)) {
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-inputs-missing-or-spent", false,
                         strprintf("%s: inputs missing/spent", __func__), tx.GetHash());
    }

    // Asset quantities historically used two's-complement modulo addition
    // before DEPLOYMENT_TRANSFER_OVERFLOW became active. Express that legacy
    // consensus behavior with unsigned arithmetic so replay is deterministic
    // and does not invoke signed-overflow undefined behavior.
    using AssetTotal = uint64_t;
    const AssetTotal maxAssetMoney = static_cast<AssetTotal>(MAX_MONEY);
    const bool fAssetsDeployed = pAssetContext ? pAssetContext->fAssetsDeployed : AreAssetsDeployed();
    const bool fMessagesDeployed = pAssetContext ? pAssetContext->fMessagesDeployed : AreMessagesDeployed();
    const bool fRestrictedAssetsDeployed = pAssetContext ? pAssetContext->fRestrictedAssetsDeployed : AreRestrictedAssetsDeployed();
    const bool fTransferScriptsSizeDeployed = pAssetContext ? pAssetContext->fTransferScriptsSizeDeployed : AreTransferScriptsSizeDeployed();

    const bool fMineable = pAssetContext ? pAssetContext->fMineableAssetsDeployed : IsMineableAssetsDeployed();

    // Create map that stores the amount of an asset transaction input. Used to verify no assets are burned
    std::map<std::string, AssetTotal> totalInputs;

    std::map<std::string, std::string> mapAddresses;

    for (unsigned int i = 0; i < tx.vin.size(); ++i) {
        const COutPoint &prevout = tx.vin[i].prevout;
        const Coin& coin = inputs.AccessCoin(prevout);
        assert(!coin.IsSpent());

        if (coin.IsAsset()) {
            CAssetOutputEntry data;
            if (!GetAssetData(coin.out.scriptPubKey, data, pAssetContext))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-failed-to-get-asset-from-script", false, "", tx.GetHash());

            if (fTransferOverflowActive) {
                if (data.nAmount < 0)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-input-asset-amount-negative", false, "", tx.GetHash());
                if (data.nAmount > MAX_MONEY)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-input-asset-amount-toolarge", false, "", tx.GetHash());
            } else {
                if (data.nAmount < 0)
                    LogPrintf("Input Overflow Check- input-asset-amount-negative: %s\n", tx.GetHash().ToString());
                if (data.nAmount > MAX_MONEY)
                    LogPrintf("Input Overflow Check- input-asset-amount-toolarge: %s\n", tx.GetHash().ToString());
            }

            // Add to the total value of assets in the inputs
            if (totalInputs.count(data.assetName))
                totalInputs.at(data.assetName) += static_cast<AssetTotal>(data.nAmount);
            else
                totalInputs.insert(make_pair(data.assetName, static_cast<AssetTotal>(data.nAmount)));

            if (fTransferOverflowActive) {
                if (totalInputs.at(data.assetName) > maxAssetMoney)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-input-asset-totalInputs-toolarge", false, "", tx.GetHash());
            } else {
                if (totalInputs.at(data.assetName) > maxAssetMoney)
                    LogPrintf("Input Overflow Check- input-asset-totalInputs-toolarge: %s\n", tx.GetHash().ToString());
            }

            if (fMessagesDeployed) {
                mapAddresses.insert(make_pair(data.assetName,EncodeDestination(data.destination)));
            }

            if (IsAssetNameAnRestricted(data.assetName)) {
                if (assetCache->CheckForAssetSpendRestriction(data.assetName, AssetRestrictionDestination(coin.out.scriptPubKey, data.destination, pAssetContext), fAssetAuthDeployed)) {
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-restricted-asset-transfer-from-frozen-address", false, "", tx.GetHash());
                }
            }
        }
    }

    /** RVN START - Pay-to-asset-hash (P2AH) input authorization */
    {
        bool fHasAssetAuthInput = false;
        for (unsigned int i = 0; i < tx.vin.size(); ++i) {
            const Coin& coin = inputs.AccessCoin(tx.vin[i].prevout);
            if (coin.out.scriptPubKey.IsPayToAssetAuthHash() || coin.out.scriptPubKey.IsP2AHHeldAssetScript()) {
                fHasAssetAuthInput = true;
                break;
            }
        }

        // Native witness-v4 P2AH and P2AH-held assets need owner authorization.
        // A P2AH can't be wrapped in P2SH: the interpreter refuses that form.
        if (fAssetAuthDeployed && (fHasAssetAuthInput || AssetAuthSpendNeedsOwnerRules(tx, inputs, fAssetAuthDeployed))) {
            std::string strAssetAuthError;
            int pqAssetActivationHeight;
            if (pAssetContext) {
                pqAssetActivationHeight = pAssetContext->pqAssetActivationHeight;
            } else {
                LOCK(cs_main);
                pqAssetActivationHeight = GetPQAssetActivationHeightForPrev(chainActive.Tip(), GetParams().GetConsensus());
            }
            if (!CheckTxAssetAuthInputs(tx, inputs, strAssetAuthError, nullptr, pqAssetActivationHeight))
                return state.DoS(100, false, REJECT_INVALID, strAssetAuthError, false, "", tx.GetHash());
        }
    }
    /** RVN END */

    // Create map that stores the amount of an asset transaction output. Used to verify no assets are burned
    std::map<std::string, AssetTotal> totalOutputs;
    int index = 0;
    int64_t currentTime = GetTime();
    std::string strError = "";
    int i = 0;
    for (const auto& txout : tx.vout) {
        i++;
        bool fIsAsset = false;
        int nType = 0;
        bool fIsOwner = false;
        if (txout.scriptPubKey.IsAssetScript(nType, fIsOwner, fMineable))
            fIsAsset = true;

        if (assetCache) {
            if (fIsAsset && !fAssetsDeployed)
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-is-asset-and-asset-not-active");

            // Mempool policy rejects creating a P2AH output before activation.
            // Blocks still accept that output so nodes that have not upgraded
            // stay on the same chain. The spend of such an output stays the
            // pre-activation hashlock after the deployment locks in.
            if (fCheckMempool && txout.scriptPubKey.IsAssetAuthScript() && !fAssetAuthDeployed)
                return state.DoS(0, false, REJECT_NONSTANDARD, "bad-txns-assetauth-not-active", false, "", tx.GetHash());

            // Same policy for the typed tag form: blocks keep it as an opaque
            // output before activation, the mempool does not relay it.
            if (fCheckMempool && txout.scriptPubKey.IsTypedNullAssetTxDataScript() && !fAssetAuthDeployed)
                return state.DoS(0, false, REJECT_NONSTANDARD, "bad-txns-null-asset-data-p2ah-before-assetauth-active", false, "", tx.GetHash());

            if (txout.scriptPubKey.IsNullAsset(fAssetAuthDeployed)) {
                if (!fRestrictedAssetsDeployed)
                    return state.DoS(100, false, REJECT_INVALID,
                                     "bad-tx-null-asset-data-before-restricted-assets-activated");

                if (txout.scriptPubKey.IsNullAssetTxDataScript(fAssetAuthDeployed)) {
                    if (!ContextualCheckNullAssetTxOut(txout, assetCache, strError, myNullAssetData, fAssetAuthDeployed))
                        return state.DoS(100, false, REJECT_INVALID, strError, false, "", tx.GetHash());
                } else if (txout.scriptPubKey.IsNullGlobalRestrictionAssetTxDataScript()) {
                    if (!ContextualCheckGlobalAssetTxOut(txout, assetCache, strError))
                        return state.DoS(100, false, REJECT_INVALID, strError, false, "", tx.GetHash());
                } else if (txout.scriptPubKey.IsNullAssetVerifierTxDataScript()) {
                    if (!ContextualCheckVerifierAssetTxOut(txout, assetCache, strError))
                        return state.DoS(100, false, REJECT_INVALID, strError, false, "", tx.GetHash());
                } else {
                    return state.DoS(100, false, REJECT_INVALID, "bad-tx-null-asset-data-unknown-type", false, "", tx.GetHash());
                }
            }
        }

        if (nType == TX_TRANSFER_ASSET) {
            CAssetTransfer transfer;
            std::string address = "";
            if (!TransferAssetFromScript(txout.scriptPubKey, transfer, address, fTransferScriptsSizeDeployed))
                return state.DoS(100, false, REJECT_INVALID, "bad-tx-asset-transfer-bad-deserialize", false, "", tx.GetHash());

            if (!ContextualCheckTransferAsset(assetCache, transfer, AssetRestrictionAddress(txout.scriptPubKey, address, pAssetContext), strError, pAssetContext))
                return state.DoS(100, false, REJECT_INVALID, strError, false, "", tx.GetHash());

            if (fTransferOverflowActive) {
                if (transfer.nAmount < 0)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-asset-amount-negative", false, "", tx.GetHash());
                if (transfer.nAmount > MAX_MONEY)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-asset-amount-toolarge", false, "", tx.GetHash());
            } else {
                if (transfer.nAmount < 0)
                    LogPrintf("Transfer Overflow Check- transfer-asset-amount-negative: %s\n", tx.GetHash().ToString());
                if (transfer.nAmount > MAX_MONEY)
                    LogPrintf("Transfer Overflow Check- transfer-asset-amount-toolarge: %s\n", tx.GetHash().ToString());
            }

            // Add to the total value of assets in the outputs
            if (totalOutputs.count(transfer.strName))
                totalOutputs.at(transfer.strName) += static_cast<AssetTotal>(transfer.nAmount);
            else
                totalOutputs.insert(make_pair(transfer.strName, static_cast<AssetTotal>(transfer.nAmount)));

            if (fTransferOverflowActive) {
                if (totalOutputs.at(transfer.strName) > maxAssetMoney)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-asset-totalOutputs-toolarge", false, "", tx.GetHash());
            } else {
                if (totalOutputs.at(transfer.strName) > maxAssetMoney)
                    LogPrintf("Transfer Overflow Check- transfer-asset-totalOutputs-toolarge: %s\n", tx.GetHash().ToString());
            }

            if (!fRunningUnitTests) {
                if (IsAssetNameAnOwner(transfer.strName)) {
                    if (transfer.nAmount != OWNER_ASSET_AMOUNT)
                        return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-owner-amount-was-not-1", false, "", tx.GetHash());
                } else {
                    // For all other types of assets, make sure they are sending the right type of units
                    CNewAsset asset;
                    if (!assetCache->GetAssetMetaDataIfExists(transfer.strName, asset))
                        return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-asset-not-exist", false, "", tx.GetHash());

                    if (asset.strName != transfer.strName)
                        return state.DoS(100, false, REJECT_INVALID, "bad-txns-asset-database-corrupted", false, "", tx.GetHash());

                    if (!CheckAmountWithUnits(transfer.nAmount, asset.units))
                        return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-asset-amount-not-match-units", false, "", tx.GetHash());
                }
            }

            /** Get messages from the transaction, only used when getting called from ConnectBlock **/
            // Get the messages from the Tx unless they are expired
            if (fMessagesDeployed && fMessaging && setMessages) {
                if (IsAssetNameAnOwner(transfer.strName) || IsAssetNameAnMsgChannel(transfer.strName)) {
                    if (!transfer.message.empty()) {
                        if (transfer.nExpireTime == 0 || transfer.nExpireTime > currentTime) {
                            if (mapAddresses.count(transfer.strName)) {
                                if (mapAddresses.at(transfer.strName) == address) {
                                    COutPoint out(tx.GetHash(), index);
                                    CMessage message(out, transfer.strName, transfer.message,
                                                     transfer.nExpireTime, nBlocktime);
                                    setMessages->insert(message);
                                    LogPrintf("Got message: %s\n", message.ToString()); // TODO remove after testing
                                }
                            }
                        }
                    }
                }
            }
        } else if (nType == TX_REISSUE_ASSET) {
            CReissueAsset reissue;
            std::string address;
            if (!ReissueAssetFromScript(txout.scriptPubKey, reissue, address))
                return state.DoS(100, false, REJECT_INVALID, "bad-tx-asset-reissue-bad-deserialize", false, "", tx.GetHash());

            // This map tracks pending reissues, not chain state. It must not
            // make block validity depend on a node's mempool.
            if (fCheckMempool && mapReissuedAssets.count(reissue.strName)) {
                if (mapReissuedAssets.at(reissue.strName) != tx.GetHash())
                    return state.DoS(100, false, REJECT_INVALID, "bad-tx-reissue-chaining-not-allowed", false, "", tx.GetHash());
            } else {
                vPairReissueAssets.emplace_back(std::make_pair(reissue.strName, tx.GetHash()));
            }
        }
        index++;
    }

    if (assetCache) {
        if (tx.IsNewAsset()) {
            // Get the asset type
            CNewAsset asset;
            std::string address;
            if (!AssetFromScript(tx.vout[tx.vout.size() - 1].scriptPubKey, asset, address)) {
                error("%s : Failed to get new asset from transaction: %s", __func__, tx.GetHash().GetHex());
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-serialzation-failed", false, "", tx.GetHash());
            }

            AssetType assetType;
            IsAssetNameValid(asset.strName, assetType);

            if (!ContextualCheckNewAsset(assetCache, asset, strError, fCheckMempool, pAssetContext))
                return state.DoS(100, false, REJECT_INVALID, strError);

        } else if (tx.IsReissueAsset()) {
            CReissueAsset reissue_asset;
            std::string address;
            if (!ReissueAssetFromScript(tx.vout[tx.vout.size() - 1].scriptPubKey, reissue_asset, address)) {
                error("%s : Failed to get new asset from transaction: %s", __func__, tx.GetHash().GetHex());
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-reissue-serialzation-failed", false, "", tx.GetHash());
            }
            if (!ContextualCheckReissueAsset(assetCache, reissue_asset, strError, tx, pAssetContext))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-reissue-contextual-" + strError, false, "", tx.GetHash());
        } else if (fMineable && tx.IsIssueMineableAsset()) {
            CIssueMineable issue;
            std::string address;
            if (!IssueMineableFromTransaction(tx, issue, address)) {
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-mineable-serialization-failed", false, "", tx.GetHash());
            }
            // Block validation passes the block's mineable layer; the mempool
            // reads the tip.
            CMineableAssetsView* mineableView = pMineableView ? pMineableView : pmineablecache;
            if (!ContextualCheckIssueMineable(assetCache, mineableView, issue, address, 0, strError))
                return state.DoS(100, false, REJECT_INVALID, strError, false, "", tx.GetHash());
            if (!TrackPendingMineableOperation(issue.strMineableAsset, tx, fCheckMempool, vPairReissueAssets, state))
                return false;
        } else if (fMineable && tx.IsReissueMineableAsset()) {
            CMineableAssetsView* mineableView = pMineableView ? pMineableView : pmineablecache;
            if (!mineableView)
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-mineable-no-schedule-view", false, "", tx.GetHash());
            if (!ContextualCheckReissueMineableTx(tx, *mineableView, strError))
                return state.DoS(100, false, REJECT_INVALID, strError, false, "", tx.GetHash());
            CReissueMineableSchedule reissueMineable;
            std::string reissueAddress;
            if (!ReissueMineableFromTransaction(tx, reissueMineable, reissueAddress))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-mineable-reissue-format", false, "", tx.GetHash());
            if (!TrackPendingMineableOperation(reissueMineable.strMineableAsset, tx, fCheckMempool, vPairReissueAssets, state))
                return false;
        } else if (tx.IsNewUniqueAsset()) {
            if (!ContextualCheckUniqueAssetTx(assetCache, strError, tx, pAssetContext))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-unique-contextual-" + strError, false, "", tx.GetHash());
        } else if (tx.IsNewMsgChannelAsset()) {
            if (!fMessagesDeployed)
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-msgchannel-before-messaging-is-active", false, "", tx.GetHash());

            CNewAsset asset;
            std::string strAddress;
            if (!MsgChannelAssetFromTransaction(tx, asset, strAddress))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-msgchannel-serialzation-failed", false, "", tx.GetHash());

            if (!ContextualCheckNewAsset(assetCache, asset, strError, fCheckMempool, pAssetContext))
                return state.DoS(100, error("%s: %s", __func__, strError), REJECT_INVALID,
                                 "bad-txns-issue-msgchannel-contextual-" + strError);
        } else if (tx.IsNewQualifierAsset()) {
            if (!fRestrictedAssetsDeployed)
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-qualifier-before-it-is-active", false, "", tx.GetHash());

            CNewAsset asset;
            std::string strAddress;
            if (!QualifierAssetFromTransaction(tx, asset, strAddress))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-qualifier-serialzation-failed", false, "", tx.GetHash());

            if (!ContextualCheckNewAsset(assetCache, asset, strError, fCheckMempool, pAssetContext))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-qualfier-contextual" + strError, false, "", tx.GetHash());

        } else if (tx.IsNewRestrictedAsset()) {
            if (!fRestrictedAssetsDeployed)
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-restricted-before-it-is-active", false, "", tx.GetHash());

            // Get asset data
            CNewAsset asset;
            std::string strAddress;
            if (!RestrictedAssetFromTransaction(tx, asset, strAddress))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-restricted-serialzation-failed", false, "", tx.GetHash());

            if (!ContextualCheckNewAsset(assetCache, asset, strError, fCheckMempool, pAssetContext))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-restricted-contextual" + strError, false, "", tx.GetHash());

            // Get verifier string
            CNullAssetTxVerifierString verifier;
            if (!tx.GetVerifierStringFromTx(verifier, strError))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-restricted-verifier-search-" + strError, false, "", tx.GetHash());

            // Check the verifier string against the destination address
            if (!ContextualCheckVerifierString(assetCache, verifier.verifier_string, AssetRestrictionAddressInTx(tx, strAddress, pAssetContext), strError, nullptr, fAssetAuthDeployed))
                return state.DoS(100, false, REJECT_INVALID, strError, false, "", tx.GetHash());

        } else {
            for (auto out : tx.vout) {
                int nType;
                bool _isOwner;
                if (out.scriptPubKey.IsAssetScript(nType, _isOwner, fMineable)) {
                    if (nType != TX_TRANSFER_ASSET) {
                        return state.DoS(100, false, REJECT_INVALID, "bad-txns-bad-asset-transaction", false, "", tx.GetHash());
                    }
                } else {
                    if (out.scriptPubKey.Find(OP_RVN_ASSET)) {
                        if (fRestrictedAssetsDeployed) {
                            if (out.scriptPubKey[0] != OP_RVN_ASSET) {
                                return state.DoS(100, false, REJECT_INVALID,
                                                 "bad-txns-op-rvn-asset-not-in-right-script-location", false, "", tx.GetHash());
                            }
                        } else {
                            return state.DoS(100, false, REJECT_INVALID, "bad-txns-bad-asset-script", false, "", tx.GetHash());
                        }
                    }
                }
            }
        }
    }

    for (const auto& outValue : totalOutputs) {
        if (!totalInputs.count(outValue.first)) {
            std::string errorMsg;
            errorMsg = strprintf("Bad Transaction - Trying to create outpoint for asset that you don't have: %s", outValue.first);
            return state.DoS(100, false, REJECT_INVALID, "bad-tx-inputs-outputs-mismatch " + errorMsg, false, "", tx.GetHash());
        }

        if (totalInputs.at(outValue.first) != outValue.second) {
            std::string errorMsg;
            errorMsg = strprintf("Bad Transaction - Assets would be burnt %s", outValue.first);
            return state.DoS(100, false, REJECT_INVALID, "bad-tx-inputs-outputs-mismatch " + errorMsg, false, "", tx.GetHash());
        }
    }

    // Check the input size and the output size
    if (totalOutputs.size() != totalInputs.size()) {
        return state.DoS(100, false, REJECT_INVALID, "bad-tx-asset-inputs-size-does-not-match-outputs-size", false, "", tx.GetHash());
    }
    return true;
}
