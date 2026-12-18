// Copyright (c) 2026 The Ravencoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef RAVEN_TEST_ASSET_TEST_HELPERS_H
#define RAVEN_TEST_ASSET_TEST_HELPERS_H

#include <assets/assets.h>
#include <assets/mineable.h>
#include <base58.h>
#include <chainparams.h>
#include <consensus/consensus.h>
#include <consensus/tx_verify.h>
#include <key.h>
#include <keystore.h>
#include <script/sign.h>
#include <test/test_raven.h>
#include <util.h>
#include <validation.h>

#include <map>
#include <string>
#include <vector>

/** Force all asset soft forks active in unit / chain tests. */
inline void ActivateAllAssetFeaturesForTest()
{
    SetAssetsActive(true);
    SetRip5AssetsActive(true);
    SetMineableAssetsActive(true);
    SetEnforcedValues(true);
    SetEnforcedCoinbase(true);
    SetTransferScriptsSizeActive(true);
    fAssetIndex = true;
}

/**
 * Reach real BIP9 activation of the asset deployments on a unit-test chain.
 *
 * ConnectBlock reads the deployment state of each block's parent, so the
 * Set*Active switches above only cover mempool and RPC paths. This shortens
 * the regtest windows of the asset deployments to 4 blocks (the next
 * fixture's SelectParams restores the defaults) and mines signalling blocks
 * until all of them are active. The RIP-25 PQ asset rules stay off unless
 * fPQAssets is set, since they refuse the classical outputs most tests build.
 */
inline void ActivateAssetDeploymentsOnChain(TestChain100Setup& chain, bool fMineable = true, bool fPQAssets = false)
{
    ActivateAllAssetFeaturesForTest();

    std::vector<Consensus::DeploymentPos> assetDeployments = {
        Consensus::DEPLOYMENT_ASSETS,
        Consensus::DEPLOYMENT_MSG_REST_ASSETS,
        Consensus::DEPLOYMENT_TRANSFER_SCRIPT_SIZE,
        Consensus::DEPLOYMENT_ENFORCE_VALUE,
        Consensus::DEPLOYMENT_COINBASE_ASSETS,
        Consensus::DEPLOYMENT_TRANSFER_OVERFLOW,
        Consensus::DEPLOYMENT_P2AH,
    };
    // Left at its regtest window when !fMineable, so it stays inactive.
    if (fMineable)
        assetDeployments.push_back(Consensus::DEPLOYMENT_MINEABLE_ASSETS);
    if (fPQAssets)
        assetDeployments.push_back(Consensus::DEPLOYMENT_PQ_ASSETS);
    Consensus::Params& consensus = const_cast<Consensus::Params&>(GetParams().GetConsensus());
    for (const auto pos : assetDeployments) {
        consensus.vDeployments[pos].nOverrideMinerConfirmationWindow = 4;
        consensus.vDeployments[pos].nOverrideRuleChangeActivationThreshold = 3;
    }
    if (fPQAssets) {
        consensus.vDeployments[Consensus::DEPLOYMENT_PQ_ASSETS].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_PQ_ASSETS].nTimeout = 999999999999LL;
    }

    const CScript coinbaseScript = CScript() << ToByteVector(chain.coinbaseKey.GetPubKey()) << OP_CHECKSIG;
    for (int i = 0; i <= 16; ++i) {
        bool fAllActive = true;
        {
            LOCK(cs_main);
            versionbitscache.Clear();
            for (const auto pos : assetDeployments)
                fAllActive &= VersionBitsState(chainActive.Tip(), consensus, pos, versionbitscache) == THRESHOLD_ACTIVE;
        }
        if (fAllActive)
            return;
        chain.coinbaseTxns.push_back(*chain.CreateAndProcessBlock({}, coinbaseScript).vtx[0]);
    }
    throw std::runtime_error("asset deployments did not activate on the test chain");
}

inline CScript MinerP2PKHScript(const CKey& key)
{
    return GetScriptForDestination(key.GetPubKey().GetID());
}

inline CScript AssetBurnScript(AssetType type)
{
    return GetScriptForDestination(DecodeDestination(GetBurnAddress(type)));
}

/** Signed regtest chain helper for asset regression tests. */
struct AssetChainHelper
{
    TestChain100Setup& chain;
    CScript miner;
    CBasicKeyStore keystore;
    int nextCoinbase;
    int nameSerial;

    std::map<std::string, COutPoint> ownerOutpoints;
    std::map<std::string, CMutableTransaction> issueTxByRoot;
    std::map<std::string, CMutableTransaction> ownerSourceTx;
    std::map<std::string, COutPoint> assetOutpoints;
    std::map<std::string, CAmount> heldAmounts;

    explicit AssetChainHelper(TestChain100Setup& setup)
        : chain(setup), miner(MinerP2PKHScript(setup.coinbaseKey)), nextCoinbase(0), nameSerial(0)
    {
        keystore.AddKey(setup.coinbaseKey);
    }

    std::string NextName(const std::string& prefix = "REG")
    {
        return strprintf("%s%04d", prefix, nameSerial++);
    }

    std::string MinerAddress() const
    {
        return EncodeDestination(chain.coinbaseKey.GetPubKey().GetID());
    }

    void RememberOwner(const std::string& root, const CMutableTransaction& tx, int vout)
    {
        ownerOutpoints[root] = COutPoint(tx.GetHash(), vout);
        ownerSourceTx[root] = tx;
    }

    void RememberAsset(const std::string& name, const CMutableTransaction& tx, int vout, CAmount amount)
    {
        assetOutpoints[name] = COutPoint(tx.GetHash(), vout);
        issueTxByRoot[name] = tx;
        heldAmounts[name] = amount;
    }

    void SignPrevout(CMutableTransaction& tx, unsigned int nIn, const CTransaction& prevTx) const
    {
        if (!SignSignature(keystore, prevTx, tx, nIn, SIGHASH_ALL))
            throw std::runtime_error("SignSignature failed");
    }

    void AppendCoinbaseInput(CMutableTransaction& tx)
    {
        if (nextCoinbase >= static_cast<int>(chain.coinbaseTxns.size()))
            throw std::runtime_error("out of coinbase txns");
        tx.vin.emplace_back(COutPoint(chain.coinbaseTxns[nextCoinbase].GetHash(), 0));
        ++nextCoinbase;
    }

    void AppendAssetInput(CMutableTransaction& tx, const COutPoint& out, const CMutableTransaction& prevTx)
    {
        tx.vin.emplace_back(out);
        SignPrevout(tx, tx.vin.size() - 1, prevTx);
    }

    uint256 SubmitBlock(const CMutableTransaction& tx)
    {
        chain.CreateAndProcessBlock({tx}, miner);
        return tx.GetHash();
    }

    CMutableTransaction BuildIssueRootTx(const std::string& root, CAmount qty = COIN)
    {
        CMutableTransaction tx;
        AppendCoinbaseInput(tx);
        CNewAsset asset(root, qty, 0, 1, 0, "");
        tx.vout.emplace_back(GetBurnAmount(AssetType::ROOT), AssetBurnScript(AssetType::ROOT));
        tx.vout.emplace_back(50 * COIN, miner);
        // Owner token immediately before the issue output. Change sits earlier.
        CScript ownerScript = miner;
        asset.ConstructOwnerTransaction(ownerScript);
        tx.vout.emplace_back(0, ownerScript);
        CScript assetScript = miner;
        asset.ConstructTransaction(assetScript);
        tx.vout.emplace_back(0, assetScript);
        SignPrevout(tx, 0, chain.coinbaseTxns[nextCoinbase - 1]);
        return tx;
    }

    std::string IssueRootOnChain(const std::string& root, CAmount qty = COIN)
    {
        CMutableTransaction tx = BuildIssueRootTx(root, qty);
        SubmitBlock(tx);
        RememberOwner(root, tx, 2);
        RememberAsset(root, tx, 3, qty);
        return root;
    }

    CMutableTransaction BuildIssueSubTx(const std::string& root, const std::string& subName, CAmount qty = COIN)
    {
        const CMutableTransaction ownerPrev = ownerSourceTx.at(root);
        CMutableTransaction tx;
        tx.vin.emplace_back(ownerOutpoints.at(root));
        AppendCoinbaseInput(tx);
        CNewAsset asset(subName, qty, 0, 1, 0, "");
        tx.vout.emplace_back(GetBurnAmount(AssetType::SUB), AssetBurnScript(AssetType::SUB));
        CAssetTransfer parentOwner(root + OWNER_TAG, OWNER_ASSET_AMOUNT);
        CScript parentScript = miner;
        parentOwner.ConstructTransaction(parentScript);
        tx.vout.emplace_back(0, parentScript);
        tx.vout.emplace_back(50 * COIN, miner);
        CScript ownerScript = miner;
        asset.ConstructOwnerTransaction(ownerScript);
        tx.vout.emplace_back(0, ownerScript);
        CScript assetScript = miner;
        asset.ConstructTransaction(assetScript);
        tx.vout.emplace_back(0, assetScript);
        SignPrevout(tx, 0, ownerPrev);
        SignPrevout(tx, 1, chain.coinbaseTxns[nextCoinbase - 1]);
        RememberOwner(root, tx, 1);
        return tx;
    }

    CMutableTransaction BuildIssueUniqueTx(const std::string& root, const std::string& uniqueName)
    {
        const CMutableTransaction ownerPrev = ownerSourceTx.at(root);
        CMutableTransaction tx;
        tx.vin.emplace_back(ownerOutpoints.at(root));
        AppendCoinbaseInput(tx);
        CNewAsset unique(uniqueName, 1 * COIN, 0, 0, 0, "");
        tx.vout.emplace_back(GetBurnAmount(AssetType::UNIQUE), AssetBurnScript(AssetType::UNIQUE));
        CAssetTransfer parentOwner(root + OWNER_TAG, OWNER_ASSET_AMOUNT);
        CScript parentScript = miner;
        parentOwner.ConstructTransaction(parentScript);
        tx.vout.emplace_back(0, parentScript);
        tx.vout.emplace_back(50 * COIN, miner);
        CScript uniqueScript = miner;
        unique.ConstructTransaction(uniqueScript);
        tx.vout.emplace_back(0, uniqueScript);
        SignPrevout(tx, 0, ownerPrev);
        SignPrevout(tx, 1, chain.coinbaseTxns[nextCoinbase - 1]);
        RememberOwner(root, tx, 1);
        return tx;
    }

    CMutableTransaction BuildIssueQualifierTx(const std::string& qualName, CAmount qty = 5 * COIN)
    {
        CMutableTransaction tx;
        AppendCoinbaseInput(tx);
        CNewAsset qual(qualName, qty, 0, 0, 0, "");
        tx.vout.emplace_back(GetBurnAmount(AssetType::QUALIFIER), AssetBurnScript(AssetType::QUALIFIER));
        tx.vout.emplace_back(50 * COIN, miner);
        CScript qualScript = miner;
        qual.ConstructTransaction(qualScript);
        tx.vout.emplace_back(0, qualScript);
        SignPrevout(tx, 0, chain.coinbaseTxns[nextCoinbase - 1]);
        RememberAsset(qualName, tx, 2, qty);
        return tx;
    }

    CMutableTransaction BuildIssueSubQualifierTx(const std::string& parentQual, const std::string& subQual)
    {
        const CMutableTransaction parentPrev = issueTxByRoot.at(parentQual);
        const CAmount parentAmt = heldAmounts.at(parentQual);
        CMutableTransaction tx;
        tx.vin.emplace_back(assetOutpoints.at(parentQual));
        AppendCoinbaseInput(tx);
        CNewAsset qual(subQual, 5 * COIN, 0, 0, 0, "");
        tx.vout.emplace_back(GetBurnAmount(AssetType::SUB_QUALIFIER), AssetBurnScript(AssetType::SUB_QUALIFIER));
        CAssetTransfer parentTransfer(parentQual, parentAmt);
        CScript parentScript = miner;
        parentTransfer.ConstructTransaction(parentScript);
        tx.vout.emplace_back(0, parentScript);
        tx.vout.emplace_back(50 * COIN, miner);
        CScript qualScript = miner;
        qual.ConstructTransaction(qualScript);
        tx.vout.emplace_back(0, qualScript);
        SignPrevout(tx, 0, parentPrev);
        SignPrevout(tx, 1, chain.coinbaseTxns[nextCoinbase - 1]);
        RememberAsset(parentQual, tx, 1, parentAmt);
        return tx;
    }

    CMutableTransaction BuildIssueRestrictedTx(const std::string& root, const std::string& restrictedName,
                                               const std::string& verifier = "true")
    {
        const CMutableTransaction ownerPrev = ownerSourceTx.at(root);
        CMutableTransaction tx;
        tx.vin.emplace_back(ownerOutpoints.at(root));
        AppendCoinbaseInput(tx);
        CNewAsset restricted(restrictedName, 5 * COIN, 0, 0, 0, "");
        tx.vout.emplace_back(GetBurnAmount(AssetType::RESTRICTED), AssetBurnScript(AssetType::RESTRICTED));
        CAssetTransfer rootOwner(root + OWNER_TAG, OWNER_ASSET_AMOUNT);
        CScript rootOwnerScript = miner;
        rootOwner.ConstructTransaction(rootOwnerScript);
        tx.vout.emplace_back(0, rootOwnerScript);
        CScript verifierScript;
        CNullAssetTxVerifierString verifierData(verifier);
        verifierData.ConstructTransaction(verifierScript);
        tx.vout.emplace_back(0, verifierScript);
        tx.vout.emplace_back(50 * COIN, miner);
        CScript assetScript = miner;
        restricted.ConstructTransaction(assetScript);
        tx.vout.emplace_back(0, assetScript);
        SignPrevout(tx, 0, ownerPrev);
        SignPrevout(tx, 1, chain.coinbaseTxns[nextCoinbase - 1]);
        RememberOwner(root, tx, 1);
        return tx;
    }

    CMutableTransaction BuildIssueMsgChannelTx(const std::string& root, const std::string& channelName)
    {
        const CMutableTransaction ownerPrev = ownerSourceTx.at(root);
        CMutableTransaction tx;
        tx.vin.emplace_back(ownerOutpoints.at(root));
        AppendCoinbaseInput(tx);
        CNewAsset channel(channelName, 1 * COIN, 0, 0, 0, "");
        tx.vout.emplace_back(GetBurnAmount(AssetType::MSGCHANNEL), AssetBurnScript(AssetType::MSGCHANNEL));
        CAssetTransfer rootOwner(root + OWNER_TAG, OWNER_ASSET_AMOUNT);
        CScript rootOwnerScript = miner;
        rootOwner.ConstructTransaction(rootOwnerScript);
        tx.vout.emplace_back(0, rootOwnerScript);
        tx.vout.emplace_back(50 * COIN, miner);
        CScript channelScript = miner;
        channel.ConstructTransaction(channelScript);
        tx.vout.emplace_back(0, channelScript);
        SignPrevout(tx, 0, ownerPrev);
        SignPrevout(tx, 1, chain.coinbaseTxns[nextCoinbase - 1]);
        RememberOwner(root, tx, 1);
        return tx;
    }

    CMutableTransaction BuildReissueTx(const std::string& root, CAmount addQty)
    {
        const CMutableTransaction ownerPrev = ownerSourceTx.at(root);
        CMutableTransaction tx;
        tx.vin.emplace_back(ownerOutpoints.at(root));
        AppendCoinbaseInput(tx);
        tx.vout.emplace_back(GetReissueAssetBurnAmount(), GetScriptForDestination(
            DecodeDestination(GetParams().ReissueAssetBurnAddress())));
        tx.vout.emplace_back(50 * COIN, miner);
        CAssetTransfer ownerReturn(root + OWNER_TAG, OWNER_ASSET_AMOUNT);
        CScript ownerScript = miner;
        ownerReturn.ConstructTransaction(ownerScript);
        tx.vout.emplace_back(0, ownerScript);
        CReissueAsset reissue(root, addQty, 0, 0, "");
        CScript reissueScript = miner;
        reissue.ConstructTransaction(reissueScript);
        tx.vout.emplace_back(0, reissueScript);
        SignPrevout(tx, 0, ownerPrev);
        SignPrevout(tx, 1, chain.coinbaseTxns[nextCoinbase - 1]);
        RememberOwner(root, tx, 2);
        return tx;
    }

    CMutableTransaction BuildTransferTx(const COutPoint& assetIn, const CMutableTransaction& prevIssueTx,
                                        const std::string& assetName, CAmount amount, const CScript& dest)
    {
        CMutableTransaction tx;
        tx.vin.emplace_back(assetIn);
        CAssetTransfer xfer(assetName, amount);
        CScript outScript = dest;
        xfer.ConstructTransaction(outScript);
        tx.vout.emplace_back(0, outScript);
        SignPrevout(tx, 0, prevIssueTx);
        return tx;
    }

    /**
     * Open a schedule directly. A schedule transaction needs the PQ asset rules,
     * which these classical chains leave off. mineable_tests.cpp covers those.
     */
    void RegisterMineableSchedule(const CIssueMineable& issue)
    {
        CMineableSchedule schedule;
        schedule.strRootAsset = issue.strRootAsset;
        schedule.strMineableAsset = issue.strMineableAsset;
        schedule.nTotalQty = issue.nTotalQty;
        schedule.nPerBlock = issue.nPerBlock;
        schedule.nNthBlock = issue.nNthBlock;
        schedule.nResumeHeight = chainActive.Height();
        schedule.fActive = true;
        schedule.fAllowExtension = issue.fAllowExtension;
        schedule.nMaxTotalQty = issue.nMaxTotalQty > 0 ? issue.nMaxTotalQty : issue.nTotalQty;
        if (!pmineablecache->WriteSchedule(schedule) ||
            !passets->AddNewAsset(CNewAsset(issue.strMineableAsset, 0, issue.nUnits, 0, 0, ""),
                                  GetParams().GlobalBurnAddress(), chainActive.Height(), uint256()))
            throw std::runtime_error("failed to register a mineable schedule");
    }

    void MineBlocks(int n)
    {
        for (int i = 0; i < n; ++i)
            chain.CreateAndProcessBlock({}, miner);
    }

    void ClaimMineable(const std::string& mineableAsset)
    {
        CMineableSchedule live;
        pmineablecache->ReadSchedule(mineableAsset, live);
        live.UpdateMaturity(chainActive.Height() + 1);
        const CAmount amt = live.GetAccruedAmount();
        if (amt <= 0)
            return;
        std::map<std::string, CAmount> claims;
        claims[mineableAsset] = amt;
        chain.CreateAndProcessBlockWithMineableClaims({}, miner, claims);
    }
};

#endif // RAVEN_TEST_ASSET_TEST_HELPERS_H
