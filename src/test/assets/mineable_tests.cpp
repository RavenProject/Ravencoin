// Copyright (c) 2026 The Ravencoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <assets/assets.h>
#include <assets/mineable.h>
#include <assets/mineabledb.h>

#include <test/assets/asset_test_helpers.h>
#include <test/test_raven.h>

#include <boost/test/unit_test.hpp>

#include <amount.h>
#include <base58.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <utilstrencodings.h>
#include <script/standard.h>
#include <validation.h>
#include <key.h>
#include <script/sign.h>
#include <keystore.h>
#include <util.h>

#include <limits>
#include <map>
#include <vector>

namespace {

CMineableSchedule MakeSchedule(const std::string& root, CAmount total, CAmount perBlock, int nth,
                               int startHeight = 100, bool allowExt = false, CAmount maxQty = 0)
{
    CMineableSchedule s;
    s.strRootAsset = root;
    s.strMineableAsset = MineableAssetNameFromRoot(root);
    s.nTotalQty = total;
    s.nPerBlock = perBlock;
    s.nNthBlock = nth;
    s.nFundAmt = 0;
    s.nUnits = 0;
    s.nHasIPFS = 0;
    s.nResumeHeight = startHeight;
    s.nMaturedPeriods = 0;
    s.nClaimedPeriods = 0;
    s.nTotalMinted = 0;
    s.fActive = true;
    s.fAllowExtension = allowExt;
    s.nMaxTotalQty = maxQty > 0 ? maxQty : total;
    return s;
}

CScript MinerScript(const CKey& key)
{
    // Asset payloads are recognized only when OP_RVN_ASSET sits at index 25,
    // which is the P2PKH prefix. A bare CHECKSIG script hides the payload.
    return GetScriptForDestination(key.GetPubKey().GetID());
}

CScript IssueBurnScript()
{
    return GetScriptForDestination(DecodeDestination(GetParams().IssueAssetBurnAddress()));
}

/** The P2AH-held output of a root's fund share. */
CScript FundClaimScript(const std::string& root, const std::string& asset, CAmount amount)
{
    CScript legacy = GetScriptForDestination(CKeyID(uint160()));
    CAssetTransfer(asset, amount).ConstructTransaction(legacy);
    CScript held;
    BOOST_REQUIRE(BuildPQOnlyAssetScript(legacy, GetMineableFundProgram(root), held, 4));
    return held;
}

/** OP_1 OP_4 <Hash160(fund program)> OP_DROP OP_DROP */
CScript FundPrefix(const std::string& root)
{
    const uint256 program = GetMineableFundProgram(root);
    return CScript() << OP_1 << OP_4 << ToByteVector(Hash160(program.begin(), program.end())) << OP_DROP << OP_DROP;
}

/**
 * End-to-end chain helper with the PQ asset rules on: enumerates assets and signs
 * transactions. Assets sit at a PQ script holder whose witness script is OP_TRUE, so
 * a move needs its anchor, a v3 coin, but no ML-DSA signature.
 */
struct MineableChainHelper
{
    TestChain100Setup& chain;
    CScript miner;
    CBasicKeyStore keystore;
    int nextCoinbase;
    int assetSerial;
    CScript witnessScript;
    uint256 holderProgram;
    std::vector<COutPoint> anchors;
    std::map<std::string, COutPoint> ownerOutpoints;
    std::map<std::string, CMutableTransaction> rootIssueTxs;

    explicit MineableChainHelper(TestChain100Setup& setup)
        : chain(setup), miner(GetScriptForDestination(setup.coinbaseKey.GetPubKey().GetID())), nextCoinbase(0), assetSerial(0)
    {
        keystore.AddKey(setup.coinbaseKey);
        witnessScript = CScript() << OP_TRUE;
        CSHA256().Write(witnessScript.data(), witnessScript.size()).Finalize(holderProgram.begin());

        CMutableTransaction fund;
        AppendCoinbaseInput(fund);
        for (int i = 0; i < 60; ++i)
            fund.vout.emplace_back(COIN, CScript() << OP_3 << ToByteVector(holderProgram));
        SignPrevout(fund, 0, chain.coinbaseTxns[nextCoinbase - 1]);
        chain.CreateAndProcessBlock({fund}, miner);
        for (size_t i = 0; i < fund.vout.size(); ++i)
            anchors.emplace_back(fund.GetHash(), i);
    }

    std::string NextRootName()
    {
        return strprintf("MINE%04d", assetSerial++);
    }

    void SignPrevout(CMutableTransaction& tx, unsigned int nIn, const CTransaction& prevTx) const
    {
        BOOST_REQUIRE(SignSignature(keystore, prevTx, tx, nIn, SIGHASH_ALL));
    }

    void AppendCoinbaseInput(CMutableTransaction& tx)
    {
        BOOST_REQUIRE(nextCoinbase < static_cast<int>(chain.coinbaseTxns.size()));
        tx.vin.emplace_back(COutPoint(chain.coinbaseTxns[nextCoinbase].GetHash(), 0));
        ++nextCoinbase;
    }

    /** The holder's witness input, without which its assets can't move. */
    void AppendAnchor(CMutableTransaction& tx)
    {
        BOOST_REQUIRE(!anchors.empty());
        tx.vin.emplace_back(anchors.back());
        anchors.pop_back();
        tx.vin.back().scriptWitness.stack = {std::vector<unsigned char>(witnessScript.begin(), witnessScript.end())};
    }

    /** A classical asset script rewritten as held by the PQ script holder. */
    CScript Protect(const CScript& legacy) const
    {
        CScript held;
        BOOST_REQUIRE(BuildPQOnlyAssetScript(legacy, holderProgram, held, 3));
        return held;
    }

    /** RVN paid to the PQ script holder. In a transaction that pays it assets, the first one is their pin. */
    CScript HolderNative() const
    {
        return CScript() << OP_3 << ToByteVector(holderProgram);
    }

    CScript HeldTransfer(const std::string& name, CAmount amount) const
    {
        CScript legacy = miner;
        CAssetTransfer(name, amount).ConstructTransaction(legacy);
        return Protect(legacy);
    }

    /** OP_1 OP_3 <Hash160(program)> OP_DROP OP_DROP */
    CScript HolderPrefix() const
    {
        return CScript() << OP_1 << OP_3 << ToByteVector(Hash160(holderProgram.begin(), holderProgram.end())) << OP_DROP << OP_DROP;
    }

    CMutableTransaction BuildIssueRootAssetTx(const std::string& rootName, CAmount qty = COIN)
    {
        CMutableTransaction tx;
        AppendCoinbaseInput(tx);
        CNewAsset asset(rootName, qty, 0, 1, 0, "");
        tx.vout.emplace_back(GetIssueAssetBurnAmount(), IssueBurnScript());
        tx.vout.emplace_back(50 * COIN, HolderNative()); // change at the holder pins its assets
        // Owner token must be the output immediately before the issue output.
        CScript ownerScript = miner;
        asset.ConstructOwnerTransaction(ownerScript);
        tx.vout.emplace_back(0, Protect(ownerScript));
        CScript assetScript = miner;
        asset.ConstructTransaction(assetScript);
        tx.vout.emplace_back(0, Protect(assetScript));
        SignPrevout(tx, 0, chain.coinbaseTxns[nextCoinbase - 1]);
        return tx;
    }

    uint256 IssueRootOnChain(const std::string& rootName, CAmount qty = COIN)
    {
        CMutableTransaction tx = BuildIssueRootAssetTx(rootName, qty);
        chain.CreateAndProcessBlock({tx}, miner);
        // burn, change, owner, issue. The owner token is vout 2.
        ownerOutpoints[rootName] = COutPoint(tx.GetHash(), 2);
        rootIssueTxs[rootName] = tx;
        return tx.GetHash();
    }

    CMutableTransaction BuildIssueMineableTx(const CIssueMineable& issue)
    {
        // Opening a schedule moves the root owner token: burn, change,
        // owner, issue. The owner token is vout 2.
        CMutableTransaction tx;
        tx.vin.emplace_back(ownerOutpoints.at(issue.strRootAsset));
        AppendAnchor(tx);
        AppendCoinbaseInput(tx);
        const CAmount burn = CalculateMineableIssuanceCost(issue);
        tx.vout.emplace_back(burn, IssueBurnScript());
        tx.vout.emplace_back(50 * COIN, HolderNative()); // change at the holder pins its assets
        tx.vout.emplace_back(0, HeldTransfer(issue.strRootAsset + OWNER_TAG, OWNER_ASSET_AMOUNT));
        CScript mineScript = issue.nFundAmt > 0 ? FundPrefix(issue.strRootAsset) : HolderPrefix();
        issue.ConstructTransaction(mineScript);
        tx.vout.emplace_back(0, mineScript);
        SignPrevout(tx, 2, chain.coinbaseTxns[nextCoinbase - 1]);
        return tx;
    }

    void RememberMineableIssue(const CIssueMineable& issue, const CMutableTransaction& tx)
    {
        ownerOutpoints[issue.strRootAsset] = COutPoint(tx.GetHash(), 2);
        rootIssueTxs[issue.strRootAsset] = tx;
    }

    CIssueMineable DefaultIssueParams(const std::string& root, CAmount total, CAmount perBlock, int nth,
                                      bool allowExt = false, CAmount maxQty = 0)
    {
        CIssueMineable issue;
        issue.strRootAsset = root;
        issue.strMineableAsset = MineableAssetNameFromRoot(root);
        issue.nTotalQty = total;
        issue.nPerBlock = perBlock;
        issue.nNthBlock = nth;
        issue.nFundAmt = 0;
        issue.nUnits = 0;
        issue.nHasIPFS = 0;
        issue.fAllowExtension = allowExt;
        issue.nMaxTotalQty = maxQty;
        return issue;
    }

    uint256 IssueMineableOnChain(const CIssueMineable& issue)
    {
        CMutableTransaction tx = BuildIssueMineableTx(issue);
        chain.CreateAndProcessBlock({tx}, miner);
        RememberMineableIssue(issue, tx);
        return tx.GetHash();
    }

    std::string IssueRootAndMineableOnChain(CAmount total = 400 * COIN, CAmount perBlock = 100 * COIN,
                                            int nth = 4, bool allowExt = false, CAmount maxQty = 0)
    {
        const std::string root = NextRootName();
        IssueRootOnChain(root);
        CIssueMineable issue = DefaultIssueParams(root, total, perBlock, nth, allowExt, maxQty);
        IssueMineableOnChain(issue);
        return root;
    }

    CMutableTransaction BuildReissueMineableTx(const CReissueMineableSchedule& reissue,
                                               const CMineableSchedule& schedule)
    {
        CMutableTransaction tx;
        tx.vin.emplace_back(ownerOutpoints.at(schedule.strRootAsset));
        AppendAnchor(tx);
        AppendCoinbaseInput(tx);
        tx.vout.emplace_back(CalculateMineableExtensionCost(schedule, reissue.nAddQty), IssueBurnScript());
        tx.vout.emplace_back(0, HeldTransfer(schedule.strRootAsset + OWNER_TAG, OWNER_ASSET_AMOUNT));
        tx.vout.emplace_back(50 * COIN, HolderNative()); // change at the holder pins its assets
        CScript reissueScript = schedule.nFundAmt > 0 ? FundPrefix(schedule.strRootAsset) : HolderPrefix();
        reissue.ConstructTransaction(reissueScript);
        tx.vout.emplace_back(0, reissueScript);
        SignPrevout(tx, 2, chain.coinbaseTxns[nextCoinbase - 1]);
        return tx;
    }

    void ReissueOnChain(const std::string& root, const CReissueMineableSchedule& reissue)
    {
        CMineableSchedule schedule;
        pmineablecache->ReadSchedule(MineableAssetNameFromRoot(root), schedule);
        CMutableTransaction tx = BuildReissueMineableTx(reissue, schedule);
        chain.CreateAndProcessBlock({tx}, miner);
        ownerOutpoints[root] = COutPoint(tx.GetHash(), 1);
        rootIssueTxs[root] = tx;
    }

    void MineBlocks(int n)
    {
        for (int i = 0; i < n; ++i)
            chain.CreateAndProcessBlock({}, miner);
    }

    CAmount AccruedForAsset(const std::string& mineableAsset, int atHeight = -1) const
    {
        CMineableSchedule live;
        pmineablecache->ReadSchedule(mineableAsset, live);
        const int height = atHeight >= 0 ? atHeight : chainActive.Height();
        live.UpdateMaturity(height);
        return live.GetAccruedAmount();
    }

    /** What a claim of this schedule in the next block has to pay. */
    void AppendClaimOutputs(const std::string& mineableAsset, std::vector<CTxOut>& outputs) const
    {
        CMineableSchedule live;
        pmineablecache->ReadSchedule(mineableAsset, live);
        live.UpdateMaturity(chainActive.Height() + 1);
        if (live.GetAccruedMinerAmount() > 0)
            outputs.emplace_back(0, HeldTransfer(mineableAsset, live.GetAccruedMinerAmount()));
        if (live.GetAccruedFundAmount() > 0)
            outputs.emplace_back(0, FundClaimScript(live.strRootAsset, mineableAsset, live.GetAccruedFundAmount()));
    }

    void ClaimAssets(const std::vector<std::string>& assets)
    {
        std::vector<CTxOut> outputs;
        for (const auto& asset : assets)
            AppendClaimOutputs(asset, outputs);
        BOOST_REQUIRE(!outputs.empty());
        outputs.emplace_back(0, HolderNative()); // the claims' pin; the reward output already holds the whole subsidy
        chain.CreateAndProcessBlockWithCoinbaseOutputs({}, miner, outputs);
    }

    void ClaimAsset(const std::string& mineableAsset)
    {
        ClaimAssets({mineableAsset});
    }

    /** Undo blocks back to, and including, this one. */
    void InvalidateFrom(CBlockIndex* block)
    {
        CValidationState state;
        {
            LOCK(cs_main);
            BOOST_REQUIRE_MESSAGE(InvalidateBlock(state, GetParams(), block), FormatStateMessage(state));
        }
        BOOST_REQUIRE(ActivateBestChain(state, GetParams()));
    }

    void Reconsider(CBlockIndex* block)
    {
        {
            LOCK(cs_main);
            ResetBlockFailureFlags(block);
        }
        CValidationState state;
        BOOST_REQUIRE(ActivateBestChain(state, GetParams()));
    }
};

CMutableTransaction BuildReissueMineableTx(const CReissueMineableSchedule& reissue, CAmount burn,
                                           const CScript& destScript, const std::string& rootAsset = "")
{
    CMutableTransaction tx;
    if (burn > 0) {
        tx.vout.emplace_back(burn, GetScriptForDestination(
            DecodeDestination(GetParams().IssueAssetBurnAddress())));
    }
    if (!rootAsset.empty()) {
        CAssetTransfer ownerReturn(rootAsset + OWNER_TAG, OWNER_ASSET_AMOUNT);
        CScript ownerScript = destScript;
        ownerReturn.ConstructTransaction(ownerScript);
        tx.vout.emplace_back(0, ownerScript);
    }
    CScript script = destScript;
    reissue.ConstructTransaction(script);
    tx.vout.emplace_back(0, script);
    return tx;
}

void RegisterScheduleOnChain(CMineableSchedule schedule)
{
    BOOST_REQUIRE(pmineabledb != nullptr);
    BOOST_REQUIRE(pmineablecache->WriteSchedule(schedule));
    CNewAsset asset(schedule.strMineableAsset, 0, schedule.nUnits, 0, schedule.nHasIPFS, schedule.strIPFSHash);
    if (!passets->CheckIfAssetExists(schedule.strMineableAsset)) {
        BOOST_REQUIRE(passets->AddNewAsset(asset, GetParams().GlobalBurnAddress(), schedule.nResumeHeight, uint256()));
    }
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(mineable_tests, TestingSetup)

BOOST_AUTO_TEST_CASE(mineable_accrual_math)
{
    ActivateAllAssetFeaturesForTest();
    CMineableSchedule s = MakeSchedule("ROOTA", 1000 * COIN, 100 * COIN, 10, 100);
    s.UpdateMaturity(110);
    BOOST_CHECK_EQUAL(s.nMaturedPeriods, 1);
    BOOST_CHECK_EQUAL(s.GetAccruedAmount(), 100 * COIN);

    s.UpdateMaturity(130);
    BOOST_CHECK_EQUAL(s.nMaturedPeriods, 3);
    BOOST_CHECK_EQUAL(s.GetAccruedAmount(), 300 * COIN);

    s.nClaimedPeriods = 1;
    BOOST_CHECK_EQUAL(s.GetAccruedAmount(), 200 * COIN);

    s.nTotalMinted = 900 * COIN;
    BOOST_CHECK_EQUAL(s.GetAccruedAmount(), 100 * COIN);
}

BOOST_AUTO_TEST_CASE(mineable_delayed_claim_accrual)
{
    ActivateAllAssetFeaturesForTest();
    CMineableSchedule s = MakeSchedule("ROOTB", 500 * COIN, 50 * COIN, 5, 200);
    s.UpdateMaturity(220);
    BOOST_CHECK_EQUAL(s.nMaturedPeriods, 4);
    s.UpdateMaturity(235);
    BOOST_CHECK_EQUAL(s.nMaturedPeriods, 7);
    BOOST_CHECK_EQUAL(s.GetAccruedAmount(), 7 * 50 * COIN);
    s.nClaimedPeriods = 0;
    BOOST_CHECK_EQUAL(s.GetAccruedAmount(), 350 * COIN);
}

BOOST_AUTO_TEST_CASE(mineable_extension_cost_add_qty)
{
    CMineableSchedule s = MakeSchedule("ROOTC", 1000 * COIN, 100 * COIN, 10);
    const CAmount cost = CalculateMineableExtensionCost(s, 200 * COIN);
    BOOST_CHECK_EQUAL(cost, 2 * MINEABLE_COST_PER_PERIOD);
}

BOOST_AUTO_TEST_CASE(mineable_extension_reject_subtractive)
{
    CMineableSchedule s = MakeSchedule("ROOTF", 1000 * COIN, 100 * COIN, 10, 100, true, 2000 * COIN);
    std::string err;
    BOOST_CHECK(!ApplyScheduleExtension(s, 0, 110, err));
    BOOST_CHECK(!ApplyScheduleExtension(s, -100 * COIN, 110, err));
    BOOST_CHECK_EQUAL(s.nTotalQty, 1000 * COIN);

    CMineableSchedule capped = MakeSchedule("ROOTF2", 1000 * COIN, 100 * COIN, 10, 100, true, 1100 * COIN);
    BOOST_CHECK(!ApplyScheduleExtension(capped, 200 * COIN, 110, err));
}

BOOST_AUTO_TEST_CASE(mineable_extension_hard_cap)
{
    CMineableSchedule s = MakeSchedule("ROOTG", 500 * COIN, 50 * COIN, 5, 100, true, 600 * COIN);
    std::string err;
    BOOST_CHECK(ApplyScheduleExtension(s, 100 * COIN, 110, err));
    BOOST_CHECK_EQUAL(s.nTotalQty, 600 * COIN);
    BOOST_CHECK(!ApplyScheduleExtension(s, 50 * COIN, 110, err));
}

BOOST_AUTO_TEST_CASE(mineable_extension_not_editable_by_default)
{
    CMineableSchedule s = MakeSchedule("ROOTH", 500 * COIN, 50 * COIN, 5);
    BOOST_CHECK(!s.fAllowExtension);
    CMineableAssetsDB db(1 << 16, true, true);
    db.WriteSchedule(s);

    CReissueMineableSchedule reissue;
    reissue.strMineableAsset = s.strMineableAsset;
    reissue.nAddQty = 50 * COIN;
    std::string err;
    BOOST_CHECK(!ContextualCheckReissueMineableSchedule(nullptr, db, reissue, "", err));
}

BOOST_AUTO_TEST_CASE(mineable_extension_pay_as_you_go)
{
    CMineableSchedule s = MakeSchedule("ROOTI", 500 * COIN, 50 * COIN, 5, 100, true, 2000 * COIN);
    CAmount first = CalculateMineableExtensionCost(s, 100 * COIN);
    std::string err;
    ApplyScheduleExtension(s, 100 * COIN, 110, err);
    CAmount second = CalculateMineableExtensionCost(s, 150 * COIN);
    BOOST_CHECK_EQUAL(first, 2 * MINEABLE_COST_PER_PERIOD);
    BOOST_CHECK_EQUAL(second, 3 * MINEABLE_COST_PER_PERIOD);
}

BOOST_AUTO_TEST_CASE(mineable_db_persistence_restart)
{
    CMineableSchedule s = MakeSchedule("ROOTJ", 800 * COIN, 80 * COIN, 8, 50, true, 1600 * COIN);
    s.nMaturedPeriods = 3;
    s.nClaimedPeriods = 1;

    CMineableAssetsDB db(1 << 16, true, true);
    BOOST_CHECK(db.WriteSchedule(s));
    db.Flush();

    CMineableSchedule loaded;
    BOOST_CHECK(db.ReadSchedule(s.strMineableAsset, loaded));
    BOOST_CHECK_EQUAL(loaded.nTotalQty, s.nTotalQty);
    BOOST_CHECK_EQUAL(loaded.nMaturedPeriods, 3);
    BOOST_CHECK_EQUAL(loaded.nClaimedPeriods, 1);
    BOOST_CHECK(loaded.fAllowExtension);
    BOOST_CHECK_EQUAL(loaded.nMaxTotalQty, 1600 * COIN);
}

BOOST_AUTO_TEST_CASE(mineable_coinbase_claim_validation)
{
    ActivateAllAssetFeaturesForTest();
    CMineableSchedule s = MakeSchedule("ROOTK", 300 * COIN, 100 * COIN, 5, chainActive.Height() - 10);
    RegisterScheduleOnChain(s);

    const int h = chainActive.Height() + 1;
    ProcessMineableMaturityAtHeight(h, *pmineablecache);

    CMineableSchedule updated;
    pmineablecache->ReadSchedule(s.strMineableAsset, updated);
    updated.UpdateMaturity(h);
    const CAmount accrued = updated.GetAccruedAmount();
    BOOST_CHECK(accrued > 0);

    CMutableTransaction coinbase;
    coinbase.vin.emplace_back(COutPoint(uint256(), (uint32_t)-1));
    CKey key;
    key.MakeNewKey(true);
    CScript miner = MinerScript(key);
    CAssetTransfer claim(s.strMineableAsset, accrued);
    CScript claimScript = miner;
    claim.ConstructTransaction(claimScript);
    coinbase.vout.emplace_back(0, claimScript);

    CValidationState state;
    BOOST_CHECK(ValidateMineableCoinbaseClaims(coinbase, h, passets, *pmineablecache, state));

    CAssetTransfer badClaim(s.strMineableAsset, accrued - COIN);
    CMutableTransaction badCoinbase;
    badCoinbase.vin.emplace_back(COutPoint(uint256(), (uint32_t)-1));
    CScript badScript = miner;
    badClaim.ConstructTransaction(badScript);
    badCoinbase.vout.emplace_back(0, badScript);
    CValidationState badState;
    BOOST_CHECK(!ValidateMineableCoinbaseClaims(badCoinbase, h, passets, *pmineablecache, badState));
}

BOOST_AUTO_TEST_CASE(mineable_coinbase_duplicate_miner_claim)
{
    ActivateAllAssetFeaturesForTest();
    CMineableSchedule s = MakeSchedule("DUPD", 200 * COIN, 100 * COIN, 2, chainActive.Height() - 10);
    RegisterScheduleOnChain(s);
    const int h = chainActive.Height() + 1;
    ProcessMineableMaturityAtHeight(h, *pmineablecache);

    CMineableSchedule updated;
    pmineablecache->ReadSchedule(s.strMineableAsset, updated);
    updated.UpdateMaturity(h);
    const CAmount amt = updated.GetAccruedAmount();

    CKey key;
    key.MakeNewKey(true);
    CScript miner = MinerScript(key);
    CMutableTransaction coinbase;
    coinbase.vin.emplace_back(COutPoint(uint256(), (uint32_t)-1));
    for (int i = 0; i < 2; ++i) {
        CAssetTransfer claim(s.strMineableAsset, amt / 2);
        CScript claimScript = miner;
        claim.ConstructTransaction(claimScript);
        coinbase.vout.emplace_back(0, claimScript);
    }
    CValidationState state;
    BOOST_CHECK(!ValidateMineableCoinbaseClaims(coinbase, h, passets, *pmineablecache, state));
}

BOOST_AUTO_TEST_CASE(mineable_coinbase_zero_accrued_rejected)
{
    ActivateAllAssetFeaturesForTest();
    CMineableSchedule s = MakeSchedule("ZERO", 100 * COIN, 50 * COIN, 50, chainActive.Height() + 100);
    RegisterScheduleOnChain(s);
    const int h = chainActive.Height() + 1;

    CKey key;
    key.MakeNewKey(true);
    CScript miner = MinerScript(key);
    CMutableTransaction coinbase;
    coinbase.vin.emplace_back(COutPoint(uint256(), (uint32_t)-1));
    CAssetTransfer claim(s.strMineableAsset, 50 * COIN);
    CScript claimScript = miner;
    claim.ConstructTransaction(claimScript);
    coinbase.vout.emplace_back(0, claimScript);

    CValidationState state;
    BOOST_CHECK(!ValidateMineableCoinbaseClaims(coinbase, h, passets, *pmineablecache, state));
}

BOOST_AUTO_TEST_CASE(mineable_issue_script_roundtrip)
{
    CIssueMineable issue;
    issue.strRootAsset = "ROUNDROOT";
    issue.strMineableAsset = MineableAssetNameFromRoot(issue.strRootAsset);
    issue.nTotalQty = 1000 * COIN;
    issue.nPerBlock = 100 * COIN;
    issue.nNthBlock = 10;
    issue.nUnits = 0;

    CScript dest = GetScriptForDestination(DecodeDestination(GetParams().GlobalBurnAddress()));
    issue.ConstructTransaction(dest);
    BOOST_CHECK(dest.IsIssueMineableAsset());

    CIssueMineable issue2 = issue;
    CKey key;
    key.MakeNewKey(true);
    CScript miner = MinerScript(key);
    issue2.ConstructTransaction(miner);
    BOOST_CHECK(miner.IsIssueMineableAsset());

    CIssueMineable parsed;
    std::string address;
    BOOST_CHECK(IssueMineableFromScript(dest, parsed, address));
    BOOST_CHECK_EQUAL(parsed.strRootAsset, issue.strRootAsset);
    BOOST_CHECK_EQUAL(parsed.nTotalQty, issue.nTotalQty);
}

BOOST_AUTO_TEST_CASE(mineable_reissue_script_roundtrip)
{
    CReissueMineableSchedule reissue;
    reissue.strMineableAsset = "&ROUND";
    reissue.nAddQty = 100 * COIN;

    CScript dest = GetScriptForDestination(DecodeDestination(GetParams().GlobalBurnAddress()));
    reissue.ConstructTransaction(dest);
    BOOST_CHECK(dest.IsReissueMineableAsset());

    CReissueMineableSchedule parsed;
    std::string address;
    BOOST_CHECK(ReissueMineableFromScript(dest, parsed, address));
    BOOST_CHECK_EQUAL(parsed.strMineableAsset, reissue.strMineableAsset);
    BOOST_CHECK_EQUAL(parsed.nAddQty, reissue.nAddQty);
}

BOOST_AUTO_TEST_CASE(mineable_issue_fixed_cap_default)
{
    CIssueMineable issue;
    issue.strRootAsset = "CAPROOT";
    issue.strMineableAsset = MineableAssetNameFromRoot(issue.strRootAsset);
    issue.nTotalQty = 500 * COIN;
    issue.nPerBlock = 50 * COIN;
    issue.nNthBlock = 5;
    issue.nUnits = 0;
    issue.fAllowExtension = false;
    issue.nMaxTotalQty = 0;

    std::string err;
    BOOST_CHECK(CheckIssueMineable(issue, err));

    CMineableSchedule sched;
    sched.nMaxTotalQty = issue.nTotalQty;
    BOOST_CHECK_EQUAL(sched.nMaxTotalQty, 500 * COIN);
}

BOOST_AUTO_TEST_CASE(mineable_issue_burn_validation)
{
    ActivateAllAssetFeaturesForTest();
    SelectParams(CBaseChainParams::REGTEST);

    CIssueMineable issue;
    issue.strRootAsset = "BURNROOT";
    issue.strMineableAsset = MineableAssetNameFromRoot(issue.strRootAsset);
    issue.nTotalQty = 1000 * COIN;
    issue.nPerBlock = 100 * COIN;
    issue.nNthBlock = 10;
    issue.nUnits = 0;

    CNewAsset root(issue.strRootAsset, 1 * COIN, 0, 1, 0, "");
    BOOST_REQUIRE(passets->AddNewAsset(root, GetParams().GlobalBurnAddress(), 1, uint256()));

    std::string err;
    BOOST_CHECK(CheckIssueMineable(issue, err));

    CMutableTransaction tx;
    const CAmount burn = CalculateMineableIssuanceCost(issue);
    tx.vout.emplace_back(burn, GetScriptForDestination(
        DecodeDestination(GetParams().IssueAssetBurnAddress())));
    CScript dest = GetScriptForDestination(DecodeDestination(GetParams().GlobalBurnAddress()));
    CAssetTransfer ownerReturn(issue.strRootAsset + OWNER_TAG, OWNER_ASSET_AMOUNT);
    CScript ownerScript = dest;
    ownerReturn.ConstructTransaction(ownerScript);
    tx.vout.emplace_back(0, ownerScript);
    issue.ConstructTransaction(dest);
    tx.vout.emplace_back(0, dest);

    CTransaction ctx(tx);
    BOOST_CHECK(ctx.VerifyIssueMineable(err));

    // Without the root owner token anyone could open the schedule.
    CMutableTransaction noOwner(tx);
    noOwner.vout.erase(noOwner.vout.begin() + 1);
    BOOST_CHECK(!CTransaction(noOwner).VerifyIssueMineable(err));
    BOOST_CHECK_EQUAL(err, "bad-txns-mineable-issue-owner-outpoint-not-found");

    tx.vout[0].nValue = burn - COIN;
    CTransaction badTx(tx);
    BOOST_CHECK(!badTx.VerifyIssueMineable(err));
}

BOOST_AUTO_TEST_CASE(mineable_reissue_burn_validation)
{
    ActivateAllAssetFeaturesForTest();
    CMineableSchedule s = MakeSchedule("BURNEXT", 500 * COIN, 50 * COIN, 7, 10, true, 1000 * COIN);
    RegisterScheduleOnChain(s);

    CReissueMineableSchedule reissue;
    reissue.strMineableAsset = s.strMineableAsset;
    reissue.nAddQty = 100 * COIN;
    const CAmount burn = CalculateMineableExtensionCost(s, reissue.nAddQty);

    CScript dest = GetScriptForDestination(DecodeDestination(GetParams().GlobalBurnAddress()));
    CMutableTransaction tx = BuildReissueMineableTx(reissue, burn, dest, s.strRootAsset);
    CTransaction ctx(tx);
    std::string err;
    BOOST_CHECK(ctx.VerifyReissueMineable(err));
    BOOST_CHECK(ContextualCheckReissueMineableTx(ctx, *pmineablecache, err));

    // The burn depends on the schedule, so it is checked against the
    // block's mineable view, not by the context-free VerifyReissueMineable.
    tx.vout[0].nValue = burn + COIN;
    CTransaction badTx(tx);
    BOOST_CHECK(!ContextualCheckReissueMineableTx(badTx, *pmineablecache, err));
    BOOST_CHECK_EQUAL(err, "bad-txns-mineable-reissue-burn");
}

BOOST_AUTO_TEST_CASE(mineable_accrual_stops_at_funded_periods)
{
    CMineableSchedule s = MakeSchedule("HOLDA", 200 * COIN, 100 * COIN, 10, 100, true, 1000 * COIN);
    // Exact boundaries: one block before a period, and at it.
    s.UpdateMaturity(109);
    BOOST_CHECK_EQUAL(s.nMaturedPeriods, 0);
    BOOST_CHECK(!s.IsOnHold());
    s.UpdateMaturity(110);
    BOOST_CHECK_EQUAL(s.nMaturedPeriods, 1);
    BOOST_CHECK_EQUAL(s.nResumeHeight, 110);
    s.UpdateMaturity(500);
    BOOST_CHECK_EQUAL(s.nMaturedPeriods, 2);
    BOOST_CHECK_EQUAL(s.nResumeHeight, 120);
    BOOST_CHECK(s.IsOnHold());
    // Matured periods stay claimable while on hold.
    BOOST_CHECK_EQUAL(s.GetAccruedAmount(), 200 * COIN);

    // A lower height never moves maturity back.
    s.UpdateMaturity(101);
    BOOST_CHECK_EQUAL(s.nMaturedPeriods, 2);
}

BOOST_AUTO_TEST_CASE(mineable_extension_in_a_gap_resumes_from_its_block)
{
    CMineableSchedule s = MakeSchedule("HOLDB", 200 * COIN, 100 * COIN, 10, 100, true, 1000 * COIN);
    std::string err;
    // Periods ran out at 120. The extension confirms at 137.
    BOOST_REQUIRE(ApplyScheduleExtension(s, 200 * COIN, 137, err));
    BOOST_CHECK_EQUAL(s.nMaturedPeriods, 2);
    BOOST_CHECK_EQUAL(s.nResumeHeight, 137);
    BOOST_CHECK(!s.IsOnHold());
    // No payment for the 17 blocks on hold, and new periods add nothing at once.
    s.UpdateMaturity(146);
    BOOST_CHECK_EQUAL(s.nMaturedPeriods, 2);
    s.UpdateMaturity(147);
    BOOST_CHECK_EQUAL(s.nMaturedPeriods, 3);
    s.UpdateMaturity(157);
    BOOST_CHECK_EQUAL(s.nMaturedPeriods, 4);
    s.UpdateMaturity(167);
    BOOST_CHECK_EQUAL(s.nMaturedPeriods, 4);
    BOOST_CHECK(s.IsOnHold());
}

BOOST_AUTO_TEST_CASE(mineable_extension_before_the_end_has_no_gap)
{
    CMineableSchedule s = MakeSchedule("HOLDC", 200 * COIN, 100 * COIN, 10, 100, true, 1000 * COIN);
    std::string err;
    BOOST_REQUIRE(ApplyScheduleExtension(s, 100 * COIN, 115, err));
    BOOST_CHECK_EQUAL(s.nMaturedPeriods, 1);
    BOOST_CHECK_EQUAL(s.nResumeHeight, 110);
    s.UpdateMaturity(120);
    BOOST_CHECK_EQUAL(s.nMaturedPeriods, 2);
    s.UpdateMaturity(130);
    BOOST_CHECK_EQUAL(s.nMaturedPeriods, 3);

    // Confirming in the very block the last period matures is no gap either.
    CMineableSchedule edge = MakeSchedule("HOLDD", 200 * COIN, 100 * COIN, 10, 100, true, 1000 * COIN);
    BOOST_REQUIRE(ApplyScheduleExtension(edge, 100 * COIN, 120, err));
    BOOST_CHECK_EQUAL(edge.nResumeHeight, 120);
    edge.UpdateMaturity(129);
    BOOST_CHECK_EQUAL(edge.nMaturedPeriods, 2);
    edge.UpdateMaturity(130);
    BOOST_CHECK_EQUAL(edge.nMaturedPeriods, 3);
}

BOOST_AUTO_TEST_CASE(mineable_maturity_at_the_numeric_limits)
{
    // INT_MAX periods at the slowest rate, at the highest height: nothing wraps.
    const int intMax = std::numeric_limits<int>::max();
    CMineableSchedule s = MakeSchedule("LIMIT", intMax, 1, 10080, 0, true, intMax);
    s.UpdateMaturity(intMax);
    BOOST_CHECK_EQUAL(s.nMaturedPeriods, intMax / 10080);
    BOOST_CHECK_EQUAL(s.nResumeHeight, (intMax / 10080) * 10080);

    CMineableSchedule fast = MakeSchedule("LIMITB", intMax, 1, 1, 0, true, intMax);
    fast.UpdateMaturity(intMax);
    BOOST_CHECK_EQUAL(fast.nMaturedPeriods, intMax);
    BOOST_CHECK_EQUAL(fast.GetAccruedAmount(), intMax);

    // At MAX_MONEY the sum of quantity and period doesn't overflow.
    CMineableSchedule top = MakeSchedule("LIMITC", MAX_MONEY, MAX_MONEY, 1, 0, true, MAX_MONEY);
    BOOST_CHECK(!top.CanExtend());
    std::string err;
    BOOST_CHECK(!ApplyScheduleExtension(top, MAX_MONEY, 1, err));
    BOOST_CHECK_EQUAL(err, "bad-txns-mineable-reissue-cap");
}

BOOST_AUTO_TEST_CASE(mineable_extension_cost)
{
    CMineableSchedule s = MakeSchedule("COSTS", 100 * COIN, 100 * COIN, 10);
    BOOST_CHECK_EQUAL(CalculateMineableExtensionCost(s, 0), 0);
    BOOST_CHECK_EQUAL(CalculateMineableExtensionCost(s, 300 * COIN), 3 * COIN);
    // A claim changes nothing: only the periods being added cost.
    s.nClaimedPeriods = 1;
    BOOST_CHECK_EQUAL(CalculateMineableExtensionCost(s, 300 * COIN), 3 * COIN);
}

BOOST_AUTO_TEST_CASE(mineable_fund_program_is_deterministic)
{
    // A fixed vector: SHA256 of 01 01 05 "GOLD!", the serialized 1-of-1 preimage.
    const uint256 gold = GetMineableFundProgram("GOLD");
    BOOST_CHECK_EQUAL(HexStr(gold.begin(), gold.end()),
                      "eaaae3843b26057b2b81448b1edfc3477f129c8d3d920c51a85ecf889032d30b");

    for (const std::string& root : {std::string("ABC"), std::string("GOLD"), std::string(30, 'A')}) {
        CAssetAuthPreimage preimage(1, {root + OWNER_TAG});
        std::string err;
        BOOST_CHECK_MESSAGE(preimage.IsValid(err), err);
        BOOST_CHECK(GetMineableFundProgram(root) == preimage.GetHash());
        // What a spender reveals must decode to the same commitment.
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << preimage;
        CAssetAuthPreimage parsed;
        BOOST_CHECK(AssetAuthPreimageStrictFromRaw(std::vector<unsigned char>(ss.begin(), ss.end()), parsed, err));
        BOOST_CHECK(parsed.GetHash() == GetMineableFundProgram(root));
    }
    BOOST_CHECK(GetMineableFundProgram("GOLD") != GetMineableFundProgram("SILVER"));
}

BOOST_AUTO_TEST_CASE(mineable_fund_prefix_is_required)
{
    CIssueMineable issue;
    issue.strRootAsset = "GOLD";
    issue.strMineableAsset = "&GOLD";
    issue.nTotalQty = 1000 * COIN;
    issue.nPerBlock = 100 * COIN;
    issue.nNthBlock = 10;
    issue.nFundAmt = 10 * COIN;

    const uint256 program = GetMineableFundProgram("GOLD");
    const std::vector<unsigned char> id = ToByteVector(Hash160(program.begin(), program.end()));
    const auto build = [&](const CScript& prefix) {
        CMutableTransaction tx;
        tx.vout.emplace_back(CalculateMineableIssuanceCost(issue), IssueBurnScript());
        tx.vout.emplace_back(0, FundClaimScript("GOLD", "GOLD!", OWNER_ASSET_AMOUNT));
        CScript data = prefix;
        issue.ConstructTransaction(data);
        tx.vout.emplace_back(0, data);
        return tx;
    };

    std::string err;
    BOOST_CHECK_MESSAGE(CTransaction(build(FundPrefix("GOLD"))).VerifyIssueMineable(err), err);
    BOOST_CHECK(IsMineableFundPrefix(FundPrefix("GOLD"), "GOLD"));

    // Same ID in the other forms, another root's P2AH.
    for (const CScript& wrong : {CScript() << OP_1 << OP_1 << id << OP_DROP << OP_DROP,
                                 CScript() << OP_1 << OP_3 << id << OP_DROP << OP_DROP,
                                 FundPrefix("SILVER")}) {
        BOOST_CHECK(!CTransaction(build(wrong)).VerifyIssueMineable(err));
        BOOST_CHECK_EQUAL(err, "bad-txns-mineable-fund-destination");
    }

    // A zero fund schedule has no destination to get wrong.
    issue.nFundAmt = 0;
    BOOST_CHECK_MESSAGE(CTransaction(build(CScript() << OP_1 << OP_1 << id << OP_DROP << OP_DROP)).VerifyIssueMineable(err), err);
}

BOOST_AUTO_TEST_CASE(mineable_max_is_required_to_extend)
{
    CIssueMineable issue;
    issue.strRootAsset = "CAPLESS";
    issue.strMineableAsset = "&CAPLESS";
    issue.nTotalQty = 500 * COIN;
    issue.nPerBlock = 50 * COIN;
    issue.nNthBlock = 5;
    issue.fAllowExtension = true;
    std::string err;
    BOOST_CHECK(!CheckIssueMineable(issue, err));
    BOOST_CHECK_EQUAL(err, "bad-txns-mineable-max-required");
    issue.nMaxTotalQty = 500 * COIN;
    BOOST_CHECK_MESSAGE(CheckIssueMineable(issue, err), err);
}

BOOST_AUTO_TEST_CASE(mineable_extension_keeps_the_fund_destination)
{
    ActivateAllAssetFeaturesForTest();
    CMineableSchedule s = MakeSchedule("KEEPFUND", 500 * COIN, 50 * COIN, 7, 10, true, 1000 * COIN);
    s.nFundAmt = 5 * COIN;
    RegisterScheduleOnChain(s);

    CReissueMineableSchedule reissue;
    reissue.strMineableAsset = s.strMineableAsset;
    reissue.nAddQty = 100 * COIN;
    const CAmount burn = CalculateMineableExtensionCost(s, reissue.nAddQty);
    std::string err;

    CMutableTransaction good = BuildReissueMineableTx(reissue, burn, FundPrefix(s.strRootAsset));
    BOOST_CHECK_MESSAGE(ContextualCheckReissueMineableTx(CTransaction(good), *pmineablecache, err), err);

    CMutableTransaction bad = BuildReissueMineableTx(reissue, burn, FundPrefix("SOMEONEELSE"));
    BOOST_CHECK(!ContextualCheckReissueMineableTx(CTransaction(bad), *pmineablecache, err));
    BOOST_CHECK_EQUAL(err, "bad-txns-mineable-fund-destination");
}

BOOST_AUTO_TEST_CASE(mineable_owner_rules)
{
    static const int ACTIVATION = 500;
    CCoinsView base;
    CCoinsViewCache coins(&base);
    const uint256 program = uint256S("0xabcd");

    const auto issueTx = [&](const CScript& ownerCoin, int nCoinHeight, CAmount nFund) {
        const COutPoint outpoint(uint256S("0x1234"), 0);
        coins.AddCoin(outpoint, Coin(CTxOut(0, ownerCoin), nCoinHeight, 0), true);
        CIssueMineable issue;
        issue.strRootAsset = "OWNERS";
        issue.strMineableAsset = "&OWNERS";
        issue.nTotalQty = 1000 * COIN;
        issue.nPerBlock = 100 * COIN;
        issue.nNthBlock = 10;
        issue.nFundAmt = nFund;
        CMutableTransaction tx;
        tx.vin.emplace_back(outpoint);
        CScript data = FundPrefix("OWNERS");
        issue.ConstructTransaction(data);
        tx.vout.emplace_back(0, data);
        return tx;
    };
    CScript classical = GetScriptForDestination(CKeyID(uint160()));
    CAssetTransfer("OWNERS!", OWNER_ASSET_AMOUNT).ConstructTransaction(classical);
    const auto held = [&](int nVersion) {
        CScript out;
        BOOST_REQUIRE(BuildPQOnlyAssetScript(classical, program, out, nVersion));
        return out;
    };

    std::string err;
    for (int nVersion : {2, 3, 4}) {
        // Each protected form, for a schedule with and without a fund share.
        BOOST_CHECK_MESSAGE(CheckMineableOwnerRules(issueTx(held(nVersion), ACTIVATION, 1 * COIN), coins, true, ACTIVATION, err), err);
        BOOST_CHECK_MESSAGE(CheckMineableOwnerRules(issueTx(held(nVersion), ACTIVATION + 1, 0), coins, true, ACTIVATION, err), err);
        // The rules are off, whichever other deployment is on.
        BOOST_CHECK(!CheckMineableOwnerRules(issueTx(held(nVersion), ACTIVATION, 0), coins, true, -1, err));
        BOOST_CHECK_EQUAL(err, "bad-txns-mineable-pq-rules-inactive");
        // A protected shape from before the rules means nothing.
        BOOST_CHECK(!CheckMineableOwnerRules(issueTx(held(nVersion), ACTIVATION - 1, 0), coins, true, ACTIVATION, err));
        BOOST_CHECK_EQUAL(err, "bad-txns-mineable-owner-not-protected");
    }

    BOOST_CHECK(!CheckMineableOwnerRules(issueTx(classical, ACTIVATION + 1, 0), coins, true, ACTIVATION, err));
    BOOST_CHECK_EQUAL(err, "bad-txns-mineable-owner-not-protected");
    BOOST_CHECK(!CheckMineableOwnerRules(issueTx(classical, ACTIVATION + 1, 1 * COIN), coins, true, ACTIVATION, err));
    BOOST_CHECK_EQUAL(err, "bad-txns-mineable-owner-not-protected");

    // A fund share can't pile up where no P2AH can spend it. A zero fund schedule doesn't mind.
    BOOST_CHECK(!CheckMineableOwnerRules(issueTx(held(2), ACTIVATION, 1 * COIN), coins, false, ACTIVATION, err));
    BOOST_CHECK_EQUAL(err, "bad-txns-mineable-fund-needs-p2ah");
    BOOST_CHECK_MESSAGE(CheckMineableOwnerRules(issueTx(held(2), ACTIVATION, 0), coins, false, ACTIVATION, err), err);

    // An extension, which has no fund field, follows the same owner rule.
    const auto extendTx = [&](const CScript& ownerCoin) {
        const COutPoint outpoint(uint256S("0x5678"), 0);
        coins.AddCoin(outpoint, Coin(CTxOut(0, ownerCoin), ACTIVATION, 0), true);
        CReissueMineableSchedule reissue;
        reissue.strMineableAsset = "&OWNERS";
        reissue.nAddQty = 100 * COIN;
        CMutableTransaction tx;
        tx.vin.emplace_back(outpoint);
        CScript data = FundPrefix("OWNERS");
        reissue.ConstructTransaction(data);
        tx.vout.emplace_back(0, data);
        return tx;
    };
    BOOST_CHECK_MESSAGE(CheckMineableOwnerRules(extendTx(held(4)), coins, true, ACTIVATION, err), err);
    BOOST_CHECK(!CheckMineableOwnerRules(extendTx(classical), coins, true, ACTIVATION, err));
    BOOST_CHECK_EQUAL(err, "bad-txns-mineable-owner-not-protected");
    BOOST_CHECK(!CheckMineableOwnerRules(extendTx(held(4)), coins, true, -1, err));
    BOOST_CHECK_EQUAL(err, "bad-txns-mineable-pq-rules-inactive");

    // Without a schedule output the rules don't apply.
    CMutableTransaction plain;
    plain.vout.emplace_back(COIN, IssueBurnScript());
    BOOST_CHECK(CheckMineableOwnerRules(plain, coins, false, -1, err));
}

BOOST_AUTO_TEST_CASE(mineable_fund_claim_rules)
{
    ActivateAllAssetFeaturesForTest();
    CMineableSchedule s = MakeSchedule("FUNDCB", 300 * COIN, 100 * COIN, 1, chainActive.Height() - 10);
    s.nFundAmt = 30 * COIN;
    s.nMaxTotalQty = 300 * COIN;
    RegisterScheduleOnChain(s);
    const int h = chainActive.Height() + 1;
    const std::string asset = s.strMineableAsset;
    const CAmount minerDue = 3 * 70 * COIN, fundDue = 3 * 30 * COIN;

    const auto check = [&](const std::vector<CScript>& outs) {
        CMutableTransaction coinbase;
        coinbase.vin.emplace_back(COutPoint(uint256(), (uint32_t)-1));
        for (const CScript& out : outs)
            coinbase.vout.emplace_back(0, out);
        CValidationState state;
        const bool ok = ValidateMineableCoinbaseClaims(coinbase, h, passets, *pmineablecache, state);
        return ok ? std::string() : state.GetRejectReason();
    };
    const auto at = [&](int nVersion, const uint256& program, CAmount amount) {
        CScript legacy = GetScriptForDestination(CKeyID(uint160()));
        CAssetTransfer(asset, amount).ConstructTransaction(legacy);
        CScript out;
        BOOST_REQUIRE(BuildPQOnlyAssetScript(legacy, program, out, nVersion));
        return out;
    };
    const uint256 fund = GetMineableFundProgram("FUNDCB"), other = uint256S("0x77");
    const CScript miner = at(2, other, minerDue);

    BOOST_CHECK_EQUAL(check({miner, at(4, fund, fundDue)}), "");
    BOOST_CHECK_EQUAL(check({miner, at(4, fund, fundDue - COIN), at(4, fund, COIN)}), "");
    // The fund's program in another form is a second miner output.
    for (int nVersion : {2, 3})
        BOOST_CHECK_EQUAL(check({miner, at(nVersion, fund, fundDue)}), "bad-mineable-duplicate-claim");
    BOOST_CHECK_EQUAL(check({miner, at(4, other, fundDue)}), "bad-mineable-duplicate-claim");
    BOOST_CHECK_EQUAL(check({miner}), "bad-mineable-fund-amount");
    BOOST_CHECK_EQUAL(check({at(4, fund, fundDue)}), "bad-mineable-claim-amount");
    BOOST_CHECK_EQUAL(check({miner, at(4, fund, fundDue + COIN)}), "bad-mineable-fund-amount");
    // The inflation cases: negative parts, a sum that would wrap, amounts past the limit.
    BOOST_CHECK_EQUAL(check({miner, at(4, fund, 1000 * COIN), at(4, fund, fundDue - 1000 * COIN)}), "bad-mineable-claim-range");
    const CAmount int64Max = std::numeric_limits<int64_t>::max();
    BOOST_CHECK_EQUAL(check({miner, at(4, fund, int64Max), at(4, fund, int64Max), at(4, fund, fundDue + 2)}), "bad-mineable-claim-range");
    BOOST_CHECK_EQUAL(check({miner, at(4, fund, MAX_MONEY), at(4, fund, MAX_MONEY)}), "bad-mineable-claim-range");
    // A zero share has no output.
    BOOST_CHECK_EQUAL(check({miner, at(4, fund, fundDue), at(2, other, 0)}), "bad-mineable-claim-range");

    // Fund equal to the rate: the fund output alone is the claim.
    CMineableSchedule all = MakeSchedule("FUNDONLY", 300 * COIN, 100 * COIN, 1, chainActive.Height() - 10);
    all.nFundAmt = 100 * COIN;
    RegisterScheduleOnChain(all);
    CMutableTransaction coinbase;
    coinbase.vin.emplace_back(COutPoint(uint256(), (uint32_t)-1));
    coinbase.vout.emplace_back(0, FundClaimScript("FUNDONLY", all.strMineableAsset, 300 * COIN));
    CValidationState state;
    BOOST_CHECK_MESSAGE(ValidateMineableCoinbaseClaims(coinbase, h, passets, *pmineablecache, state), state.GetRejectReason());
}

BOOST_AUTO_TEST_CASE(mineable_out_of_range_undo_does_not_abort)
{
    const bool saved = fAssetIndex;
    fAssetIndex = true;
    CAssetsCache cache;
    const auto key = std::make_pair(std::string("RANGE"), std::string("RAddr"));
    cache.mapAssetsAddressAmount[key] = 5 * COIN;

    CAssetTransfer ordinary;
    ordinary.strName = "RANGE";
    ordinary.nAmount = COIN;
    BOOST_CHECK(cache.RemoveTransfer(ordinary, "RAddr", COutPoint(uint256S("11"), 0)));
    BOOST_CHECK_EQUAL(cache.mapAssetsAddressAmount[key], 4 * COIN);

    CAssetTransfer negative;
    negative.strName = "RANGE";
    negative.nAmount = -1;
    BOOST_CHECK(cache.RemoveTransfer(negative, "RAddr", COutPoint(uint256S("11"), 1)));
    CAssetTransfer huge;
    huge.strName = "RANGE";
    huge.nAmount = MAX_MONEY + 1;
    BOOST_CHECK(cache.RemoveTransfer(huge, "RAddr", COutPoint(uint256S("11"), 2)));
    CAssetTransfer zero;
    zero.strName = "RANGE";
    zero.nAmount = 0;
    BOOST_CHECK(cache.RemoveTransfer(zero, "RAddr", COutPoint(uint256S("11"), 3)));
    BOOST_CHECK_EQUAL(cache.mapAssetsAddressAmount[key], 4 * COIN);
    fAssetIndex = saved;
}

BOOST_AUTO_TEST_CASE(mineable_completed_schedule_closes_only_at_its_maximum)
{
    ActivateAllAssetFeaturesForTest();
    const int start = chainActive.Height() - 10;
    CMineableSchedule open = MakeSchedule("DONEOPEN", 100 * COIN, 100 * COIN, 1, start, true, 200 * COIN);
    CMineableSchedule full = MakeSchedule("DONEFULL", 100 * COIN, 100 * COIN, 1, start, true, 100 * COIN);
    CMineableSchedule fixed = MakeSchedule("DONEFIXD", 100 * COIN, 100 * COIN, 1, start);
    CMutableTransaction coinbase;
    coinbase.vin.emplace_back(COutPoint(uint256(), (uint32_t)-1));
    for (const CMineableSchedule& s : {open, full, fixed}) {
        RegisterScheduleOnChain(s);
        CScript out = GetScriptForDestination(CKeyID(uint160()));
        CAssetTransfer(s.strMineableAsset, 100 * COIN).ConstructTransaction(out);
        coinbase.vout.emplace_back(0, out);
    }
    const int h = chainActive.Height() + 1;
    BOOST_REQUIRE(ApplyMineableCoinbaseClaims(coinbase, h, passets, *pmineablecache));

    CMineableSchedule read;
    BOOST_REQUIRE(pmineablecache->ReadSchedule(open.strMineableAsset, read));
    BOOST_CHECK(read.fActive);
    BOOST_CHECK(read.IsOnHold());
    BOOST_CHECK_EQUAL(read.nTotalMinted, 100 * COIN);
    BOOST_REQUIRE(pmineablecache->ReadSchedule(full.strMineableAsset, read));
    BOOST_CHECK(!read.fActive);
    BOOST_REQUIRE(pmineablecache->ReadSchedule(fixed.strMineableAsset, read));
    BOOST_CHECK(!read.fActive);

    std::string err;
    CReissueMineableSchedule reissue;
    reissue.nAddQty = 100 * COIN;
    reissue.strMineableAsset = open.strMineableAsset;
    BOOST_CHECK_MESSAGE(ContextualCheckReissueMineableSchedule(nullptr, *pmineablecache, reissue, "", err), err);
    reissue.strMineableAsset = fixed.strMineableAsset;
    BOOST_CHECK(!ContextualCheckReissueMineableSchedule(nullptr, *pmineablecache, reissue, "", err));
    BOOST_CHECK_EQUAL(err, "bad-txns-mineable-reissue-unknown");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(mineable_chain_tests, TestChain100Setup)

BOOST_AUTO_TEST_CASE(mineable_chain_mine_and_claim)
{
    ActivateAssetDeploymentsOnChain(*this);
    const int base = chainActive.Height();
    CMineableSchedule s = MakeSchedule("CHAIN1", 400 * COIN, 100 * COIN, 4, base + 1);
    RegisterScheduleOnChain(s);

    CScript miner = MinerScript(coinbaseKey);
    for (int i = 0; i < 5; ++i)
        CreateAndProcessBlock({}, miner);

    CMineableSchedule live;
    pmineablecache->ReadSchedule(s.strMineableAsset, live);
    live.UpdateMaturity(chainActive.Height());
    const CAmount accrued = live.GetAccruedAmount();
    BOOST_CHECK(accrued >= 100 * COIN);

    std::map<std::string, CAmount> claims;
    live.UpdateMaturity(chainActive.Height() + 1);
    claims[s.strMineableAsset] = live.GetAccruedAmount();
    CreateAndProcessBlockWithMineableClaims({}, miner, claims);

    CMineableSchedule claimed;
    pmineablecache->ReadSchedule(s.strMineableAsset, claimed);
    BOOST_CHECK(claimed.nClaimedPeriods > 0);
    BOOST_CHECK(claimed.nTotalMinted >= accrued);
}

BOOST_AUTO_TEST_CASE(mineable_chain_delayed_claim_full_accrual)
{
    ActivateAssetDeploymentsOnChain(*this);
    const int base = chainActive.Height();
    CMineableSchedule s = MakeSchedule("CHAIN2", 600 * COIN, 100 * COIN, 3, base + 1);
    RegisterScheduleOnChain(s);

    CScript miner = MinerScript(coinbaseKey);
    for (int i = 0; i < 8; ++i)
        CreateAndProcessBlock({}, miner);

    CMineableSchedule live;
    pmineablecache->ReadSchedule(s.strMineableAsset, live);
    live.UpdateMaturity(chainActive.Height());
    const CAmount fullAccrued = live.GetAccruedAmount();
    BOOST_CHECK(fullAccrued >= 200 * COIN);

    CreateAndProcessBlock({}, miner);
    std::map<std::string, CAmount> claims;
    CMineableSchedule preClaim;
    pmineablecache->ReadSchedule(s.strMineableAsset, preClaim);
    preClaim.UpdateMaturity(chainActive.Height() + 1);
    claims[s.strMineableAsset] = preClaim.GetAccruedAmount();
    CreateAndProcessBlockWithMineableClaims({}, miner, claims);

    CMineableSchedule claimed;
    pmineablecache->ReadSchedule(s.strMineableAsset, claimed);
    BOOST_CHECK_EQUAL(claimed.nClaimedPeriods, claimed.nMaturedPeriods);
}

BOOST_AUTO_TEST_CASE(mineable_chain_spend_after_claim)
{
    ActivateAssetDeploymentsOnChain(*this);
    const int base = chainActive.Height();
    CMineableSchedule s = MakeSchedule("CHAIN3", 200 * COIN, 100 * COIN, 2, base + 1);
    RegisterScheduleOnChain(s);

    CScript miner = MinerScript(coinbaseKey);
    for (int i = 0; i < 4; ++i)
        CreateAndProcessBlock({}, miner);

    CMineableSchedule live;
    pmineablecache->ReadSchedule(s.strMineableAsset, live);
    live.UpdateMaturity(chainActive.Height());
    const CAmount accrued = live.GetAccruedAmount();

    std::map<std::string, CAmount> claims;
    live.UpdateMaturity(chainActive.Height() + 1);
    claims[s.strMineableAsset] = live.GetAccruedAmount();
    CreateAndProcessBlockWithMineableClaims({}, miner, claims);

    CMineableSchedule after;
    pmineablecache->ReadSchedule(s.strMineableAsset, after);
    BOOST_CHECK(after.nTotalMinted >= accrued);
}

BOOST_AUTO_TEST_CASE(mineable_chain_many_assets_one_block)
{
    ActivateAssetDeploymentsOnChain(*this);
    const int base = chainActive.Height();
    const char* roots[] = {"MULTI1", "MULTI2", "MULTI3", "MULTI4", "MULTI5"};
    std::map<std::string, CAmount> claims;
    CScript miner = MinerScript(coinbaseKey);

    for (const char* root : roots) {
        CMineableSchedule s = MakeSchedule(root, 200 * COIN, 50 * COIN, 2, base + 1);
        RegisterScheduleOnChain(s);
    }

    for (int i = 0; i < 6; ++i)
        CreateAndProcessBlock({}, miner);

    for (const char* root : roots) {
        const std::string asset = MineableAssetNameFromRoot(root);
        CMineableSchedule live;
        pmineablecache->ReadSchedule(asset, live);
        live.UpdateMaturity(chainActive.Height() + 1);
        claims[asset] = live.GetAccruedAmount();
    }

    CreateAndProcessBlockWithMineableClaims({}, miner, claims);

    for (const char* root : roots) {
        CMineableSchedule claimed;
        pmineablecache->ReadSchedule(MineableAssetNameFromRoot(root), claimed);
        BOOST_CHECK(claimed.nTotalMinted > 0);
    }
}

BOOST_AUTO_TEST_CASE(mineable_chain_extend_schedule_on_chain)
{
    ActivateAssetDeploymentsOnChain(*this, true, true);
    MineableChainHelper H(*this);
    const std::string root = H.IssueRootAndMineableOnChain(500 * COIN, 50 * COIN, 10, true, 1000 * COIN);
    const std::string asset = MineableAssetNameFromRoot(root);

    CReissueMineableSchedule reissue;
    reissue.strMineableAsset = asset;
    reissue.nAddQty = 150 * COIN;
    H.ReissueOnChain(root, reissue);

    CMineableSchedule extended;
    pmineablecache->ReadSchedule(asset, extended);
    BOOST_CHECK_EQUAL(extended.nTotalQty, 650 * COIN);
    BOOST_CHECK_EQUAL(extended.nNthBlock, 10);
}

BOOST_AUTO_TEST_CASE(mineable_chain_reject_extend_when_fixed)
{
    ActivateAssetDeploymentsOnChain(*this);
    CMineableSchedule s = MakeSchedule("FIXED1", 300 * COIN, 50 * COIN, 5, chainActive.Height() + 1);
    RegisterScheduleOnChain(s);

    CReissueMineableSchedule reissue;
    reissue.strMineableAsset = s.strMineableAsset;
    reissue.nAddQty = 50 * COIN;

    std::string err;
    BOOST_CHECK(!ContextualCheckReissueMineableSchedule(passets, *pmineablecache, reissue,
        EncodeDestination(coinbaseKey.GetPubKey().GetID()), err));
}

BOOST_AUTO_TEST_CASE(mineable_reissue_requires_owner_token)
{
    ActivateAssetDeploymentsOnChain(*this);
    CMineableSchedule s = MakeSchedule("OWNCHK", 500 * COIN, 50 * COIN, 5, 10, true, 1000 * COIN);
    RegisterScheduleOnChain(s);

    CReissueMineableSchedule reissue;
    reissue.strMineableAsset = s.strMineableAsset;
    reissue.nAddQty = 50 * COIN;

    // Ownership is proven by the transaction: it must move the root owner
    // token (VerifyReissueMineable) and CheckTxAssets requires that token
    // among the inputs. It no longer depends on the -assetindex balance.
    std::string err;
    const CScript dest = GetScriptForDestination(DecodeDestination(GetParams().GlobalBurnAddress()));
    const CAmount burn = CalculateMineableExtensionCost(s, reissue.nAddQty);
    BOOST_CHECK(!CTransaction(BuildReissueMineableTx(reissue, burn, dest)).VerifyReissueMineable(err));
    BOOST_CHECK_EQUAL(err, "bad-txns-mineable-reissue-owner-outpoint-not-found");
    BOOST_CHECK(CTransaction(BuildReissueMineableTx(reissue, burn, dest, s.strRootAsset)).VerifyReissueMineable(err));
}

BOOST_AUTO_TEST_CASE(mineable_stress_many_schedules_maturity)
{
    ActivateAssetDeploymentsOnChain(*this);
    const int base = chainActive.Height();
    const int count = 20;
    CScript miner = MinerScript(coinbaseKey);

    for (int i = 0; i < count; ++i) {
        const std::string root = "STRESS" + std::to_string(i);
        CMineableSchedule s = MakeSchedule(root, 100 * COIN, 10 * COIN, 2, base + 1, i % 2 == 0, 200 * COIN);
        RegisterScheduleOnChain(s);
    }

    for (int i = 0; i < 10; ++i)
        CreateAndProcessBlock({}, miner);

    std::vector<CMineableSchedule> all;
    pmineablecache->ListSchedules(all);
    BOOST_CHECK(static_cast<int>(all.size()) >= count);

    int matured = 0;
    for (const auto& sch : all) {
        CMineableSchedule copy = sch;
        copy.UpdateMaturity(chainActive.Height());
        if (copy.nMaturedPeriods > 0)
            ++matured;
    }
    BOOST_CHECK(matured >= count / 2);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(mineable_e2e_tests, TestChain100Setup)

BOOST_AUTO_TEST_CASE(mineable_e2e_issue_root_and_mineable_on_chain)
{
    ActivateAssetDeploymentsOnChain(*this, true, true);
    MineableChainHelper H(*this);
    const std::string root = H.NextRootName();
    H.IssueRootOnChain(root);
    CIssueMineable issue = H.DefaultIssueParams(root, 400 * COIN, 100 * COIN, 4);
    H.IssueMineableOnChain(issue);

    CMineableSchedule sched;
    BOOST_CHECK(pmineablecache->ReadSchedule(MineableAssetNameFromRoot(root), sched));
    BOOST_CHECK(sched.fActive);
    BOOST_CHECK_EQUAL(sched.nTotalQty, 400 * COIN);
}

BOOST_AUTO_TEST_CASE(mineable_e2e_full_mint_mine_claim)
{
    ActivateAssetDeploymentsOnChain(*this, true, true);
    MineableChainHelper H(*this);
    const std::string root = H.IssueRootAndMineableOnChain(400 * COIN, 100 * COIN, 4);
    const std::string asset = MineableAssetNameFromRoot(root);

    H.MineBlocks(5);
    BOOST_CHECK(H.AccruedForAsset(asset) >= 100 * COIN);
    H.ClaimAsset(asset);

    CMineableSchedule claimed;
    pmineablecache->ReadSchedule(asset, claimed);
    BOOST_CHECK(claimed.nTotalMinted >= 100 * COIN);
    BOOST_CHECK(claimed.nClaimedPeriods > 0);
}

BOOST_AUTO_TEST_CASE(mineable_e2e_enumerated_assets_sequential_mint)
{
    ActivateAssetDeploymentsOnChain(*this, true, true);
    MineableChainHelper H(*this);
    const int count = 8;
    std::vector<std::string> assets;

    for (int i = 0; i < count; ++i) {
        const std::string root = H.IssueRootAndMineableOnChain(200 * COIN, 50 * COIN, 2);
        assets.push_back(MineableAssetNameFromRoot(root));
    }

    H.MineBlocks(6);
    std::vector<std::string> claims;
    for (const auto& asset : assets) {
        if (H.AccruedForAsset(asset, chainActive.Height() + 1) > 0)
            claims.push_back(asset);
    }
    BOOST_CHECK(static_cast<int>(claims.size()) >= count - 1);
    H.ClaimAssets(claims);

    for (const auto& asset : assets) {
        CMineableSchedule s;
        pmineablecache->ReadSchedule(asset, s);
        BOOST_CHECK(s.nTotalMinted > 0);
    }
}

BOOST_AUTO_TEST_CASE(mineable_e2e_payg_extend_while_mining)
{
    ActivateAssetDeploymentsOnChain(*this, true, true);
    MineableChainHelper H(*this);
    const std::string root = H.IssueRootAndMineableOnChain(300 * COIN, 50 * COIN, 5, true, 800 * COIN);
    const std::string asset = MineableAssetNameFromRoot(root);

    H.MineBlocks(3);
    CReissueMineableSchedule ext;
    ext.strMineableAsset = asset;
    ext.nAddQty = 100 * COIN;
    H.ReissueOnChain(root, ext);

    CMineableSchedule extended;
    pmineablecache->ReadSchedule(asset, extended);
    BOOST_CHECK_EQUAL(extended.nTotalQty, 400 * COIN);

    H.MineBlocks(4);
    H.ClaimAsset(asset);
    pmineablecache->ReadSchedule(asset, extended);
    BOOST_CHECK(extended.nTotalMinted > 0);
}

BOOST_AUTO_TEST_CASE(mineable_e2e_reissue_owner_signed_on_chain)
{
    ActivateAssetDeploymentsOnChain(*this, true, true);
    MineableChainHelper H(*this);
    const std::string root = H.IssueRootAndMineableOnChain(500 * COIN, 50 * COIN, 10, true, 1000 * COIN);
    const std::string asset = MineableAssetNameFromRoot(root);

    CReissueMineableSchedule reissue;
    reissue.strMineableAsset = asset;
    reissue.nAddQty = 100 * COIN;
    H.ReissueOnChain(root, reissue);

    CMineableSchedule s;
    pmineablecache->ReadSchedule(asset, s);
    BOOST_CHECK_EQUAL(s.nTotalQty, 600 * COIN);
    BOOST_CHECK_EQUAL(s.nNthBlock, 10);
}

BOOST_AUTO_TEST_CASE(mineable_e2e_reject_reissue_non_owner)
{
    ActivateAssetDeploymentsOnChain(*this, true, true);
    MineableChainHelper H(*this);
    const std::string root = H.IssueRootAndMineableOnChain(300 * COIN, 50 * COIN, 5, true, 600 * COIN);
    const std::string asset = MineableAssetNameFromRoot(root);

    CReissueMineableSchedule reissue;
    reissue.strMineableAsset = asset;
    reissue.nAddQty = 50 * COIN;

    // Ownership is proven by spending the root owner token. A transaction
    // that only claims it in an output passes the context-free checks but
    // fails the asset balance check, so the block holding it is rejected and
    // the schedule is unchanged. No -assetindex lookup is involved.
    CMineableSchedule before;
    BOOST_REQUIRE(pmineablecache->ReadSchedule(asset, before));
    const CAmount burn = CalculateMineableExtensionCost(before, reissue.nAddQty);
    CMutableTransaction tx;
    H.AppendCoinbaseInput(tx);
    tx.vout.emplace_back(burn, IssueBurnScript());
    tx.vout.emplace_back(0, H.HeldTransfer(root + OWNER_TAG, OWNER_ASSET_AMOUNT));
    tx.vout.emplace_back(50 * COIN, H.miner);
    CScript reissueScript = H.HolderPrefix();
    reissue.ConstructTransaction(reissueScript);
    tx.vout.emplace_back(0, reissueScript);
    H.SignPrevout(tx, 0, H.chain.coinbaseTxns[H.nextCoinbase - 1]);

    std::string err;
    BOOST_CHECK_MESSAGE(CTransaction(tx).VerifyReissueMineable(err), err);
    const uint256 tip = chainActive.Tip()->GetBlockHash();
    H.chain.CreateAndProcessBlock({tx}, H.miner);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == tip);
    CMineableSchedule after;
    BOOST_REQUIRE(pmineablecache->ReadSchedule(asset, after));
    BOOST_CHECK_EQUAL(after.nTotalQty, before.nTotalQty);
}

BOOST_AUTO_TEST_CASE(mineable_e2e_multi_extend_up_to_cap)
{
    ActivateAssetDeploymentsOnChain(*this, true, true);
    MineableChainHelper H(*this);
    const std::string root = H.IssueRootAndMineableOnChain(200 * COIN, 50 * COIN, 4, true, 500 * COIN);
    const std::string asset = MineableAssetNameFromRoot(root);

    for (int i = 0; i < 3; ++i) {
        CReissueMineableSchedule ext;
        ext.strMineableAsset = asset;
        ext.nAddQty = 50 * COIN;
        H.ReissueOnChain(root, ext);
    }

    CMineableSchedule s;
    pmineablecache->ReadSchedule(asset, s);
    BOOST_CHECK_EQUAL(s.nTotalQty, 350 * COIN);

    CReissueMineableSchedule tooMuch;
    tooMuch.strMineableAsset = asset;
    tooMuch.nAddQty = 200 * COIN;
    std::string err;
    BOOST_CHECK(!ContextualCheckReissueMineableSchedule(passets, *pmineablecache, tooMuch,
        EncodeDestination(coinbaseKey.GetPubKey().GetID()), err));
}

BOOST_AUTO_TEST_CASE(mineable_e2e_stress_enumerated_mine_loop)
{
    ActivateAssetDeploymentsOnChain(*this, true, true);
    MineableChainHelper H(*this);
    const int rounds = 5;
    const int perRound = 4;
    int issued = 0;

    for (int r = 0; r < rounds; ++r) {
        std::vector<std::string> batch;
        for (int i = 0; i < perRound; ++i) {
            const bool allowExt = r % 2 == 0;
            const std::string name = MineableAssetNameFromRoot(H.IssueRootAndMineableOnChain(
                100 * COIN, 25 * COIN, 2, allowExt, allowExt ? 300 * COIN : 0));
            CMineableSchedule created;
            if (pmineablecache->ReadSchedule(name, created))
                ++issued;
            batch.push_back(name);
        }

        H.MineBlocks(3);
        std::vector<std::string> claims;
        for (const auto& asset : batch) {
            if (H.AccruedForAsset(asset, chainActive.Height() + 1) > 0)
                claims.push_back(asset);
        }
        if (!claims.empty())
            H.ClaimAssets(claims);
    }

    // A schedule that has minted its whole quantity is marked inactive, and
    // ListSchedules only returns active ones. Count issuance before the claims.
    BOOST_CHECK_EQUAL(issued, rounds * perRound);
    std::vector<CMineableSchedule> all;
    pmineablecache->ListSchedules(all);

    int withMint = 0;
    for (const auto& s : all) {
        if (s.nTotalMinted > 0)
            ++withMint;
    }
    BOOST_CHECK(withMint >= rounds);
}

BOOST_AUTO_TEST_CASE(mineable_e2e_verify_issue_tx_before_block)
{
    ActivateAssetDeploymentsOnChain(*this, true, true);
    MineableChainHelper H(*this);
    const std::string root = H.NextRootName();
    H.IssueRootOnChain(root);
    CIssueMineable issue = H.DefaultIssueParams(root, 1000 * COIN, 100 * COIN, 10);
    CMutableTransaction mtx = H.BuildIssueMineableTx(issue);
    BOOST_CHECK(mtx.vout.back().scriptPubKey.IsIssueMineableAsset());
    CTransaction tx(mtx);
    std::string err;
    BOOST_CHECK_MESSAGE(tx.VerifyIssueMineable(err), err);
    H.chain.CreateAndProcessBlock({mtx}, H.miner);
    H.RememberMineableIssue(issue, mtx);
    CMineableSchedule sched;
    BOOST_CHECK(pmineablecache->ReadSchedule(issue.strMineableAsset, sched));
}

// ---------------------------------------------------------------------------
// Regressions for the mineable state and validation fixes.
// ---------------------------------------------------------------------------

static bool MineableAssetExists(const std::string& asset)
{
    LOCK(cs_main);
    return passets->CheckIfAssetExists(asset);
}

BOOST_AUTO_TEST_CASE(mineable_failed_block_leaves_no_schedule)
{
    // A block that registers a schedule and then fails must not leave the
    // schedule or the mineable asset behind. AddCoins used to write them to
    // the database before the block finished connecting.
    ActivateAssetDeploymentsOnChain(*this, true, true);
    MineableChainHelper H(*this);
    const std::string root = H.NextRootName();
    H.IssueRootOnChain(root);
    CIssueMineable issue = H.DefaultIssueParams(root, 400 * COIN, 100 * COIN, 4);
    CMutableTransaction issueTx = H.BuildIssueMineableTx(issue);

    CMutableTransaction missingInput;
    missingInput.vin.emplace_back(COutPoint(uint256S("0xabcdef"), 0));
    missingInput.vout.emplace_back(COIN, H.miner);

    const uint256 tip = chainActive.Tip()->GetBlockHash();
    H.chain.CreateAndProcessBlock({issueTx, missingInput}, H.miner);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == tip);

    CMineableSchedule sched;
    BOOST_CHECK(!pmineablecache->ReadSchedule(issue.strMineableAsset, sched));
    BOOST_CHECK(!MineableAssetExists(issue.strMineableAsset));

    // The same issuance still connects on its own.
    H.chain.CreateAndProcessBlock({issueTx}, H.miner);
    H.RememberMineableIssue(issue, issueTx);
    BOOST_CHECK(pmineablecache->ReadSchedule(issue.strMineableAsset, sched));
}

BOOST_AUTO_TEST_CASE(mineable_reorg_restores_schedules)
{
    // Disconnecting blocks restores the schedule state they changed:
    // claims, maturity and the issuance itself.
    ActivateAssetDeploymentsOnChain(*this, true, true);
    MineableChainHelper H(*this);
    const int issueHeight = chainActive.Height() + 2;
    const std::string root = H.IssueRootAndMineableOnChain(400 * COIN, 100 * COIN, 2);
    const std::string asset = MineableAssetNameFromRoot(root);
    CBlockIndex* issueBlock = chainActive[issueHeight];
    BOOST_REQUIRE(issueBlock != nullptr);

    H.MineBlocks(4);
    CMineableSchedule beforeClaim;
    BOOST_REQUIRE(pmineablecache->ReadSchedule(asset, beforeClaim));
    H.ClaimAsset(asset);
    CMineableSchedule claimed;
    BOOST_REQUIRE(pmineablecache->ReadSchedule(asset, claimed));
    BOOST_REQUIRE(claimed.nTotalMinted > beforeClaim.nTotalMinted);

    CBlockIndex* claimBlock = chainActive.Tip();
    {
        CValidationState state;
        {
            LOCK(cs_main);
            BOOST_REQUIRE(InvalidateBlock(state, GetParams(), claimBlock));
        }
        BOOST_REQUIRE(ActivateBestChain(state, GetParams()));
    }
    CMineableSchedule undone;
    BOOST_REQUIRE(pmineablecache->ReadSchedule(asset, undone));
    BOOST_CHECK_EQUAL(undone.nTotalMinted, beforeClaim.nTotalMinted);
    BOOST_CHECK_EQUAL(undone.nClaimedPeriods, beforeClaim.nClaimedPeriods);
    BOOST_CHECK_EQUAL(undone.nMaturedPeriods, beforeClaim.nMaturedPeriods);

    {
        CValidationState state;
        {
            LOCK(cs_main);
            BOOST_REQUIRE_MESSAGE(InvalidateBlock(state, GetParams(), issueBlock), FormatStateMessage(state));
        }
        BOOST_REQUIRE(ActivateBestChain(state, GetParams()));
    }
    CMineableSchedule gone;
    BOOST_CHECK(!pmineablecache->ReadSchedule(asset, gone));
    BOOST_CHECK(!MineableAssetExists(asset));

    {
        LOCK(cs_main);
        ResetBlockFailureFlags(issueBlock);
        ResetBlockFailureFlags(claimBlock);
    }
    {
        CValidationState state;
        BOOST_REQUIRE(ActivateBestChain(state, GetParams()));
    }
    BOOST_CHECK(chainActive.Tip() == claimBlock);
    CMineableSchedule redone;
    BOOST_REQUIRE(pmineablecache->ReadSchedule(asset, redone));
    BOOST_CHECK_EQUAL(redone.nTotalMinted, claimed.nTotalMinted);
    BOOST_CHECK(MineableAssetExists(asset));
}

BOOST_AUTO_TEST_CASE(mineable_issue_with_forged_owner_is_rejected)
{
    // Opening a schedule needs the root owner token among the inputs. A
    // transaction that only claims it in an output passes the context-free
    // check but fails the asset balance check, so its block is rejected.
    ActivateAssetDeploymentsOnChain(*this, true, true);
    MineableChainHelper H(*this);
    const std::string root = H.NextRootName();
    H.IssueRootOnChain(root);
    CIssueMineable issue = H.DefaultIssueParams(root, 400 * COIN, 100 * COIN, 4);

    CMutableTransaction tx;
    H.AppendCoinbaseInput(tx);
    tx.vout.emplace_back(CalculateMineableIssuanceCost(issue), IssueBurnScript());
    tx.vout.emplace_back(50 * COIN, H.miner);
    tx.vout.emplace_back(0, H.HeldTransfer(root + OWNER_TAG, OWNER_ASSET_AMOUNT));
    CScript mineScript = H.HolderPrefix();
    issue.ConstructTransaction(mineScript);
    tx.vout.emplace_back(0, mineScript);
    H.SignPrevout(tx, 0, H.chain.coinbaseTxns[H.nextCoinbase - 1]);

    std::string err;
    BOOST_CHECK_MESSAGE(CTransaction(tx).VerifyIssueMineable(err), err);
    const uint256 tip = chainActive.Tip()->GetBlockHash();
    H.chain.CreateAndProcessBlock({tx}, H.miner);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == tip);
    CMineableSchedule sched;
    BOOST_CHECK(!pmineablecache->ReadSchedule(issue.strMineableAsset, sched));
    BOOST_CHECK(!MineableAssetExists(issue.strMineableAsset));
}

BOOST_AUTO_TEST_CASE(mineable_second_issuance_is_rejected)
{
    // A second issuemineable for the same root used to overwrite the
    // schedule and reset its minted and claimed counters.
    ActivateAssetDeploymentsOnChain(*this, true, true);
    MineableChainHelper H(*this);
    const std::string root = H.IssueRootAndMineableOnChain(400 * COIN, 100 * COIN, 2);
    const std::string asset = MineableAssetNameFromRoot(root);
    H.MineBlocks(4);
    H.ClaimAsset(asset);
    CMineableSchedule before;
    BOOST_REQUIRE(pmineablecache->ReadSchedule(asset, before));
    BOOST_REQUIRE(before.nTotalMinted > 0);

    CIssueMineable again = H.DefaultIssueParams(root, 400 * COIN, 100 * COIN, 2);
    std::string err;
    BOOST_CHECK(!ContextualCheckIssueMineable(passets, pmineablecache, again, "", 0, err));
    BOOST_CHECK_EQUAL(err, "bad-txns-mineable-schedule-exists");

    const uint256 tip = chainActive.Tip()->GetBlockHash();
    H.chain.CreateAndProcessBlock({H.BuildIssueMineableTx(again)}, H.miner);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == tip);
    CMineableSchedule after;
    BOOST_REQUIRE(pmineablecache->ReadSchedule(asset, after));
    BOOST_CHECK_EQUAL(after.nTotalMinted, before.nTotalMinted);
    BOOST_CHECK_EQUAL(after.nClaimedPeriods, before.nClaimedPeriods);
}

BOOST_AUTO_TEST_CASE(mineable_block_before_activation_is_rejected)
{
    // The tip-wide switch says active, the parent block says not: blocks
    // follow the parent block's deployment state.
    ActivateAssetDeploymentsOnChain(*this, false, true);
    BOOST_REQUIRE(IsMineableAssetsDeployed());
    MineableChainHelper H(*this);
    const std::string root = H.NextRootName();
    H.IssueRootOnChain(root);
    CIssueMineable issue = H.DefaultIssueParams(root, 400 * COIN, 100 * COIN, 4);

    const uint256 tip = chainActive.Tip()->GetBlockHash();
    H.chain.CreateAndProcessBlock({H.BuildIssueMineableTx(issue)}, H.miner);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == tip);
    CMineableSchedule sched;
    BOOST_CHECK(!pmineablecache->ReadSchedule(issue.strMineableAsset, sched));
}

BOOST_AUTO_TEST_CASE(mineable_reissue_without_asset_index)
{
    // Block validity must not depend on -assetindex. The owner check used to
    // read the address index, so nodes without it rejected valid extensions.
    ActivateAssetDeploymentsOnChain(*this, true, true);
    MineableChainHelper H(*this);
    const std::string root = H.IssueRootAndMineableOnChain(300 * COIN, 50 * COIN, 5, true, 600 * COIN);
    const std::string asset = MineableAssetNameFromRoot(root);

    CMineableSchedule issued;
    BOOST_REQUIRE(pmineablecache->ReadSchedule(asset, issued));

    fAssetIndex = false;
    CReissueMineableSchedule reissue;
    reissue.strMineableAsset = asset;
    reissue.nAddQty = 50 * COIN;
    H.ReissueOnChain(root, reissue);
    fAssetIndex = true;

    CMineableSchedule extended;
    BOOST_REQUIRE(pmineablecache->ReadSchedule(asset, extended));
    BOOST_CHECK_EQUAL(extended.nTotalQty, issued.nTotalQty + 50 * COIN);
}

static bool SameSchedule(const CMineableSchedule& a, const CMineableSchedule& b)
{
    CDataStream sa(SER_DISK, CLIENT_VERSION), sb(SER_DISK, CLIENT_VERSION);
    sa << a;
    sb << b;
    return sa.str() == sb.str();
}

BOOST_AUTO_TEST_CASE(mineable_reorg_across_a_gap_and_a_resume)
{
    ActivateAssetDeploymentsOnChain(*this, true, true);
    MineableChainHelper H(*this);
    const std::string root = H.IssueRootAndMineableOnChain(200 * COIN, 100 * COIN, 2, true, 600 * COIN);
    const std::string asset = MineableAssetNameFromRoot(root);
    const int start = chainActive.Height();

    // Two funded periods run out at start + 4.
    H.MineBlocks(7);
    CMineableSchedule inGap;
    BOOST_REQUIRE(pmineablecache->ReadSchedule(asset, inGap));
    BOOST_CHECK_EQUAL(inGap.nMaturedPeriods, 2);
    BOOST_CHECK_EQUAL(inGap.nResumeHeight, start + 4);
    BOOST_CHECK(inGap.IsOnHold());

    // A claim of what matured still works on hold.
    H.ClaimAsset(asset);
    CMineableSchedule claimedInGap;
    BOOST_REQUIRE(pmineablecache->ReadSchedule(asset, claimedInGap));
    BOOST_CHECK_EQUAL(claimedInGap.nClaimedPeriods, 2);
    BOOST_CHECK(claimedInGap.fActive);

    CReissueMineableSchedule reissue;
    reissue.strMineableAsset = asset;
    reissue.nAddQty = 200 * COIN;
    H.ReissueOnChain(root, reissue);
    CBlockIndex* resumeBlock = chainActive.Tip();
    CMineableSchedule resumed;
    BOOST_REQUIRE(pmineablecache->ReadSchedule(asset, resumed));
    BOOST_CHECK_EQUAL(resumed.nResumeHeight, resumeBlock->nHeight);
    BOOST_CHECK_EQUAL(resumed.nMaturedPeriods, 2);
    BOOST_CHECK(!resumed.IsOnHold());

    H.MineBlocks(1);
    CMineableSchedule notYet;
    BOOST_REQUIRE(pmineablecache->ReadSchedule(asset, notYet));
    BOOST_CHECK_EQUAL(notYet.nMaturedPeriods, 2);
    H.MineBlocks(1);
    CMineableSchedule tip;
    BOOST_REQUIRE(pmineablecache->ReadSchedule(asset, tip));
    BOOST_CHECK_EQUAL(tip.nMaturedPeriods, 3);
    CBlockIndex* top = chainActive.Tip();

    // Undo the resume: exactly the state on hold returns.
    H.InvalidateFrom(resumeBlock);
    CMineableSchedule undone;
    BOOST_REQUIRE(pmineablecache->ReadSchedule(asset, undone));
    BOOST_CHECK(SameSchedule(undone, claimedInGap));

    // And forward again, to exactly the same state.
    H.Reconsider(resumeBlock);
    BOOST_CHECK(chainActive.Tip() == top);
    CMineableSchedule redone;
    BOOST_REQUIRE(pmineablecache->ReadSchedule(asset, redone));
    BOOST_CHECK(SameSchedule(redone, tip));
}

BOOST_AUTO_TEST_CASE(mineable_fund_only_chain_claim)
{
    ActivateAssetDeploymentsOnChain(*this, true, true);
    MineableChainHelper H(*this);
    const std::string root = H.NextRootName();
    H.IssueRootOnChain(root);
    CIssueMineable issue = H.DefaultIssueParams(root, 400 * COIN, 100 * COIN, 1);
    issue.nFundAmt = 100 * COIN;
    H.IssueMineableOnChain(issue);
    H.MineBlocks(1);
    BOOST_CHECK_EQUAL(H.AccruedForAsset(issue.strMineableAsset, chainActive.Height() + 1), 200 * COIN);
    H.ClaimAsset(issue.strMineableAsset);
    CMineableSchedule s;
    BOOST_REQUIRE(pmineablecache->ReadSchedule(issue.strMineableAsset, s));
    BOOST_CHECK_EQUAL(s.nTotalMinted, 200 * COIN);
}

BOOST_AUTO_TEST_CASE(mineable_issue_refused_without_pq_asset_rules)
{
    // Mineable active, PQ asset rules not: a schedule is refused whatever the owner token looks like.
    ActivateAssetDeploymentsOnChain(*this, true, false);
    CIssueMineable issue;
    issue.strRootAsset = "NOPQROOT";
    issue.strMineableAsset = "&NOPQROOT";
    issue.nTotalQty = 400 * COIN;
    issue.nPerBlock = 100 * COIN;
    issue.nNthBlock = 4;
    const CScript miner = MinerScript(coinbaseKey);

    CMutableTransaction rootTx;
    rootTx.vin.emplace_back(COutPoint(coinbaseTxns[0].GetHash(), 0));
    CNewAsset asset(issue.strRootAsset, COIN, 0, 1, 0, "");
    rootTx.vout.emplace_back(GetIssueAssetBurnAmount(), IssueBurnScript());
    rootTx.vout.emplace_back(50 * COIN, miner);
    CScript ownerScript = miner;
    asset.ConstructOwnerTransaction(ownerScript);
    rootTx.vout.emplace_back(0, ownerScript);
    CScript assetScript = miner;
    asset.ConstructTransaction(assetScript);
    rootTx.vout.emplace_back(0, assetScript);
    CBasicKeyStore keystore;
    keystore.AddKey(coinbaseKey);
    BOOST_REQUIRE(SignSignature(keystore, coinbaseTxns[0], rootTx, 0, SIGHASH_ALL));
    CreateAndProcessBlock({rootTx}, miner);
    BOOST_REQUIRE(MineableAssetExists(issue.strRootAsset));

    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint(rootTx.GetHash(), 2));
    tx.vin.emplace_back(COutPoint(coinbaseTxns[1].GetHash(), 0));
    tx.vout.emplace_back(CalculateMineableIssuanceCost(issue), IssueBurnScript());
    tx.vout.emplace_back(50 * COIN, miner);
    CScript ownerReturn = miner;
    CAssetTransfer(issue.strRootAsset + OWNER_TAG, OWNER_ASSET_AMOUNT).ConstructTransaction(ownerReturn);
    tx.vout.emplace_back(0, ownerReturn);
    CScript data = miner;
    issue.ConstructTransaction(data);
    tx.vout.emplace_back(0, data);
    BOOST_REQUIRE(SignSignature(keystore, rootTx, tx, 0, SIGHASH_ALL));
    BOOST_REQUIRE(SignSignature(keystore, coinbaseTxns[1], tx, 1, SIGHASH_ALL));

    std::string err;
    BOOST_CHECK_MESSAGE(CTransaction(tx).VerifyIssueMineable(err), err);
    const uint256 before = chainActive.Tip()->GetBlockHash();
    CreateAndProcessBlock({tx}, miner);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == before);
    CMineableSchedule sched;
    BOOST_CHECK(!pmineablecache->ReadSchedule(issue.strMineableAsset, sched));
}

BOOST_AUTO_TEST_SUITE_END()
