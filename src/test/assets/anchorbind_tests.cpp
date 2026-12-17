// Copyright (c) 2026 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <assets/anchorbind.h>
#include <assets/assets.h>
#include <consensus/pqanchorbind.h>
#include <consensus/validation.h>
#include <key.h>
#include <script/standard.h>
#include <test/test_raven.h>

#include <boost/test/unit_test.hpp>

#include <map>
#include <string>

namespace {

class MapBindView : public CAnchorBindView
{
public:
    std::map<CAnchorBindKey, CAnchorBindState> states;

    bool Get(const CAnchorBindKey& key, CAnchorBindState& state) const override
    {
        std::map<CAnchorBindKey, CAnchorBindState>::const_iterator it = states.find(key);
        if (it == states.end())
            return false;
        state = it->second;
        return true;
    }

    void Set(const CAnchorBindKey& key, const CAnchorBindState& state) override
    {
        if (state.IsEmpty())
            states.erase(key);
        else
            states[key] = state;
    }
};

static const int ACTIVATION = 100;

static uint256 Program(uint32_t n)
{
    return uint256S(strprintf("%064x", 0xabcd0000u + n));
}

static CScript Protected(const std::string& name, CAmount amount, const uint256& program, int nVersion)
{
    CKey key;
    key.MakeNewKey(true);
    CScript legacy = GetScriptForDestination(key.GetPubKey().GetID());
    CAssetTransfer(name, amount).ConstructTransaction(legacy);
    CScript out;
    BOOST_REQUIRE(BuildPQOnlyAssetScript(legacy, program, out, nVersion));
    return out;
}

static CScript Native(const uint256& program, int nVersion)
{
    if (nVersion == 2)
        return GetScriptForWitnessV2PQ(program);
    return CScript() << OP_3 << ToByteVector(program);
}

static Coin SpentCoin(const CScript& script, CAmount value, int nHeight)
{
    return Coin(CTxOut(value, script), nHeight, false);
}

static bool Accept(const CMutableTransaction& mtx, const std::vector<Coin>& coins, MapBindView& view,
                   bool fEnforce, int nHeight, std::string& reason)
{
    CTransaction tx(mtx);
    CValidationState state;
    if (!CheckPQAnchorBind(tx, coins, view, ACTIVATION, nHeight, fEnforce, state)) {
        reason = state.GetRejectReason();
        return false;
    }
    return ApplyPQAnchorBind(tx, coins, view, ACTIVATION, nHeight, reason);
}

static CAnchorBindState Batch(const MapBindView& view, const CTransaction& tx, const uint256& program)
{
    CAnchorBindState state;
    view.Get(CAnchorBindKey(tx.GetHash(), 2, program), state);
    return state;
}

std::vector<Coin> Funding()
{
    return std::vector<Coin>(1, SpentCoin(CScript() << OP_TRUE, 50 * COIN, ACTIVATION));
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(anchorbind_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(an_asset_paid_to_a_pq_address_needs_its_pin)
{
    MapBindView view;
    const uint256 program = Program(1);
    std::string reason;

    CMutableTransaction unpinned;
    unpinned.vin.emplace_back(COutPoint(uint256S("01"), 0));
    unpinned.vout.emplace_back(0, Protected("PIN", COIN, program, 2));
    BOOST_CHECK(!Accept(unpinned, Funding(), view, true, ACTIVATION, reason));
    BOOST_CHECK_EQUAL(reason, "bad-pq-pin-missing");
    // Before enforcement it is recorded as an untracked batch.
    BOOST_CHECK(Accept(unpinned, Funding(), view, false, ACTIVATION, reason));
    BOOST_CHECK(view.states.empty());

    // A 1 sat pin, after the assets: the pin is the first RVN output to the program.
    CMutableTransaction pinned;
    pinned.vin.emplace_back(COutPoint(uint256S("02"), 0));
    pinned.vout.emplace_back(0, Protected("PIN", COIN, program, 2));
    pinned.vout.emplace_back(0, Protected("PIN!", OWNER_ASSET_AMOUNT, program, 2));
    pinned.vout.emplace_back(1, Native(program, 2));
    pinned.vout.emplace_back(COIN, Native(program, 2));
    BOOST_REQUIRE(Accept(pinned, Funding(), view, true, ACTIVATION, reason));
    const CAnchorBindState batch = Batch(view, CTransaction(pinned), program);
    BOOST_CHECK_EQUAL(batch.nPin, 2u);
    BOOST_CHECK(batch.vLinked == std::vector<uint32_t>({0, 1}));
    BOOST_CHECK(IsLivePQPin(view, COutPoint(CTransaction(pinned).GetHash(), 2), Native(program, 2)));
    BOOST_CHECK(!IsLivePQPin(view, COutPoint(CTransaction(pinned).GetHash(), 3), Native(program, 2)));
}

BOOST_AUTO_TEST_CASE(a_pin_leaves_only_with_the_rest_of_its_batch)
{
    MapBindView seed;
    const uint256 program = Program(2);
    std::string reason;
    CMutableTransaction create;
    create.vin.emplace_back(COutPoint(uint256S("03"), 0));
    create.vout.emplace_back(0, Protected("PIN", COIN, program, 2));
    create.vout.emplace_back(0, Protected("PIN", COIN, program, 2));
    create.vout.emplace_back(1, Native(program, 2));
    BOOST_REQUIRE(Accept(create, Funding(), seed, true, ACTIVATION, reason));
    const uint256 txid = CTransaction(create).GetHash();
    const Coin asset = SpentCoin(Protected("PIN", COIN, program, 2), 0, ACTIVATION);
    const Coin pin = SpentCoin(Native(program, 2), 1, ACTIVATION);
    const Coin gas = SpentCoin(CScript() << OP_TRUE, COIN, ACTIVATION);

    // The pin with one of two assets.
    {
        MapBindView view = seed;
        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint(txid, 2));
        tx.vin.emplace_back(COutPoint(txid, 0));
        tx.vin.emplace_back(COutPoint(uint256S("04"), 0));
        tx.vout.emplace_back(0, Protected("PIN", COIN, Program(9), 2));
        tx.vout.emplace_back(1, Native(Program(9), 2));
        BOOST_CHECK(!Accept(tx, {pin, asset, gas}, view, true, ACTIVATION + 1, reason));
        BOOST_CHECK_EQUAL(reason, "bad-pq-pin-spend");
    }
    // The pin with the whole batch: the batch is gone.
    {
        MapBindView view = seed;
        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint(txid, 2));
        tx.vin.emplace_back(COutPoint(txid, 0));
        tx.vin.emplace_back(COutPoint(txid, 1));
        tx.vout.emplace_back(0, Protected("PIN", 2 * COIN, Program(9), 2));
        tx.vout.emplace_back(1, Native(Program(9), 2));
        BOOST_CHECK(Accept(tx, {pin, asset, asset}, view, true, ACTIVATION + 1, reason));
        BOOST_CHECK(Batch(view, CTransaction(create), program).IsEmpty());
    }
    // Batch assets can leave without the pin; after the last one the pin is ordinary.
    {
        MapBindView view = seed;
        CMutableTransaction first;
        first.vin.emplace_back(COutPoint(txid, 0));
        first.vin.emplace_back(COutPoint(uint256S("05"), 0));
        first.vout.emplace_back(0, Protected("PIN", COIN, Program(9), 2));
        first.vout.emplace_back(1, Native(Program(9), 2));
        BOOST_REQUIRE(Accept(first, {asset, gas}, view, true, ACTIVATION + 1, reason));
        BOOST_CHECK(Batch(view, CTransaction(create), program).vLinked == std::vector<uint32_t>({1}));

        CMutableTransaction pinOnly;
        pinOnly.vin.emplace_back(COutPoint(txid, 2));
        pinOnly.vout.emplace_back(0, CScript() << OP_TRUE);
        BOOST_CHECK(!Accept(pinOnly, {pin}, view, true, ACTIVATION + 2, reason));
        BOOST_CHECK_EQUAL(reason, "bad-pq-pin-spend");

        CMutableTransaction last;
        last.vin.emplace_back(COutPoint(txid, 1));
        last.vin.emplace_back(COutPoint(uint256S("06"), 0));
        last.vout.emplace_back(0, Protected("PIN", COIN, Program(9), 2));
        last.vout.emplace_back(1, Native(Program(9), 2));
        BOOST_REQUIRE(Accept(last, {asset, gas}, view, true, ACTIVATION + 2, reason));
        BOOST_CHECK(Accept(pinOnly, {pin}, view, true, ACTIVATION + 3, reason));
    }
}

BOOST_AUTO_TEST_CASE(other_deposits_carry_their_own_pin)
{
    MapBindView view;
    const uint256 program = Program(3);
    std::string reason;
    CMutableTransaction mine;
    mine.vin.emplace_back(COutPoint(uint256S("07"), 0));
    mine.vout.emplace_back(0, Protected("PIN", COIN, program, 2));
    mine.vout.emplace_back(1, Native(program, 2));
    BOOST_REQUIRE(Accept(mine, Funding(), view, true, ACTIVATION, reason));
    CMutableTransaction dust;
    dust.vin.emplace_back(COutPoint(uint256S("08"), 0));
    dust.vout.emplace_back(0, Protected("DUST", 1, program, 2));
    dust.vout.emplace_back(1, Native(program, 2));
    BOOST_REQUIRE(Accept(dust, Funding(), view, true, ACTIVATION + 1, reason));

    // My pin leaves with my asset alone; the dust batch is untouched.
    const uint256 txid = CTransaction(mine).GetHash();
    CMutableTransaction move;
    move.vin.emplace_back(COutPoint(txid, 1));
    move.vin.emplace_back(COutPoint(txid, 0));
    move.vout.emplace_back(0, Protected("PIN", COIN, Program(9), 2));
    move.vout.emplace_back(1, Native(Program(9), 2));
    std::vector<Coin> coins;
    coins.push_back(SpentCoin(Native(program, 2), 1, ACTIVATION));
    coins.push_back(SpentCoin(Protected("PIN", COIN, program, 2), 0, ACTIVATION));
    BOOST_CHECK(Accept(move, coins, view, true, ACTIVATION + 2, reason));
    BOOST_CHECK(Batch(view, CTransaction(dust), program).IsBound());
}

BOOST_AUTO_TEST_CASE(a_coinbase_claim_to_a_pq_address_needs_a_pin)
{
    MapBindView view;
    const uint256 program = Program(4);
    std::string reason;
    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vin[0].scriptSig = CScript() << OP_1 << OP_1;
    coinbase.vout.emplace_back(50 * COIN, CScript() << OP_TRUE);
    coinbase.vout.emplace_back(0, Protected("MINE", COIN, program, 2));
    BOOST_CHECK(!Accept(coinbase, {}, view, true, ACTIVATION, reason));
    BOOST_CHECK_EQUAL(reason, "bad-pq-pin-missing");
    coinbase.vout.emplace_back(1, Native(program, 2));
    BOOST_CHECK(Accept(coinbase, {}, view, true, ACTIVATION, reason));
}

BOOST_AUTO_TEST_CASE(p2ah_outputs_and_preactivation_coins_are_not_pinned)
{
    MapBindView view;
    const uint256 program = Program(5);
    std::string reason;
    CMutableTransaction p2ah;
    p2ah.vin.emplace_back(COutPoint(uint256S("09"), 0));
    p2ah.vout.emplace_back(0, Protected("PIN", COIN, program, 4));
    BOOST_CHECK(Accept(p2ah, Funding(), view, true, ACTIVATION, reason));
    BOOST_CHECK(view.states.empty());

    // A pinned batch created before activation is not tracked.
    CMutableTransaction early;
    early.vin.emplace_back(COutPoint(uint256S("0a"), 0));
    early.vout.emplace_back(0, Protected("PIN", COIN, program, 2));
    early.vout.emplace_back(1, Native(program, 2));
    BOOST_CHECK(Accept(early, Funding(), view, true, ACTIVATION - 1, reason));
    BOOST_CHECK(view.states.empty());
}

BOOST_AUTO_TEST_CASE(cache_undo_restores_the_previous_batch)
{
    CAnchorBindCache base(static_cast<CAnchorBindDB*>(nullptr));
    const uint256 program = Program(6);
    std::string reason;
    CMutableTransaction create;
    create.vin.emplace_back(COutPoint(uint256S("0b"), 0));
    create.vout.emplace_back(0, Protected("PIN!", OWNER_ASSET_AMOUNT, program, 2));
    create.vout.emplace_back(1, Native(program, 2));
    const CAnchorBindKey key(CTransaction(create).GetHash(), 2, program);
    {
        CAnchorBindCache layer(&base);
        BOOST_REQUIRE(ApplyPQAnchorBind(CTransaction(create), Funding(), layer, ACTIVATION, ACTIVATION, reason));
        CAnchorBindBlockUndo undo;
        BOOST_CHECK(layer.BuildUndo(undo));
        BOOST_CHECK_EQUAL(undo.vPrograms.size(), 1u);
        BOOST_CHECK(!undo.vPrograms[0].fExisted);
        BOOST_CHECK(layer.Flush());
    }
    CAnchorBindState batch;
    BOOST_REQUIRE(base.Get(key, batch));
    BOOST_CHECK(batch.IsBound());

    CMutableTransaction drop;
    drop.vin.emplace_back(COutPoint(key.txid, 1));
    drop.vin.emplace_back(COutPoint(key.txid, 0));
    drop.vout.emplace_back(COIN, CScript() << OP_TRUE);
    std::vector<Coin> spent;
    spent.push_back(SpentCoin(Native(program, 2), 1, ACTIVATION));
    spent.push_back(SpentCoin(Protected("PIN!", OWNER_ASSET_AMOUNT, program, 2), 0, ACTIVATION));
    CAnchorBindBlockUndo undo;
    {
        CAnchorBindCache layer(&base);
        BOOST_REQUIRE(ApplyPQAnchorBind(CTransaction(drop), spent, layer, ACTIVATION, ACTIVATION + 1, reason));
        BOOST_CHECK(layer.BuildUndo(undo));
        BOOST_CHECK(layer.Flush());
    }
    BOOST_CHECK(!base.Get(key, batch));
    BOOST_REQUIRE_EQUAL(undo.vPrograms.size(), 1u);
    BOOST_CHECK(undo.vPrograms[0].fExisted);
    base.Set(undo.vPrograms[0].key, undo.vPrograms[0].state);
    BOOST_REQUIRE(base.Get(key, batch));
    BOOST_CHECK_EQUAL(batch.nPin, 1u);
    BOOST_CHECK(batch.vLinked == std::vector<uint32_t>({0}));
}

BOOST_AUTO_TEST_SUITE_END()
