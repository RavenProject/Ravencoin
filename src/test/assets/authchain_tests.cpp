// Copyright (c) 2026 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <assets/assets.h>
#include <assets/authchain.h>
#include <consensus/authchain.h>
#include <consensus/pqanchorbind.h>
#include <consensus/validation.h>
#include <key.h>
#include <policy/policy.h>
#include <script/standard.h>
#include <test/test_raven.h>

#include <boost/test/unit_test.hpp>

#include <map>
#include <set>
#include <string>
#include <vector>

namespace {

const int ACTIVATION = 100;

// Programs whose owner tokens were placed with their pin. Bind() adds one.
std::set<uint256> g_pinned;

class MapAuthView : public CAuthChainView
{
public:
    std::map<std::string, CAuthOwnerPlace> owners;
    std::map<uint256, CAssetAuthPreimage> preimages;

    MapAuthView() { g_pinned.clear(); }

    bool GetOwner(const std::string& name, CAuthOwnerPlace& place) const override
    {
        std::map<std::string, CAuthOwnerPlace>::const_iterator it = owners.find(name);
        if (it == owners.end() || !it->second.IsPresent())
            return false;
        place = it->second;
        if ((place.nVersion == 2 || place.nVersion == 3) && g_pinned.count(place.program))
            place.fPinned = 1;
        return true;
    }

    void SetOwner(const std::string& name, const CAuthOwnerPlace& place) override
    {
        if (!place.IsPresent())
            owners.erase(name);
        else
            owners[name] = place;
    }

    bool GetPreimage(const uint256& program, CAssetAuthPreimage& preimage) const override
    {
        std::map<uint256, CAssetAuthPreimage>::const_iterator it = preimages.find(program);
        if (it == preimages.end())
            return false;
        preimage = it->second;
        return true;
    }

    void SetPreimage(const uint256& program, const CAssetAuthPreimage& preimage) override
    {
        preimages[program] = preimage;
    }

    void ForEachOwner(const std::function<void(const std::string&, const CAuthOwnerPlace&)>& visit) const override
    {
        for (const auto& item : owners) {
            if (item.second.IsPresent())
                visit(item.first, item.second);
        }
    }
};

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

static uint256 Program(unsigned int n)
{
    uint256 program;
    program.begin()[0] = static_cast<unsigned char>(n);
    return program;
}

static CScript Held(const std::string& name, const uint256& program, int nVersion)
{
    CKey key;
    key.MakeNewKey(true);
    CScript legacy = GetScriptForDestination(key.GetPubKey().GetID());
    CAssetTransfer(name, OWNER_ASSET_AMOUNT).ConstructTransaction(legacy);
    CScript out;
    BOOST_REQUIRE(BuildPQOnlyAssetScript(legacy, program, out, nVersion));
    return out;
}

static CAuthOwnerPlace Place(int nVersion, const uint256& program)
{
    CAuthOwnerPlace place;
    place.nVersion = static_cast<uint8_t>(nVersion);
    place.program = program;
    place.fPostActivation = nVersion == 1 ? 0 : 1;
    return place;
}

/** Treat owner tokens at this program as placed with their pin. */
static void Bind(MapBindView&, int, const uint256& program)
{
    g_pinned.insert(program);
}

static CMutableTransaction Deposit(const std::string& name, const uint256& program, int nVersion,
                                   const CAssetAuthPreimage* carrier = nullptr)
{
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vout.emplace_back(0, Held(name, program, nVersion));
    if (carrier) {
        std::vector<CAssetAuthPreimage> preimages(1, *carrier);
        tx.vout.emplace_back(0, AuthChainCarrierScript(preimages));
    }
    return tx;
}

static bool Accepts(const CMutableTransaction& mtx, MapAuthView& chain, MapBindView& anchors,
                    bool fEnforce, int nHeight, std::string& reason)
{
    CValidationState state;
    const std::vector<Coin> noInputs;
    if (!CheckAuthChain(CTransaction(mtx), noInputs, chain, anchors, ACTIVATION, nHeight, fEnforce, state)) {
        reason = state.GetRejectReason();
        return false;
    }
    return true;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(authchain_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(every_mover_traces_to_an_anchored_owner)
{
    const uint256 root = Program(1);
    const uint256 other = Program(2);
    const CAssetAuthPreimage vaultA(1, {"ALPHA!"});
    const CAssetAuthPreimage vaultSelf(1, {"ALPHA!", "ECHO!"});
    const CAssetAuthPreimage vaultBoth(1, {"BETA!", "ECHO!"});
    const uint256 hashA = vaultA.GetHash();
    const uint256 hashSelf = vaultSelf.GetHash();
    const uint256 hashBoth = vaultBoth.GetHash();

    MapAuthView chain;
    MapBindView anchors;
    chain.SetOwner("ALPHA!", Place(2, root));
    chain.SetOwner("BETA!", Place(2, other));
    Bind(anchors, 2, root);
    chain.SetPreimage(hashA, vaultA);

    std::string reason;
    BOOST_CHECK(Accepts(Deposit("ECHO!", hashA, 4), chain, anchors, true, ACTIVATION, reason));
    BOOST_CHECK(!Accepts(Deposit("ECHO!", hashSelf, 4, &vaultSelf), chain, anchors, true, ACTIVATION, reason));
    BOOST_CHECK_EQUAL(reason, "bad-txns-assetauth-chain");

    // One anchored mover is not enough. ECHO! is anchored and BETA! is only a post-quantum place.
    const uint256 echoRoot = Program(3);
    chain.SetOwner("ECHO!", Place(2, echoRoot));
    Bind(anchors, 2, echoRoot);
    chain.SetPreimage(hashBoth, vaultBoth);
    BOOST_CHECK(!Accepts(Deposit("ALPHA!", hashBoth, 4), chain, anchors, true, ACTIVATION, reason));

    // The same deposit is recorded before the rule is enforced, and ignored before activation.
    BOOST_CHECK(Accepts(Deposit("ECHO!", hashSelf, 4, &vaultSelf), chain, anchors, false, ACTIVATION, reason));
    BOOST_CHECK(Accepts(Deposit("ECHO!", hashSelf, 4, &vaultSelf), chain, anchors, true, ACTIVATION - 1, reason));

    // A carrier in the depositing transaction reveals a program the index does not know.
    const uint256 deltaRoot = Program(5);
    chain.SetOwner("DELTA!", Place(2, deltaRoot));
    Bind(anchors, 2, deltaRoot);
    const CAssetAuthPreimage fresh(1, {"DELTA!"});
    CMutableTransaction revealed = Deposit("GAMMA!", fresh.GetHash(), 4, &fresh);
    BOOST_CHECK(Accepts(revealed, chain, anchors, true, ACTIVATION, reason));
    std::set<std::string> touched;
    std::set<uint256> freshPrograms;
    std::string strError;
    BOOST_CHECK(ApplyAuthChain(CTransaction(revealed), {}, chain, ACTIVATION, ACTIVATION, touched, freshPrograms, strError));
    CAuthOwnerPlace placed;
    BOOST_CHECK(chain.GetOwner("GAMMA!", placed));
    BOOST_CHECK_EQUAL(placed.nVersion, 4);
    BOOST_CHECK(freshPrograms.count(fresh.GetHash()));

    // No carrier and no stored preimage fails closed.
    BOOST_CHECK(!Accepts(Deposit("GAMMA!", Program(9), 4), chain, anchors, true, ACTIVATION, reason));
    BOOST_CHECK_EQUAL(reason, "bad-txns-assetauth-chain");
}

BOOST_AUTO_TEST_CASE(a_loop_does_not_reach_an_anchor)
{
    const uint256 root = Program(1);
    const CAssetAuthPreimage vaultA(1, {"ALPHA!"});
    const CAssetAuthPreimage vaultE(1, {"ECHO!"});
    const uint256 hashA = vaultA.GetHash();
    const uint256 hashE = vaultE.GetHash();

    MapAuthView chain;
    MapBindView anchors;
    chain.SetOwner("ALPHA!", Place(2, root));
    chain.SetOwner("ECHO!", Place(4, hashA));
    Bind(anchors, 2, root);
    chain.SetPreimage(hashA, vaultA);
    chain.SetPreimage(hashE, vaultE);

    std::string reason;
    // ALPHA! would move into the vault ECHO! authorizes, and ECHO! already sits
    // in the vault ALPHA! authorizes.
    BOOST_CHECK(!Accepts(Deposit("ALPHA!", hashE, 4), chain, anchors, true, ACTIVATION, reason));
    BOOST_CHECK_EQUAL(reason, "bad-txns-assetauth-chain");

    // A classical holder is not an anchored root.
    chain.SetOwner("ECHO!", Place(1, uint256()));
    BOOST_CHECK(!Accepts(Deposit("ALPHA!", hashE, 4), chain, anchors, true, ACTIVATION, reason));

    // Vaults are checked when a token is placed in them, not again when a
    // mover they name changes. Spending the root's anchor is guarded by the
    // anchor bind rule; the auth chain does not re-check ECHO!'s vault.
    chain.SetOwner("ECHO!", Place(4, hashA));
    chain.SetOwner("ALPHA!", Place(2, root));
    CMutableTransaction spend;
    spend.nVersion = 2;
    spend.vin.resize(1);
    spend.vout.emplace_back(COIN, GetScriptForDestination(CKeyID(uint160())));
    Coin anchor(CTxOut(COIN, GetScriptForWitnessV2PQ(root)), ACTIVATION, false);
    CValidationState state;
    BOOST_CHECK(CheckAuthChain(CTransaction(spend), {anchor}, chain, anchors, ACTIVATION, ACTIVATION, true, state));
}

BOOST_AUTO_TEST_CASE(a_third_party_vault_cannot_pin_someone_elses_owner_token)
{
    const uint256 root = Program(1);
    const CAssetAuthPreimage victimVault(1, {"VICTIM!"});
    const uint256 hashVictim = victimVault.GetHash();

    MapAuthView chain;
    MapBindView anchors;
    chain.SetOwner("VICTIM!", Place(2, root));
    Bind(anchors, 2, root);

    // An attacker parks their own owner token in a vault that names VICTIM!.
    std::string reason;
    CMutableTransaction park = Deposit("ATTACKER!", hashVictim, 4, &victimVault);
    BOOST_REQUIRE(Accepts(park, chain, anchors, true, ACTIVATION, reason));
    std::set<std::string> touched;
    std::set<uint256> fresh;
    std::string strError;
    BOOST_REQUIRE(ApplyAuthChain(CTransaction(park), {}, chain, ACTIVATION, ACTIVATION, touched, fresh, strError));

    // VICTIM!'s holder can still move it to a classical address.
    CMutableTransaction move;
    move.nVersion = 2;
    move.vin.resize(1);
    CKey key;
    key.MakeNewKey(true);
    CScript classical = GetScriptForDestination(key.GetPubKey().GetID());
    CAssetTransfer("VICTIM!", OWNER_ASSET_AMOUNT).ConstructTransaction(classical);
    move.vout.emplace_back(0, classical);
    Coin held(CTxOut(0, Held("VICTIM!", root, 2)), ACTIVATION, false);
    CValidationState state;
    BOOST_CHECK(CheckAuthChain(CTransaction(move), {held}, chain, anchors, ACTIVATION, ACTIVATION + 1, true, state));
}

BOOST_AUTO_TEST_CASE(wide_layered_vaults_are_checked_in_bounded_time)
{
    // Layer 0 is fifteen anchored roots. Each later layer is fifteen tokens all
    // parked in one vault naming every token of the layer below. Without
    // memoisation tracing the top would visit 15^layers paths.
    const int width = 15;
    const int layers = 8;
    MapAuthView chain;
    MapBindView anchors;
    std::vector<std::string> below;
    for (int i = 0; i < width; ++i) {
        const std::string name = strprintf("L0T%d!", i);
        chain.SetOwner(name, Place(2, Program(10 + i)));
        Bind(anchors, 2, Program(10 + i));
        below.push_back(name);
    }
    for (int layer = 1; layer < layers; ++layer) {
        const CAssetAuthPreimage vault(1, below);
        chain.SetPreimage(vault.GetHash(), vault);
        std::vector<std::string> names;
        for (int i = 0; i < width; ++i) {
            const std::string name = strprintf("L%dT%d!", layer, i);
            chain.SetOwner(name, Place(4, vault.GetHash()));
            names.push_back(name);
        }
        below = names;
    }
    const CAssetAuthPreimage top(1, below);
    chain.SetPreimage(top.GetHash(), top);

    std::string reason;
    const int64_t start = GetTimeMillis();
    BOOST_CHECK(Accepts(Deposit("TOP!", top.GetHash(), 4), chain, anchors, true, ACTIVATION, reason));
    BOOST_CHECK(GetTimeMillis() - start < 2000);
}

BOOST_AUTO_TEST_CASE(a_trace_over_the_visit_budget_fails_closed)
{
    // A chain of 200 single-mover vaults is deeper than the limit.
    MapAuthView chain;
    MapBindView anchors;
    chain.SetOwner("C0!", Place(2, Program(1)));
    Bind(anchors, 2, Program(1));
    std::string prev = "C0!";
    for (int i = 1; i < 200; ++i) {
        const CAssetAuthPreimage vault(1, {prev});
        chain.SetPreimage(vault.GetHash(), vault);
        const std::string name = strprintf("C%d!", i);
        chain.SetOwner(name, Place(4, vault.GetHash()));
        prev = name;
    }
    const CAssetAuthPreimage top(1, {prev});
    chain.SetPreimage(top.GetHash(), top);
    std::string reason;
    BOOST_CHECK(!Accepts(Deposit("DEEP!", top.GetHash(), 4), chain, anchors, true, ACTIVATION, reason));
    BOOST_CHECK_EQUAL(reason, "bad-txns-assetauth-chain");
}

BOOST_AUTO_TEST_CASE(carrier_is_standard_above_the_datacarrier_limit)
{
    std::vector<std::string> names;
    for (int i = 0; i < MAX_ASSET_AUTH_NAMES; ++i)
        names.push_back(strprintf("ANCHOR%02d!", i));
    const CAssetAuthPreimage wide(1, names);
    std::string strError;
    BOOST_REQUIRE(wide.IsValid(strError));
    const CScript carrier = AuthChainCarrierScript({wide});
    BOOST_CHECK(carrier.size() > nMaxDatacarrierBytes);
    BOOST_CHECK(carrier.size() <= MAX_SCRIPT_SIZE);
    txnouttype whichType;
    BOOST_CHECK(IsStandard(carrier, whichType, true));
    BOOST_CHECK_EQUAL(whichType, TX_NULL_DATA);

    CScript ordinary;
    ordinary << OP_RETURN << std::vector<unsigned char>(nMaxDatacarrierBytes, 0x11);
    BOOST_CHECK(!IsStandard(ordinary, whichType, true));
}

BOOST_AUTO_TEST_CASE(index_round_trip_and_undo)
{
    CAuthChainDB db(1 << 20, true, true);
    CAuthChainCache stored(&db);
    BOOST_REQUIRE(stored.Load());

    const uint256 root = Program(4);
    const CAssetAuthPreimage vault(1, {"ALPHA!"});
    stored.SetOwner("ALPHA!", Place(2, root));
    stored.SetPreimage(vault.GetHash(), vault);
    const uint256 tip = Program(8);
    stored.SetBestBlock(tip);
    BOOST_REQUIRE(stored.Flush());

    CAuthChainCache loaded(&db);
    BOOST_REQUIRE(loaded.Load());
    CAuthOwnerPlace place;
    CAssetAuthPreimage read;
    uint256 best;
    BOOST_CHECK(loaded.GetOwner("ALPHA!", place));
    BOOST_CHECK(place == Place(2, root));
    BOOST_CHECK(loaded.GetPreimage(vault.GetHash(), read));
    BOOST_CHECK_EQUAL(read.vOwnerAssetNames.size(), 1U);
    BOOST_CHECK(loaded.BestBlock(best));
    BOOST_CHECK(best == tip);

    CAuthChainCache child(&loaded);
    child.SetOwner("ALPHA!", Place(4, vault.GetHash()));
    CAuthChainBlockUndo undo;
    BOOST_REQUIRE(child.BuildUndo(undo));
    BOOST_REQUIRE_EQUAL(undo.vOwners.size(), 1U);
    BOOST_REQUIRE(undo.vOwners[0].fExisted);
    BOOST_REQUIRE(child.Flush());
    BOOST_CHECK(loaded.GetOwner("ALPHA!", place));
    BOOST_CHECK_EQUAL(place.nVersion, 4);

    loaded.SetOwner("ALPHA!", undo.vOwners[0].place);
    BOOST_CHECK(loaded.GetOwner("ALPHA!", place));
    BOOST_CHECK(place == Place(2, root));
}

BOOST_AUTO_TEST_SUITE_END()
