// Copyright (c) 2021-2026 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// RIP-25 pay-to-asset-hash (P2AH): native witness v4 OP_4 <SHA256(preimage)>,
// assets held by a P2AH in the protected OP_1 OP_4 form (preimage in the
// scriptSig), and authorization rooted only in protected owner tokens held at
// a PQ key (OP_1 OP_1) or a PQ script (OP_1 OP_3).

#include <assets/assets.h>

#include <test/test_raven.h>

#include <boost/test/unit_test.hpp>

#include <amount.h>
#include <base58.h>
#include <chainparams.h>
#include <crypto/sha256.h>
#include <script/standard.h>
#include <consensus/validation.h>
#include <consensus/tx_verify.h>
#include <validation.h>
#include <chain.h>
#include <txmempool.h>
#include <undo.h>
#include <arith_uint256.h>
#include <keystore.h>
#include <chrono>
#include <algorithm>

BOOST_FIXTURE_TEST_SUITE(assetauth_tests, BasicTestingSetup)

    static constexpr int ACTIVATION = 10;

    static CAssetAuthPreimage MakePreimage(uint8_t nRequired, std::vector<std::string> vNames)
    {
        std::sort(vNames.begin(), vNames.end());
        return CAssetAuthPreimage(nRequired, vNames);
    }

    static std::vector<unsigned char> RawPreimage(const CAssetAuthPreimage& preimage)
    {
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << preimage;
        return std::vector<unsigned char>(ss.begin(), ss.end());
    }

    // Hand-built serialized preimage bytes (for framing tests)
    static std::vector<unsigned char> RawPreimageBytes(uint8_t nRequired, const std::vector<std::string>& vNames)
    {
        auto pushSize = [](std::vector<unsigned char>& out, uint64_t n) {
            if (n < 253) {
                out.push_back((unsigned char)n);
            } else if (n <= 0xffffU) {
                out.push_back(253);
                out.push_back((unsigned char)(n & 0xff));
                out.push_back((unsigned char)((n >> 8) & 0xff));
            } else {
                out.push_back(254);
                for (int k = 0; k < 4; k++)
                    out.push_back((unsigned char)((n >> (8 * k)) & 0xff));
            }
        };
        std::vector<unsigned char> out;
        out.push_back(nRequired);
        pushSize(out, vNames.size());
        for (const std::string& name : vNames) {
            pushSize(out, name.size());
            out.insert(out.end(), name.begin(), name.end());
        }
        return out;
    }

    // Native witness-v4 P2AH scriptPubKey
    static CScript MakeP2AHScript(const CAssetAuthPreimage& preimage)
    {
        CScript script;
        preimage.ConstructTransaction(script);
        return script;
    }

    // Single push of the serialized preimage (P2AH-held asset inputs)
    static CScript MakeP2AHScriptSig(const CAssetAuthPreimage& preimage)
    {
        return CScript() << RawPreimage(preimage);
    }

    static CScript MakeKeyScript()
    {
        return GetScriptForDestination(DecodeDestination(GetParams().GlobalBurnAddress()));
    }

    static uint256 Program(uint32_t n)
    {
        return uint256S(strprintf("%064x", 0xabcd0000 + n));
    }

    static COutPoint AddCoin(CCoinsViewCache& coins, const CScript& scriptPubKey, CAmount nValue, uint32_t n,
                             int nHeight = ACTIVATION + 10)
    {
        CTxOut txOut(nValue, scriptPubKey);
        COutPoint outpoint(uint256S(strprintf("%064x", 0xdeadbeef00 + n)), n);
        coins.AddCoin(outpoint, Coin(txOut, nHeight, 0), true);
        return outpoint;
    }

    // Protected asset output: version 2 (PQ key), 3 (PQ script) or 4 (P2AH)
    static CScript MakeProtected(const std::string& name, CAmount amount, const uint256& program, int nVersion)
    {
        CScript legacy = MakeKeyScript();
        CAssetTransfer(name, amount).ConstructTransaction(legacy);
        CScript out;
        BOOST_REQUIRE(BuildPQOnlyAssetScript(legacy, program, out, nVersion));
        return out;
    }

    static CScript MakeHeld(const CAssetAuthPreimage& preimage, const std::string& name, CAmount amount)
    {
        return MakeProtected(name, amount, preimage.GetHash(), 4);
    }

    static void AddNativeP2AHInput(CCoinsViewCache& coins, CMutableTransaction& tx, const CAssetAuthPreimage& preimage, uint32_t n)
    {
        tx.vin.emplace_back(AddCoin(coins, MakeP2AHScript(preimage), 50 * COIN, n));
        tx.vin.back().scriptWitness.stack = {RawPreimage(preimage)};
    }

    // A protected owner token plus its matching anchor (witness v2 key or v3 script)
    static void AddPQRoot(CCoinsViewCache& coins, CMutableTransaction& tx, const std::string& owner,
                          const uint256& program, int nVersion, uint32_t n)
    {
        tx.vin.emplace_back(AddCoin(coins, MakeProtected(owner, OWNER_ASSET_AMOUNT, program, nVersion), 0, n));
        const CScript anchor = nVersion == 2 ? GetScriptForWitnessV2PQ(program)
                                             : (CScript() << OP_3 << ToByteVector(program));
        tx.vin.emplace_back(AddCoin(coins, anchor, COIN, n + 500000));
    }

    BOOST_AUTO_TEST_CASE(preimage_validation_test)
    {
        BOOST_TEST_MESSAGE("Running P2AH Preimage Validation Test");

        std::string strError;

        // Valid 1-of-1
        CAssetAuthPreimage p1 = MakePreimage(1, {"ALPHA!"});
        BOOST_CHECK_MESSAGE(p1.IsValid(strError), strError);

        // Valid 2-of-3
        CAssetAuthPreimage p2 = MakePreimage(2, {"ALPHA!", "BETA!", "GAMMA!"});
        BOOST_CHECK_MESSAGE(p2.IsValid(strError), strError);

        // Invalid: zero required
        CAssetAuthPreimage p3 = MakePreimage(0, {"ALPHA!"});
        BOOST_CHECK(!p3.IsValid(strError));

        // Invalid: required more than available
        CAssetAuthPreimage p4 = MakePreimage(2, {"ALPHA!"});
        BOOST_CHECK(!p4.IsValid(strError));

        // Invalid: empty list
        CAssetAuthPreimage p5(1, {});
        BOOST_CHECK(!p5.IsValid(strError));

        // Invalid: not an owner asset name
        CAssetAuthPreimage p6 = MakePreimage(1, {"ALPHA"});
        BOOST_CHECK(!p6.IsValid(strError));

        // Invalid: duplicate names
        CAssetAuthPreimage p7(1, {"ALPHA!", "ALPHA!"});
        BOOST_CHECK(!p7.IsValid(strError));

        // Invalid: unsorted names
        CAssetAuthPreimage p8(1, {"BETA!", "ALPHA!"});
        BOOST_CHECK(!p8.IsValid(strError));

        // Invalid: more than MAX_ASSET_AUTH_NAMES
        std::vector<std::string> vTooMany;
        for (int i = 0; i < MAX_ASSET_AUTH_NAMES + 1; i++)
            vTooMany.push_back(strprintf("ASSET_%02d!", i));
        CAssetAuthPreimage p9 = MakePreimage(1, vTooMany);
        BOOST_CHECK(!p9.IsValid(strError));
    }

    BOOST_AUTO_TEST_CASE(preimage_serialization_test)
    {
        BOOST_TEST_MESSAGE("Running P2AH Preimage Serialization Test");

        CAssetAuthPreimage p1 = MakePreimage(2, {"ALPHA!", "BETA!", "GAMMA!"});

        // Round trip through serialization
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << p1;
        CAssetAuthPreimage p2;
        ss >> p2;

        BOOST_CHECK_EQUAL(p1.nRequired, p2.nRequired);
        BOOST_CHECK(p1.vOwnerAssetNames == p2.vOwnerAssetNames);
        BOOST_CHECK(p1.GetHash() == p2.GetHash());

        // Same set of names always produces the same hash (canonical)
        CAssetAuthPreimage p3 = MakePreimage(2, {"GAMMA!", "ALPHA!", "BETA!"});
        BOOST_CHECK(p1.GetHash() == p3.GetHash());

        // Different m produces a different hash
        CAssetAuthPreimage p4 = MakePreimage(3, {"ALPHA!", "BETA!", "GAMMA!"});
        BOOST_CHECK(p1.GetHash() != p4.GetHash());
    }

    BOOST_AUTO_TEST_CASE(scriptsig_parsing_test)
    {
        BOOST_TEST_MESSAGE("Running P2AH ScriptSig Parsing Test");

        CAssetAuthPreimage preimage = MakePreimage(2, {"ALPHA!", "BETA!", "GAMMA!"});
        CScript scriptSig = MakeP2AHScriptSig(preimage);

        // Round-trips through the scriptSig parser
        CAssetAuthPreimage parsed;
        BOOST_CHECK(AssetAuthPreimageFromScriptSig(scriptSig, parsed));
        BOOST_CHECK_EQUAL(parsed.nRequired, preimage.nRequired);
        BOOST_CHECK(parsed.vOwnerAssetNames == preimage.vOwnerAssetNames);

        // Empty scriptSig fails
        CAssetAuthPreimage dummy;
        BOOST_CHECK(!AssetAuthPreimageFromScriptSig(CScript(), dummy));

        // scriptSig with two pushes fails (must be exactly one)
        CScript twoPushes = MakeP2AHScriptSig(preimage);
        twoPushes << std::vector<unsigned char>{0x01};
        BOOST_CHECK(!AssetAuthPreimageFromScriptSig(twoPushes, dummy));

        // scriptSig with garbage data fails
        CScript garbage = CScript() << std::vector<unsigned char>{0xde, 0xad, 0xbe, 0xef};
        BOOST_CHECK(!AssetAuthPreimageFromScriptSig(garbage, dummy));
    }

    BOOST_AUTO_TEST_CASE(preimage_framing_accepts_canonical_test)
    {
        std::string strError;
        std::vector<unsigned char> raw = RawPreimageBytes(1, {"AAA!", "BBB!"});
        BOOST_CHECK(AssetAuthPreimageFramingValid(raw, strError));

        // A canonical serialized preimage must also pass
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << MakePreimage(2, {"AAA!", "BBB!", "CCC!"});
        std::vector<unsigned char> rawCanonical(ss.begin(), ss.end());
        BOOST_CHECK(AssetAuthPreimageFramingValid(rawCanonical, strError));
    }

    BOOST_AUTO_TEST_CASE(preimage_framing_rejects_malformed_test)
    {
        std::string strError;

        // empty
        std::vector<unsigned char> empty;
        BOOST_CHECK(!AssetAuthPreimageFramingValid(empty, strError));

        // truncated inside a declared name
        std::vector<unsigned char> truncated = RawPreimageBytes(1, {"AAA!", "BBB!"});
        truncated.resize(truncated.size() - 3);
        BOOST_CHECK(!AssetAuthPreimageFramingValid(truncated, strError));

        // missing count entirely
        std::vector<unsigned char> noCount;
        noCount.push_back(1);
        BOOST_CHECK(!AssetAuthPreimageFramingValid(noCount, strError));

        // hostile count prefix: declares far more names than the payload can hold
        std::vector<unsigned char> hugeCount;
        hugeCount.push_back(1);
        hugeCount.push_back(254);
        hugeCount.insert(hugeCount.end(), {0xff, 0x00, 0x00, 0x00}); // 255 names, no data follows
        BOOST_CHECK(!AssetAuthPreimageFramingValid(hugeCount, strError));

        // hostile name length: declares more bytes than remain
        std::vector<unsigned char> hugeLen = RawPreimageBytes(1, {"AAA!"});
        // overwrite the name length byte with a large 254-prefixed value
        size_t lenPos = 2; // threshold + count(=1 byte)
        hugeLen[lenPos] = 254;
        const unsigned char bigLen[4] = {0x00, 0x00, 0x10, 0x00}; // 1MB > remaining
        hugeLen.insert(hugeLen.begin() + lenPos + 1, bigLen, bigLen + 4);
        BOOST_CHECK(!AssetAuthPreimageFramingValid(hugeLen, strError));
        BOOST_CHECK(strError.find("declared name length exceeds payload") != std::string::npos);

        // trailing data after an otherwise canonical payload
        std::vector<unsigned char> trailing = RawPreimageBytes(1, {"AAA!"});
        trailing.push_back(0x00);
        BOOST_CHECK(!AssetAuthPreimageFramingValid(trailing, strError));

        // oversize overall payload (> MAX_SCRIPT_ELEMENT_SIZE)
        std::vector<unsigned char> oversized(600, 'a');
        BOOST_CHECK(!AssetAuthPreimageFramingValid(oversized, strError));
    }

    BOOST_AUTO_TEST_CASE(preimage_decoder_rejects_malformed_scriptsig_test)
    {
        CAssetAuthPreimage preimage;

        // Canonical preimage in a single push decodes
        BOOST_CHECK(AssetAuthPreimageFromScriptSig(MakeP2AHScriptSig(MakePreimage(1, {"AAA!"})), preimage));
        BOOST_CHECK_EQUAL(preimage.nRequired, 1);
        BOOST_CHECK_EQUAL(preimage.vOwnerAssetNames.size(), 1u);

        // Truncated nested framing is rejected by the decoder before allocation
        std::vector<unsigned char> badRaw = RawPreimageBytes(1, {"AAAAA!"});
        badRaw.resize(badRaw.size() - 4);
        CScript badScriptSig;
        badScriptSig << badRaw;
        BOOST_CHECK(!AssetAuthPreimageFromScriptSig(badScriptSig, preimage));

        // Oversized single push (> MAX_SCRIPT_ELEMENT_SIZE) is rejected
        std::vector<unsigned char> bigPush(600, 'b');
        CScript bigScriptSig;
        bigScriptSig << bigPush;
        BOOST_CHECK(!AssetAuthPreimageFromScriptSig(bigScriptSig, preimage));

        // Two pushes are rejected (must be exactly one push)
        CScript twoPush;
        twoPush << std::vector<unsigned char>{0x01} << std::vector<unsigned char>{0x02};
        BOOST_CHECK(!AssetAuthPreimageFromScriptSig(twoPush, preimage));
    }

    BOOST_AUTO_TEST_CASE(preimage_strict_decoder_canonical_test)
    {
        auto sz = [](std::vector<unsigned char>& v, uint64_t n) {
            if (n < 253) { v.push_back((unsigned char)n); }
            else if (n <= 0xffff) { v.push_back(253); v.push_back(n & 0xff); v.push_back((n >> 8) & 0xff); }
            else { v.push_back(254); for (int k = 0; k < 4; k++) v.push_back((n >> (8 * k)) & 0xff); }
        };
        // Canonical payload accepted
        CAssetAuthPreimage canon = MakePreimage(1, {"AAAA!"});
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << canon;
        std::vector<unsigned char> rawCanon(ss.begin(), ss.end());
        CAssetAuthPreimage out;
        std::string err;
        BOOST_CHECK(AssetAuthPreimageStrictFromRaw(rawCanon, out, err));

        // Trailing byte: decodable but not canonical -> rejected
        std::vector<unsigned char> trailing(rawCanon);
        trailing.push_back(0x00);
        BOOST_CHECK(!AssetAuthPreimageStrictFromRaw(trailing, out, err));

        // Non-canonical CompactSize count (253-prefixed small value) -> rejected
        std::vector<unsigned char> nc;
        nc.push_back(1);
        nc.push_back(253); nc.push_back(0x01); nc.push_back(0x00);
        sz(nc, 5);
        const unsigned char* nm = (const unsigned char*)"AAAA!";
        nc.insert(nc.end(), nm, nm + 5);
        BOOST_CHECK(!AssetAuthPreimageStrictFromRaw(nc, out, err));
        BOOST_CHECK(err.find("canonical") != std::string::npos);
    }

    BOOST_AUTO_TEST_CASE(undo_input_bound_era_independent_test)
    {
        // R-01 regression: the parse-time undo input ceiling must stay at the
        // RIP2 bound regardless of process-local deployment state. A record
        // sized just above the old pre-RIP2 limit must deserialize cleanly.
        const size_t nOldLimit =
            (size_t)(MAX_BLOCK_WEIGHT / MIN_TRANSACTION_INPUT_WEIGHT);
        const size_t nCount = nOldLimit + 1;

        CTxUndo undo;
        undo.vprevout.resize(nCount); // default (spent) coins serialize tiny

        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << undo;

        CTxUndo decoded;
        try {
            ss << undo; // keep stream reusable
        } catch (...) {}
        CDataStream ss2(SER_DISK, CLIENT_VERSION);
        ss2 << undo;
        BOOST_CHECK_NO_THROW(ss2 >> decoded);
        BOOST_CHECK_EQUAL(decoded.vprevout.size(), nCount);
    }

    // ---------------- RIP-25 P2AH: native witness v4 and P2AH-held assets ----------------

    BOOST_AUTO_TEST_CASE(script_recognition_test)
    {
        SelectParams(CBaseChainParams::MAIN);
        const CAssetAuthPreimage preimage = MakePreimage(1, {"ALPHA!"});
        const CScript script = MakeP2AHScript(preimage);

        // Native witness v4: OP_4 <32-byte SHA256(preimage)>
        BOOST_CHECK_EQUAL(script.size(), 34U);
        BOOST_CHECK(script.IsPayToAssetAuthHash());
        BOOST_CHECK(script.IsAssetAuthScript());
        BOOST_CHECK(!script.IsP2AHHeldAssetScript());
        int witnessVersion = -1;
        std::vector<unsigned char> witnessProgram;
        BOOST_CHECK(script.IsWitnessProgram(witnessVersion, witnessProgram));
        BOOST_CHECK_EQUAL(witnessVersion, 4);
        BOOST_CHECK(uint256(witnessProgram) == preimage.GetHash());

        txnouttype whichType;
        std::vector<std::vector<unsigned char>> vSolutions;
        BOOST_CHECK(Solver(script, whichType, vSolutions));
        BOOST_CHECK_EQUAL(whichType, TX_ASSET_AUTH);
        BOOST_CHECK(uint256(vSolutions[0]) == preimage.GetHash());

        CTxDestination dest;
        BOOST_CHECK(ExtractDestination(script, dest));
        const CAssetAuthID* id = boost::get<CAssetAuthID>(&dest);
        BOOST_REQUIRE(id != nullptr);
        BOOST_CHECK(*id == CAssetAuthID(preimage.GetHash()));
        BOOST_CHECK(GetScriptForDestination(dest) == script);

        // bech32m witness-v4 address round trip
        const std::string address = EncodeDestination(dest);
        BOOST_CHECK(!address.empty());
        const CTxDestination decoded = DecodeDestination(address);
        const CAssetAuthID* decodedId = boost::get<CAssetAuthID>(&decoded);
        BOOST_CHECK(decodedId != nullptr && *decodedId == *id);

        uint256 hash;
        BOOST_CHECK(AssetAuthHashFromScript(script, hash));
        BOOST_CHECK(hash == preimage.GetHash());

        // An asset held by the P2AH uses the protected OP_1 OP_4 form
        const CScript held = MakeHeld(preimage, "SOMEASSET", 100 * COIN);
        BOOST_CHECK(held.IsP2AHHeldAssetScript());
        BOOST_CHECK(!held.IsPayToAssetAuthHash());
        BOOST_CHECK(held.IsAssetScript());
        uint256 heldProgram;
        int heldVersion = 0;
        BOOST_CHECK(GetPQAssetProgramVersion(held, heldProgram, heldVersion));
        BOOST_CHECK_EQUAL(heldVersion, 4);
        BOOST_CHECK(heldProgram == preimage.GetHash());
        BOOST_CHECK(AssetAuthHashFromScript(held, hash) && hash == preimage.GetHash());

        // The old 25-byte HASH160 template is no longer P2AH
        CScript legacy;
        legacy << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 0x11) << OP_EQUAL << OP_NIP;
        BOOST_CHECK(!legacy.IsPayToAssetAuthHash());
        BOOST_CHECK(!legacy.IsAssetAuthScript());
    }

    BOOST_AUTO_TEST_CASE(pq_key_owner_authorizes_native_p2ah)
    {
        const CAssetAuthPreimage preimage = MakePreimage(1, {"ALPHA!"});
        CCoinsView view;
        CCoinsViewCache coins(&view);
        CMutableTransaction spend;
        AddNativeP2AHInput(coins, spend, preimage, 1);
        const uint256 program = Program(7);
        AddPQRoot(coins, spend, "ALPHA!", program, 2, 2);
        spend.vout.emplace_back(50 * COIN, MakeKeyScript());
        spend.vout.emplace_back(0, MakeProtected("ALPHA!", OWNER_ASSET_AMOUNT, program, 2));

        CValidationState state;
        BOOST_REQUIRE(Consensus::CheckTxPQAssets(CTransaction(spend), state, coins, ACTIVATION, nullptr, true));
        std::string error;
        BOOST_CHECK_MESSAGE(CheckTxAssetAuthInputs(CTransaction(spend), coins, error, nullptr, ACTIVATION), error);
    }

    BOOST_AUTO_TEST_CASE(pq_script_owner_authorizes_native_p2ah)
    {
        const CAssetAuthPreimage preimage = MakePreimage(1, {"ALPHA!"});
        CCoinsView view;
        CCoinsViewCache coins(&view);
        CMutableTransaction spend;
        AddNativeP2AHInput(coins, spend, preimage, 1);
        const uint256 program = Program(8);
        AddPQRoot(coins, spend, "ALPHA!", program, 3, 2);
        spend.vout.emplace_back(50 * COIN, MakeKeyScript());

        CValidationState state;
        BOOST_REQUIRE_MESSAGE(Consensus::CheckTxPQAssets(CTransaction(spend), state, coins, ACTIVATION, nullptr, true),
                              state.GetRejectReason());
        std::string error;
        BOOST_CHECK_MESSAGE(CheckTxAssetAuthInputs(CTransaction(spend), coins, error, nullptr, ACTIVATION), error);
    }

    BOOST_AUTO_TEST_CASE(classical_owner_is_not_a_root)
    {
        const CAssetAuthPreimage preimage = MakePreimage(1, {"ALPHA!"});
        CCoinsView view;
        CCoinsViewCache coins(&view);
        CMutableTransaction spend;
        AddNativeP2AHInput(coins, spend, preimage, 1);
        CScript classicalOwner = MakeKeyScript();
        CAssetTransfer("ALPHA!", OWNER_ASSET_AMOUNT).ConstructTransaction(classicalOwner);
        spend.vin.emplace_back(AddCoin(coins, classicalOwner, 0, 2));
        spend.vout.emplace_back(50 * COIN, MakeKeyScript());

        std::string error;
        BOOST_CHECK(!CheckTxAssetAuthInputs(CTransaction(spend), coins, error, nullptr, ACTIVATION));
        BOOST_CHECK_EQUAL(error, "bad-txns-assetauth-insufficient-owner-movement");
    }

    BOOST_AUTO_TEST_CASE(owner_created_before_pq_activation_is_not_a_root)
    {
        const CAssetAuthPreimage preimage = MakePreimage(1, {"ALPHA!"});
        CCoinsView view;
        CCoinsViewCache coins(&view);
        CMutableTransaction spend;
        AddNativeP2AHInput(coins, spend, preimage, 1);
        const uint256 program = Program(9);
        // A protected-form coin created before the PQ asset height is not protected by an anchor rule
        spend.vin.emplace_back(AddCoin(coins, MakeProtected("ALPHA!", OWNER_ASSET_AMOUNT, program, 2), 0, 2, ACTIVATION - 1));
        spend.vout.emplace_back(50 * COIN, MakeKeyScript());

        std::string error;
        BOOST_CHECK(!CheckTxAssetAuthInputs(CTransaction(spend), coins, error, nullptr, ACTIVATION));
        BOOST_CHECK_EQUAL(error, "bad-txns-assetauth-insufficient-owner-movement");
    }

    BOOST_AUTO_TEST_CASE(no_owner_movement_rejected)
    {
        const CAssetAuthPreimage preimage = MakePreimage(1, {"ALPHA!"});
        CCoinsView view;
        CCoinsViewCache coins(&view);
        CMutableTransaction spend;
        AddNativeP2AHInput(coins, spend, preimage, 1);
        spend.vout.emplace_back(50 * COIN, MakeKeyScript());
        std::string error;
        BOOST_CHECK(!CheckTxAssetAuthInputs(CTransaction(spend), coins, error, nullptr, ACTIVATION));
        BOOST_CHECK_EQUAL(error, "bad-txns-assetauth-insufficient-owner-movement");

        // Moving a different owner token does not help
        CMutableTransaction other = spend;
        AddPQRoot(coins, other, "BETA!", Program(10), 2, 2);
        BOOST_CHECK(!CheckTxAssetAuthInputs(CTransaction(other), coins, error, nullptr, ACTIVATION));
    }

    BOOST_AUTO_TEST_CASE(preimage_placement_and_hash)
    {
        const CAssetAuthPreimage preimage = MakePreimage(1, {"ALPHA!"});
        const CAssetAuthPreimage other = MakePreimage(1, {"BETA!"});
        CCoinsView view;
        CCoinsViewCache coins(&view);
        std::string error;

        // Native P2AH: the preimage must be the only witness item and the scriptSig empty
        CMutableTransaction spend;
        AddNativeP2AHInput(coins, spend, preimage, 1);
        AddPQRoot(coins, spend, "ALPHA!", Program(11), 2, 2);
        CMutableTransaction inScriptSig = spend;
        inScriptSig.vin[0].scriptSig = MakeP2AHScriptSig(preimage);
        inScriptSig.vin[0].scriptWitness.SetNull();
        BOOST_CHECK(!CheckTxAssetAuthInputs(CTransaction(inScriptSig), coins, error, nullptr, ACTIVATION));
        BOOST_CHECK_EQUAL(error, "bad-txns-assetauth-bad-preimage");

        // A canonical preimage for a different set does not hash to the commitment
        CMutableTransaction wrong = spend;
        wrong.vin[0].scriptWitness.stack = {RawPreimage(other)};
        BOOST_CHECK(!CheckTxAssetAuthInputs(CTransaction(wrong), coins, error, nullptr, ACTIVATION));
        BOOST_CHECK_EQUAL(error, "bad-txns-assetauth-hash-mismatch");

        // P2AH-held asset: the preimage must be the only scriptSig push, with no witness
        CMutableTransaction heldSpend;
        heldSpend.vin.emplace_back(AddCoin(coins, MakeHeld(preimage, "GOLD", 100 * COIN), 0, 20));
        heldSpend.vin.back().scriptSig = MakeP2AHScriptSig(preimage);
        AddPQRoot(coins, heldSpend, "ALPHA!", Program(12), 2, 21);
        heldSpend.vout.emplace_back(0, MakeProtected("GOLD", 100 * COIN, Program(13), 2));
        BOOST_CHECK_MESSAGE(CheckTxAssetAuthInputs(CTransaction(heldSpend), coins, error, nullptr, ACTIVATION), error);

        CMutableTransaction heldWitness = heldSpend;
        heldWitness.vin[0].scriptSig = CScript();
        heldWitness.vin[0].scriptWitness.stack = {RawPreimage(preimage)};
        BOOST_CHECK(!CheckTxAssetAuthInputs(CTransaction(heldWitness), coins, error, nullptr, ACTIVATION));
        BOOST_CHECK_EQUAL(error, "bad-txns-assetauth-bad-preimage");

        CMutableTransaction heldWrong = heldSpend;
        heldWrong.vin[0].scriptSig = MakeP2AHScriptSig(other);
        BOOST_CHECK(!CheckTxAssetAuthInputs(CTransaction(heldWrong), coins, error, nullptr, ACTIVATION));
        BOOST_CHECK_EQUAL(error, "bad-txns-assetauth-hash-mismatch");
    }

    BOOST_AUTO_TEST_CASE(m_of_n_threshold)
    {
        const CAssetAuthPreimage preimage = MakePreimage(2, {"AAA!", "BBB!", "CCC!"});
        CCoinsView view;
        CCoinsViewCache coins(&view);
        std::string error;

        CMutableTransaction one;
        AddNativeP2AHInput(coins, one, preimage, 1);
        AddPQRoot(coins, one, "AAA!", Program(20), 2, 2);
        BOOST_CHECK(!CheckTxAssetAuthInputs(CTransaction(one), coins, error, nullptr, ACTIVATION));

        CMutableTransaction two = one;
        AddPQRoot(coins, two, "CCC!", Program(21), 3, 4);
        BOOST_CHECK_MESSAGE(CheckTxAssetAuthInputs(CTransaction(two), coins, error, nullptr, ACTIVATION), error);
    }

    BOOST_AUTO_TEST_CASE(chaining_through_p2ah_held_owner_tokens)
    {
        // A! at a PQ key; P2AH(A!) holds B!; P2AH(B!) holds GOLD. One anchor, at the root key.
        const CAssetAuthPreimage holdsB = MakePreimage(1, {"AAA!"});
        const CAssetAuthPreimage holdsGold = MakePreimage(1, {"BBB!"});
        CCoinsView view;
        CCoinsViewCache coins(&view);
        CMutableTransaction spend;

        spend.vin.emplace_back(AddCoin(coins, MakeHeld(holdsGold, "GOLD", 100 * COIN), 0, 1));
        spend.vin.back().scriptSig = MakeP2AHScriptSig(holdsGold);
        spend.vin.emplace_back(AddCoin(coins, MakeHeld(holdsB, "BBB!", OWNER_ASSET_AMOUNT), 0, 2));
        spend.vin.back().scriptSig = MakeP2AHScriptSig(holdsB);
        const uint256 root = Program(30);
        AddPQRoot(coins, spend, "AAA!", root, 2, 3);

        spend.vout.emplace_back(0, MakeProtected("GOLD", 100 * COIN, Program(31), 2));
        spend.vout.emplace_back(0, MakeHeld(holdsB, "BBB!", OWNER_ASSET_AMOUNT));
        spend.vout.emplace_back(0, MakeProtected("AAA!", OWNER_ASSET_AMOUNT, root, 2));

        CValidationState state;
        BOOST_REQUIRE_MESSAGE(Consensus::CheckTxPQAssets(CTransaction(spend), state, coins, ACTIVATION, nullptr, true),
                              state.GetRejectReason());
        std::string error;
        std::vector<CAssetAuthInputInfo> info;
        BOOST_CHECK_MESSAGE(CheckTxAssetAuthInputs(CTransaction(spend), coins, error, &info, ACTIVATION), error);
        BOOST_CHECK_EQUAL(info.size(), 2U);

        // Without the root token the chain cannot start
        CMutableTransaction noRoot = spend;
        noRoot.vin.resize(2);
        BOOST_CHECK(!CheckTxAssetAuthInputs(CTransaction(noRoot), coins, error, nullptr, ACTIVATION));
        BOOST_CHECK_EQUAL(error, "bad-txns-assetauth-insufficient-owner-movement");
    }

    BOOST_AUTO_TEST_CASE(cycle_without_pq_root_rejected)
    {
        // P2AH(Y!) holds X!, P2AH(X!) holds Y!: no PQ root, no progress
        const CAssetAuthPreimage needsY = MakePreimage(1, {"YYY!"});
        const CAssetAuthPreimage needsX = MakePreimage(1, {"XXX!"});
        CCoinsView view;
        CCoinsViewCache coins(&view);
        CMutableTransaction spend;
        spend.vin.emplace_back(AddCoin(coins, MakeHeld(needsY, "XXX!", OWNER_ASSET_AMOUNT), 0, 1));
        spend.vin.back().scriptSig = MakeP2AHScriptSig(needsY);
        spend.vin.emplace_back(AddCoin(coins, MakeHeld(needsX, "YYY!", OWNER_ASSET_AMOUNT), 0, 2));
        spend.vin.back().scriptSig = MakeP2AHScriptSig(needsX);
        std::string error;
        BOOST_CHECK(!CheckTxAssetAuthInputs(CTransaction(spend), coins, error, nullptr, ACTIVATION));
        BOOST_CHECK_EQUAL(error, "bad-txns-assetauth-insufficient-owner-movement");
    }

    BOOST_AUTO_TEST_CASE(one_token_authorizes_many_inputs)
    {
        const CAssetAuthPreimage a = MakePreimage(1, {"ALPHA!"});
        const CAssetAuthPreimage b = MakePreimage(1, {"ALPHA!", "BETA!"});
        CCoinsView view;
        CCoinsViewCache coins(&view);
        CMutableTransaction spend;
        AddNativeP2AHInput(coins, spend, a, 1);
        AddNativeP2AHInput(coins, spend, a, 2);
        AddNativeP2AHInput(coins, spend, b, 3);
        AddPQRoot(coins, spend, "ALPHA!", Program(40), 2, 4);
        std::string error;
        BOOST_CHECK_MESSAGE(CheckTxAssetAuthInputs(CTransaction(spend), coins, error, nullptr, ACTIVATION), error);
    }

    BOOST_AUTO_TEST_CASE(p2sh_wrapping_is_not_p2ah)
    {
        // A P2SH output whose redeem script is a P2AH script is just P2SH: no owner rules apply,
        // and nothing about it can satisfy or bypass a P2AH commitment.
        const CAssetAuthPreimage preimage = MakePreimage(1, {"ALPHA!"});
        const CScript redeem = MakeP2AHScript(preimage);
        const CScript p2sh = GetScriptForDestination(CScriptID(redeem));
        CCoinsView view;
        CCoinsViewCache coins(&view);
        CMutableTransaction spend;
        spend.vin.emplace_back(AddCoin(coins, p2sh, COIN, 1));
        spend.vin.back().scriptSig = CScript() << RawPreimage(preimage) << ToByteVector(redeem);
        BOOST_CHECK(!AssetAuthSpendNeedsOwnerRules(CTransaction(spend), coins, true));
        std::string error;
        BOOST_CHECK(CheckTxAssetAuthInputs(CTransaction(spend), coins, error, nullptr, ACTIVATION));
    }

    BOOST_AUTO_TEST_CASE(protected_forms_and_anchor_rules)
    {
        const CAssetAuthPreimage preimage = MakePreimage(1, {"ALPHA!"});
        CCoinsView view;
        CCoinsViewCache coins(&view);
        CValidationState state;

        // P2AH-held outputs are valid only once P2AH is active
        CMutableTransaction create;
        create.vout.emplace_back(0, MakeHeld(preimage, "GOLD", 5 * COIN));
        BOOST_CHECK(Consensus::CheckTxPQAssets(CTransaction(create), state, coins, ACTIVATION, nullptr, true));
        CValidationState stateOff;
        BOOST_CHECK(!Consensus::CheckTxPQAssets(CTransaction(create), stateOff, coins, ACTIVATION, nullptr, false));
        BOOST_CHECK_EQUAL(stateOff.GetRejectReason(), "bad-pq-asset-output");

        // A PQ-script asset needs a witness-v3 anchor with the same program; a v2 anchor
        // with the same 32 bytes does not count.
        const uint256 program = Program(50);
        CMutableTransaction spendScriptAsset;
        spendScriptAsset.vin.emplace_back(AddCoin(coins, MakeProtected("GOLD", 5 * COIN, program, 3), 0, 60));
        spendScriptAsset.vin.emplace_back(AddCoin(coins, GetScriptForWitnessV2PQ(program), COIN, 61));
        spendScriptAsset.vout.emplace_back(0, MakeProtected("GOLD", 5 * COIN, Program(51), 2));
        CValidationState stateV2;
        BOOST_CHECK(!Consensus::CheckTxPQAssets(CTransaction(spendScriptAsset), stateV2, coins, ACTIVATION, nullptr, true));
        BOOST_CHECK_EQUAL(stateV2.GetRejectReason(), "bad-pq-asset-anchor");
        spendScriptAsset.vin.emplace_back(AddCoin(coins, CScript() << OP_3 << ToByteVector(program), COIN, 62));
        CValidationState stateV3;
        BOOST_CHECK_MESSAGE(Consensus::CheckTxPQAssets(CTransaction(spendScriptAsset), stateV3, coins, ACTIVATION, nullptr, true),
                            stateV3.GetRejectReason());

        // A P2AH-held asset input needs no anchor (its preimage is checked by the owner rules)
        CMutableTransaction spendHeld;
        spendHeld.vin.emplace_back(AddCoin(coins, MakeHeld(preimage, "GOLD", 5 * COIN), 0, 70));
        spendHeld.vin.back().scriptSig = MakeP2AHScriptSig(preimage);
        spendHeld.vout.emplace_back(0, MakeProtected("GOLD", 5 * COIN, Program(52), 2));
        CValidationState stateHeld;
        bool fProtected = false;
        BOOST_CHECK(Consensus::CheckTxPQAssets(CTransaction(spendHeld), stateHeld, coins, ACTIVATION, &fProtected, true));
        BOOST_CHECK(fProtected);
        BOOST_CHECK(AssetAuthSpendNeedsOwnerRules(CTransaction(spendHeld), coins, true));
    }

    BOOST_AUTO_TEST_CASE(checktxassets_activation_context_test)
    {
        // A native P2AH spend runs the owner rules only where the deployment is active.
        SelectParams(CBaseChainParams::MAIN);
        const CAssetAuthPreimage pre = MakePreimage(1, {"UNIT!"});
        CCoinsView baseView;
        CCoinsViewCache coins(&baseView);
        CMutableTransaction mutTx;
        AddNativeP2AHInput(coins, mutTx, pre, 1);
        mutTx.vout.emplace_back(CTxOut(1 * COIN - 5000, MakeKeyScript()));
        const CTransaction tx(mutTx);
        std::vector<std::pair<std::string, uint256>> reissue;

        CValidationState state;
        BOOST_CHECK(Consensus::CheckTxAssets(tx, state, coins, nullptr, false, reissue, false, true,
                                             nullptr, 0, nullptr, nullptr, /*fAssetAuthDeployed=*/false));
        CValidationState state2;
        BOOST_CHECK(!Consensus::CheckTxAssets(tx, state2, coins, nullptr, false, reissue, false, true,
                                              nullptr, 0, nullptr, nullptr, /*fAssetAuthDeployed=*/true));
    }

    BOOST_AUTO_TEST_CASE(keystore_strict_preimage_contract_test)
    {
        CBasicKeyStore ks;
        const std::vector<unsigned char> canon = RawPreimage(MakePreimage(1, {"AAAA!"}));
        uint256 id;
        CSHA256().Write(canon.data(), canon.size()).Finalize(id.begin());
        BOOST_CHECK(ks.AddAssetAuthPreimage(canon));
        std::vector<unsigned char> got;
        BOOST_CHECK(ks.GetAssetAuthPreimage(id, got));
        BOOST_CHECK(got == canon);
        BOOST_CHECK(id == MakePreimage(1, {"AAAA!"}).GetHash());

        std::vector<unsigned char> bad(canon);
        bad.push_back(0x00);
        BOOST_CHECK(!ks.AddAssetAuthPreimage(bad));
    }

    BOOST_AUTO_TEST_CASE(authorization_worklist_scaling_test)
    {
        // Deep chains of P2AH-held owner tokens authorize through the reverse index.
        SelectParams(CBaseChainParams::MAIN);
        auto name = [](size_t i) {
            std::string num = std::to_string(i);
            while (num.size() < 6) num.insert(num.begin(), '0');
            return "WLIST" + num + "!";
        };
        double tPrev = 0.0;
        for (size_t nDepth : {250u, 500u, 1000u}) {
            CCoinsView baseView;
            CCoinsViewCache coins(&baseView);
            CMutableTransaction mutTx;
            AddPQRoot(coins, mutTx, name(1), Program(99), 2, 1000000);
            for (size_t i = 1; i <= nDepth; i++) {
                const CAssetAuthPreimage pre = MakePreimage(1, {name(i)});
                mutTx.vin.emplace_back(AddCoin(coins, MakeHeld(pre, name(i + 1), OWNER_ASSET_AMOUNT), 0, (uint32_t)i));
                mutTx.vin.back().scriptSig = MakeP2AHScriptSig(pre);
            }
            const CTransaction tx(mutTx);
            auto t0 = std::chrono::steady_clock::now();
            std::string err;
            const bool ok = CheckTxAssetAuthInputs(tx, coins, err, nullptr, ACTIVATION);
            const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
            BOOST_CHECK_MESSAGE(ok, "deep chain must authorize: " + err);
            if (tPrev > 0)
                BOOST_WARN_MESSAGE(ms < tPrev * 12.0, "scaling looks worse than linear-ish: " << tPrev << "ms -> " << ms << "ms");
            tPrev = std::max(ms, 0.05);
        }
    }

BOOST_AUTO_TEST_SUITE_END()
