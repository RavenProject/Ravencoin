// Copyright (c) 2017-2019 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.


#include <assets/assets.h>
#include <assets/assettypes.h>
#include <test/test_raven.h>
#include <boost/test/unit_test.hpp>
#include <amount.h>
#include <base58.h>
#include <chainparams.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <primitives/transaction.h>
#include <script/standard.h>

BOOST_FIXTURE_TEST_SUITE(null_asset_data_tests, BasicTestingSetup)

    BOOST_AUTO_TEST_CASE(null_data_from_script_test)
    {
        BOOST_TEST_MESSAGE("Running Null data from script");

        // Create the correct script
        CScript nullDataScript = GetScriptForNullAssetDataDestination(DecodeDestination(GetParams().GlobalBurnAddress()));

        CNullAssetTxData nullData("#ADDTAG", (int)QualifierType::ADD_QUALIFIER);
        nullData.ConstructTransaction(nullDataScript);

        CNullAssetTxData fetchedData;
        std::string fetchedAddress;

        BOOST_CHECK_MESSAGE(AssetNullDataFromScript(nullDataScript, fetchedData, fetchedAddress), "Null Data From Script Test 1: Failed to get NullDataFromScript");

    }

    BOOST_AUTO_TEST_CASE(null_data_from_script_fail_test)
    {
        BOOST_TEST_MESSAGE("Running Null data from script failure");

        // Create an invalid script
        CScript nullDataScript = GetScriptForDestination(DecodeDestination(GetParams().GlobalBurnAddress()));

        CNullAssetTxData fetchedData;
        std::string fetchedAddress;
        BOOST_CHECK_MESSAGE(!AssetNullDataFromScript(nullDataScript, fetchedData, fetchedAddress), "Null Data Failure Test 1: should have failed");
    }

    BOOST_AUTO_TEST_CASE(global_null_data_from_script_test)
    {
        BOOST_TEST_MESSAGE("Running Global Null data from script");

        // Create the correct script
        CScript nullGlobalDataScript;

        CNullAssetTxData nullGlobalData("$ADDRESTRICTION", (int)RestrictedType::GLOBAL_FREEZE);
        nullGlobalData.ConstructGlobalRestrictionTransaction(nullGlobalDataScript);

        CNullAssetTxData fetchedData;
        BOOST_CHECK_MESSAGE(GlobalAssetNullDataFromScript(nullGlobalDataScript, fetchedData), "Null Global Data From Script Test 1: Failed to get NullGlobalDataFromScript");
    }

    BOOST_AUTO_TEST_CASE(global_null_data_from_script_fail_test)
    {
        BOOST_TEST_MESSAGE("Running Global Null data from script");

        // Create the correct script
        CScript nullGlobalDataScript;

        CNullAssetTxData nullGlobalData("$ADDRESTRICTION", (int)RestrictedType::GLOBAL_FREEZE);

        // Construct the wrong type of script
        nullGlobalData.ConstructTransaction(nullGlobalDataScript);

        CNullAssetTxData fetchedData;

        BOOST_CHECK_MESSAGE(!GlobalAssetNullDataFromScript(nullGlobalDataScript, fetchedData), "Null Global Data From Script Failure Test 1: should have failed");
    }

    BOOST_AUTO_TEST_CASE(empty_per_address_asset_name_rejected)
    {
        CScript nullDataScript = GetScriptForNullAssetDataDestination(
            DecodeDestination(GetParams().GlobalBurnAddress()));
        CNullAssetTxData("", 0).ConstructTransaction(nullDataScript);
        BOOST_REQUIRE(nullDataScript.IsNullAssetTxDataScript());

        CMutableTransaction mutableTx;
        mutableTx.vin.resize(1);
        mutableTx.vin[0].prevout.n = 0;
        mutableTx.vout.emplace_back(0, nullDataScript);
        const CTransaction tx(mutableTx);
        CValidationState state;

        BOOST_CHECK(!CheckTransaction(tx, state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-null-data-asset-name-empty");
    }

    BOOST_AUTO_TEST_CASE(p2ah_typed_null_data_roundtrip_test)
    {
        BOOST_TEST_MESSAGE("Running P2AH typed null-data roundtrip");

        CAssetAuthPreimage preimage(1, {"TAGTEST!"});
        CAssetAuthID p2ahId(preimage.GetHash());
        CTxDestination p2ahDest = p2ahId;

        CScript nullDataScript = GetScriptForNullAssetDataDestination(p2ahDest);

        CNullAssetTxData nullData("#TAGTEST", (int)QualifierType::ADD_QUALIFIER);
        nullData.ConstructTransaction(nullDataScript);

        // RIP-25 P2AH identities are 32 bytes: typed push33 (type || hash256)
        BOOST_CHECK(NullAssetDataScriptUsesTypedDestination(nullDataScript));
        BOOST_CHECK_EQUAL(nullDataScript[1], 0x21);
        BOOST_CHECK_EQUAL(NullAssetTxDataPayloadOffset(nullDataScript), NULL_ASSET_DATA_PAYLOAD_OFFSET_TYPED32);

        CNullAssetTxData fetchedData;
        std::string fetchedAddress;
        BOOST_CHECK(AssetNullDataFromScript(nullDataScript, fetchedData, fetchedAddress));
        BOOST_CHECK_EQUAL(fetchedAddress, EncodeDestination(p2ahDest));
        BOOST_CHECK_EQUAL(fetchedData.asset_name, "#TAGTEST");
        BOOST_CHECK_EQUAL(fetchedData.flag, (int)QualifierType::ADD_QUALIFIER);

        CTxDestination decoded;
        BOOST_CHECK(ExtractDestination(nullDataScript, decoded));
        const CAssetAuthID* decodedId = boost::get<CAssetAuthID>(&decoded);
        BOOST_REQUIRE(decodedId != nullptr);
        BOOST_CHECK(*decodedId == p2ahId);
    }

    BOOST_AUTO_TEST_CASE(legacy_p2pkh_null_data_still_p2pkh_test)
    {
        BOOST_TEST_MESSAGE("Running legacy P2PKH null-data identity");

        CTxDestination p2pkh = DecodeDestination(GetParams().GlobalBurnAddress());
        CScript nullDataScript = GetScriptForNullAssetDataDestination(p2pkh);

        CNullAssetTxData nullData("#LEGACY", (int)QualifierType::ADD_QUALIFIER);
        nullData.ConstructTransaction(nullDataScript);

        BOOST_CHECK(!NullAssetDataScriptUsesTypedDestination(nullDataScript));
        BOOST_CHECK_EQUAL(NullAssetTxDataPayloadOffset(nullDataScript), NULL_ASSET_DATA_PAYLOAD_OFFSET_LEGACY);

        std::string fetchedAddress;
        CNullAssetTxData fetchedData;
        BOOST_CHECK(AssetNullDataFromScript(nullDataScript, fetchedData, fetchedAddress));
        BOOST_CHECK_EQUAL(fetchedAddress, EncodeDestination(p2pkh));

        CTxDestination decoded;
        BOOST_CHECK(ExtractDestination(nullDataScript, decoded));
        BOOST_CHECK(decoded.type() == typeid(CKeyID));
    }

    BOOST_AUTO_TEST_CASE(typed_null_data_is_opaque_before_p2ah_activation_test)
    {
        BOOST_TEST_MESSAGE("Running typed null-data deployment gate");

        // Core 4.8.x relays and mines this as an opaque output.
        CScript typedGarbage;
        typedGarbage << OP_RVN_ASSET << std::vector<unsigned char>(21, 0x07) << std::vector<unsigned char>{0xff};
        BOOST_CHECK(typedGarbage.IsTypedNullAssetTxDataScript());
        BOOST_CHECK(!typedGarbage.IsNullAssetTxDataScript());
        BOOST_CHECK(!typedGarbage.IsNullAsset());
        BOOST_CHECK(typedGarbage.IsNullAssetTxDataScript(true));
        BOOST_CHECK(typedGarbage.IsNullAsset(true));

        CMutableTransaction mtx;
        mtx.vin.resize(1);
        mtx.vin[0].prevout = COutPoint(uint256S("0x01"), 0);
        mtx.vout.emplace_back(CTxOut(COIN, GetScriptForDestination(DecodeDestination(GetParams().GlobalBurnAddress()))));
        mtx.vout.emplace_back(CTxOut(0, typedGarbage));
        CTransaction tx(mtx);

        const TxAssetDeploymentContext beforeAuth{true, true, true, true, true, true, false, false};
        const TxAssetDeploymentContext afterAuth{true, true, true, true, true, true, true, false};

        CValidationState state;
        BOOST_CHECK(CheckTransaction(tx, state, true, false, true, nullptr, true));
        BOOST_CHECK(CheckTransaction(tx, state, true, false, true, &beforeAuth));

        CValidationState activeState;
        BOOST_CHECK(!CheckTransaction(tx, activeState, true, false, true, &afterAuth));
        BOOST_CHECK_EQUAL(activeState.GetRejectReason(), "bad-txns-null-asset-data-serialization");
    }


BOOST_AUTO_TEST_SUITE_END()
