// Copyright (c) 2017 The Bitcoin Core developers
// Copyright (c) 2017-2021 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "assets/assets.h"
#include "base58.h"
#include "hash.h"
#include "key.h"
#include "keystore.h"
#include "pqkey.h"
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "script/ismine.h"
#include "script/script.h"
#include "script/script_error.h"
#include "script/sign.h"
#include "script/standard.h"
#include "test/test_raven.h"

#include <boost/test/unit_test.hpp>


BOOST_FIXTURE_TEST_SUITE(script_standard_tests, BasicTestingSetup)

    BOOST_AUTO_TEST_CASE(script_standard_solver_success_test)
    {
        BOOST_TEST_MESSAGE("Running Script Standard Solver Success Test");

        CKey keys[3];
        CPubKey pubkeys[3];
        for (int i = 0; i < 3; i++)
        {
            keys[i].MakeNewKey(true);
            pubkeys[i] = keys[i].GetPubKey();
        }

        CScript s;
        txnouttype whichType;
        std::vector<std::vector<unsigned char> > solutions;

        // TX_PUBKEY
        s.clear();
        s << ToByteVector(pubkeys[0]) << OP_CHECKSIG;
        BOOST_CHECK(Solver(s, whichType, solutions));
        BOOST_CHECK_EQUAL(whichType, TX_PUBKEY);
        BOOST_CHECK_EQUAL(solutions.size(), (uint32_t)1);
        BOOST_CHECK(solutions[0] == ToByteVector(pubkeys[0]));

        // TX_PUBKEYHASH
        s.clear();
        s << OP_DUP << OP_HASH160 << ToByteVector(pubkeys[0].GetID()) << OP_EQUALVERIFY << OP_CHECKSIG;
        BOOST_CHECK(Solver(s, whichType, solutions));
        BOOST_CHECK_EQUAL(whichType, TX_PUBKEYHASH);
        BOOST_CHECK_EQUAL(solutions.size(), (uint64_t)1);
        BOOST_CHECK(solutions[0] == ToByteVector(pubkeys[0].GetID()));

        // TX_SCRIPTHASH
        CScript redeemScript(s); // initialize with leftover P2PKH script
        s.clear();
        s << OP_HASH160 << ToByteVector(CScriptID(redeemScript)) << OP_EQUAL;
        BOOST_CHECK(Solver(s, whichType, solutions));
        BOOST_CHECK_EQUAL(whichType, TX_SCRIPTHASH);
        BOOST_CHECK_EQUAL(solutions.size(), (uint64_t)1);
        BOOST_CHECK(solutions[0] == ToByteVector(CScriptID(redeemScript)));

        // TX_MULTISIG
        s.clear();
        s << OP_1 <<
          ToByteVector(pubkeys[0]) <<
          ToByteVector(pubkeys[1]) <<
          OP_2 << OP_CHECKMULTISIG;
        BOOST_CHECK(Solver(s, whichType, solutions));
        BOOST_CHECK_EQUAL(whichType, TX_MULTISIG);
        BOOST_CHECK_EQUAL(solutions.size(), (uint64_t)4);
        BOOST_CHECK(solutions[0] == std::vector<unsigned char>({1}));
        BOOST_CHECK(solutions[1] == ToByteVector(pubkeys[0]));
        BOOST_CHECK(solutions[2] == ToByteVector(pubkeys[1]));
        BOOST_CHECK(solutions[3] == std::vector<unsigned char>({2}));

        s.clear();
        s << OP_2 <<
          ToByteVector(pubkeys[0]) <<
          ToByteVector(pubkeys[1]) <<
          ToByteVector(pubkeys[2]) <<
          OP_3 << OP_CHECKMULTISIG;
        BOOST_CHECK(Solver(s, whichType, solutions));
        BOOST_CHECK_EQUAL(whichType, TX_MULTISIG);
        BOOST_CHECK_EQUAL(solutions.size(), (uint64_t)5);
        BOOST_CHECK(solutions[0] == std::vector<unsigned char>({2}));
        BOOST_CHECK(solutions[1] == ToByteVector(pubkeys[0]));
        BOOST_CHECK(solutions[2] == ToByteVector(pubkeys[1]));
        BOOST_CHECK(solutions[3] == ToByteVector(pubkeys[2]));
        BOOST_CHECK(solutions[4] == std::vector<unsigned char>({3}));

        // TX_NULL_DATA
        s.clear();
        s << OP_RETURN <<
          std::vector<unsigned char>({0}) <<
          std::vector<unsigned char>({75}) <<
          std::vector<unsigned char>({255});
        BOOST_CHECK(Solver(s, whichType, solutions));
        BOOST_CHECK_EQUAL(whichType, TX_NULL_DATA);
        BOOST_CHECK_EQUAL(solutions.size(), (uint64_t)0);

        // TX_RESTRICTED_ASSET_DATA
        s.clear();
        s << OP_RVN_ASSET <<
          std::vector<unsigned char>({0}) <<
          std::vector<unsigned char>({75}) <<
          std::vector<unsigned char>({255});
        BOOST_CHECK(Solver(s, whichType, solutions));
        BOOST_CHECK_EQUAL(whichType, TX_RESTRICTED_ASSET_DATA);
        BOOST_CHECK_EQUAL(solutions.size(), (uint64_t)0);

        // TX_WITNESS_V0_KEYHASH
        s.clear();
        s << OP_0 << ToByteVector(pubkeys[0].GetID());
        BOOST_CHECK(Solver(s, whichType, solutions));
        BOOST_CHECK_EQUAL(whichType, TX_WITNESS_V0_KEYHASH);
        BOOST_CHECK_EQUAL(solutions.size(), (uint64_t)1);
        BOOST_CHECK(solutions[0] == ToByteVector(pubkeys[0].GetID()));

        // TX_WITNESS_V0_SCRIPTHASH
        uint256 scriptHash;
        CSHA256().Write(&redeemScript[0], redeemScript.size())
                .Finalize(scriptHash.begin());

        s.clear();
        s << OP_0 << ToByteVector(scriptHash);
        BOOST_CHECK(Solver(s, whichType, solutions));
        BOOST_CHECK_EQUAL(whichType, TX_WITNESS_V0_SCRIPTHASH);
        BOOST_CHECK_EQUAL(solutions.size(), (uint64_t)1);
        BOOST_CHECK(solutions[0] == ToByteVector(scriptHash));

        // TX_NONSTANDARD
        s.clear();
        s << OP_9 << OP_ADD << OP_11 << OP_EQUAL;
        BOOST_CHECK(!Solver(s, whichType, solutions));
        BOOST_CHECK_EQUAL(whichType, TX_NONSTANDARD);
    }

    BOOST_AUTO_TEST_CASE(script_standard_solver_failure_test)
    {
        BOOST_TEST_MESSAGE("Running Script Standard Solver Failure Test");

        CKey key;
        CPubKey pubkey;
        key.MakeNewKey(true);
        pubkey = key.GetPubKey();

        CScript s;
        txnouttype whichType;
        std::vector<std::vector<unsigned char> > solutions;

        // TX_PUBKEY with incorrectly sized pubkey
        s.clear();
        s << std::vector<unsigned char>(30, 0x01) << OP_CHECKSIG;
        BOOST_CHECK(!Solver(s, whichType, solutions));

        // TX_PUBKEYHASH with incorrectly sized key hash
        s.clear();
        s << OP_DUP << OP_HASH160 << ToByteVector(pubkey) << OP_EQUALVERIFY << OP_CHECKSIG;
        BOOST_CHECK(!Solver(s, whichType, solutions));

        // TX_SCRIPTHASH with incorrectly sized script hash
        s.clear();
        s << OP_HASH160 << std::vector<unsigned char>(21, 0x01) << OP_EQUAL;
        BOOST_CHECK(!Solver(s, whichType, solutions));

        // TX_MULTISIG 0/2
        s.clear();
        s << OP_0 << ToByteVector(pubkey) << OP_1 << OP_CHECKMULTISIG;
        BOOST_CHECK(!Solver(s, whichType, solutions));

        // TX_MULTISIG 2/1
        s.clear();
        s << OP_2 << ToByteVector(pubkey) << OP_1 << OP_CHECKMULTISIG;
        BOOST_CHECK(!Solver(s, whichType, solutions));

        // TX_MULTISIG n = 2 with 1 pubkey
        s.clear();
        s << OP_1 << ToByteVector(pubkey) << OP_2 << OP_CHECKMULTISIG;
        BOOST_CHECK(!Solver(s, whichType, solutions));

        // TX_MULTISIG n = 1 with 0 pubkeys
        s.clear();
        s << OP_1 << OP_1 << OP_CHECKMULTISIG;
        BOOST_CHECK(!Solver(s, whichType, solutions));

        // TX_NULL_DATA with other opcodes
        s.clear();
        s << OP_RETURN << std::vector<unsigned char>({75}) << OP_ADD;
        BOOST_CHECK(!Solver(s, whichType, solutions));

        // TX_RESTRICTED_ASSET_DATA with other opcodes
        s.clear();
        s << OP_RVN_ASSET << std::vector<unsigned char>({75}) << OP_ADD;
        BOOST_CHECK(!Solver(s, whichType, solutions));

        // TX_WITNESS with unknown version
        s.clear();
        s << OP_1 << ToByteVector(pubkey);
        BOOST_CHECK(!Solver(s, whichType, solutions));

        // TX_WITNESS with incorrect program size
        s.clear();
        s << OP_0 << std::vector<unsigned char>(19, 0x01);
        BOOST_CHECK(!Solver(s, whichType, solutions));
    }

    BOOST_AUTO_TEST_CASE(script_standard_extractdestination_test)
    {
        BOOST_TEST_MESSAGE("Running Script Standard ExtractDestination Test");

        CKey key;
        CPubKey pubkey;
        key.MakeNewKey(true);
        pubkey = key.GetPubKey();

        CScript s;
        CTxDestination address;

        // TX_PUBKEY
        s.clear();
        s << ToByteVector(pubkey) << OP_CHECKSIG;
        BOOST_CHECK(ExtractDestination(s, address));
        BOOST_CHECK(boost::get<CKeyID>(&address) &&
                    *boost::get<CKeyID>(&address) == pubkey.GetID());

        // TX_PUBKEYHASH
        s.clear();
        s << OP_DUP << OP_HASH160 << ToByteVector(pubkey.GetID()) << OP_EQUALVERIFY << OP_CHECKSIG;
        BOOST_CHECK(ExtractDestination(s, address));
        BOOST_CHECK(boost::get<CKeyID>(&address) &&
                    *boost::get<CKeyID>(&address) == pubkey.GetID());

        // TX_SCRIPTHASH
        CScript redeemScript(s); // initialize with leftover P2PKH script
        s.clear();
        s << OP_HASH160 << ToByteVector(CScriptID(redeemScript)) << OP_EQUAL;
        BOOST_CHECK(ExtractDestination(s, address));
        BOOST_CHECK(boost::get<CScriptID>(&address) &&
                    *boost::get<CScriptID>(&address) == CScriptID(redeemScript));

        // TX_MULTISIG
        s.clear();
        s << OP_1 << ToByteVector(pubkey) << OP_1 << OP_CHECKMULTISIG;
        BOOST_CHECK(!ExtractDestination(s, address));

        // TX_NULL_DATA
        s.clear();
        s << OP_RETURN << std::vector<unsigned char>({75});
        BOOST_CHECK(!ExtractDestination(s, address));

        // TX_RESTRICTED_ASSET_DATA without an address
        s.clear();
        s << OP_RVN_ASSET << std::vector<unsigned char>({75});
        BOOST_CHECK(!ExtractDestination(s, address));

        // TX_RESTRICTED_ASSET_DATA with an address
        CNullAssetTxData data("#NAME", 1);
        CScript dataScript = GetScriptForNullAssetDataDestination(address);
        data.ConstructTransaction(dataScript);
        BOOST_CHECK(ExtractDestination(dataScript, address));

        // TX_WITNESS_V0_KEYHASH
        s.clear();
        s << OP_0 << ToByteVector(pubkey);
        BOOST_CHECK(!ExtractDestination(s, address));

        // TX_WITNESS_V0_SCRIPTHASH
        s.clear();
        s << OP_0 << ToByteVector(CScriptID(redeemScript));
        BOOST_CHECK(!ExtractDestination(s, address));
    }

    BOOST_AUTO_TEST_CASE(script_standard_extractdestinations_test)
    {
        BOOST_TEST_MESSAGE("Running Script Standard ExtractDestinations Test");

        CKey keys[3];
        CPubKey pubkeys[3];
        for (int i = 0; i < 3; i++)
        {
            keys[i].MakeNewKey(true);
            pubkeys[i] = keys[i].GetPubKey();
        }

        CScript s;
        txnouttype whichType;
        std::vector<CTxDestination> addresses;
        int nRequired;

        // TX_PUBKEY
        s.clear();
        s << ToByteVector(pubkeys[0]) << OP_CHECKSIG;
        BOOST_CHECK(ExtractDestinations(s, whichType, addresses, nRequired));
        BOOST_CHECK_EQUAL(whichType, TX_PUBKEY);
        BOOST_CHECK_EQUAL(addresses.size(), (uint64_t)1);
        BOOST_CHECK_EQUAL(nRequired, 1);
        BOOST_CHECK(boost::get<CKeyID>(&addresses[0]) &&
                    *boost::get<CKeyID>(&addresses[0]) == pubkeys[0].GetID());

        // TX_PUBKEYHASH
        s.clear();
        s << OP_DUP << OP_HASH160 << ToByteVector(pubkeys[0].GetID()) << OP_EQUALVERIFY << OP_CHECKSIG;
        BOOST_CHECK(ExtractDestinations(s, whichType, addresses, nRequired));
        BOOST_CHECK_EQUAL(whichType, TX_PUBKEYHASH);
        BOOST_CHECK_EQUAL(addresses.size(), (uint64_t)1);
        BOOST_CHECK_EQUAL(nRequired, 1);
        BOOST_CHECK(boost::get<CKeyID>(&addresses[0]) &&
                    *boost::get<CKeyID>(&addresses[0]) == pubkeys[0].GetID());

        // TX_SCRIPTHASH
        CScript redeemScript(s); // initialize with leftover P2PKH script
        s.clear();
        s << OP_HASH160 << ToByteVector(CScriptID(redeemScript)) << OP_EQUAL;
        BOOST_CHECK(ExtractDestinations(s, whichType, addresses, nRequired));
        BOOST_CHECK_EQUAL(whichType, TX_SCRIPTHASH);
        BOOST_CHECK_EQUAL(addresses.size(), (uint64_t)1);
        BOOST_CHECK_EQUAL(nRequired, 1);
        BOOST_CHECK(boost::get<CScriptID>(&addresses[0]) &&
                    *boost::get<CScriptID>(&addresses[0]) == CScriptID(redeemScript));

        // TX_MULTISIG
        s.clear();
        s << OP_2 <<
          ToByteVector(pubkeys[0]) <<
          ToByteVector(pubkeys[1]) <<
          OP_2 << OP_CHECKMULTISIG;
        BOOST_CHECK(ExtractDestinations(s, whichType, addresses, nRequired));
        BOOST_CHECK_EQUAL(whichType, TX_MULTISIG);
        BOOST_CHECK_EQUAL(addresses.size(), (uint64_t)2);
        BOOST_CHECK_EQUAL(nRequired, 2);
        BOOST_CHECK(boost::get<CKeyID>(&addresses[0]) &&
                    *boost::get<CKeyID>(&addresses[0]) == pubkeys[0].GetID());
        BOOST_CHECK(boost::get<CKeyID>(&addresses[1]) &&
                    *boost::get<CKeyID>(&addresses[1]) == pubkeys[1].GetID());

        // TX_NULL_DATA
        s.clear();
        s << OP_RETURN << std::vector<unsigned char>({75});
        BOOST_CHECK(!ExtractDestinations(s, whichType, addresses, nRequired));

        // TX_RESTRICTED_ASSET_DATA
        s.clear();
        s << OP_RVN_ASSET << std::vector<unsigned char>({75});
        BOOST_CHECK(!ExtractDestinations(s, whichType, addresses, nRequired));

        // TX_WITNESS_V0_KEYHASH
        s.clear();
        s << OP_0 << ToByteVector(pubkeys[0].GetID());
        BOOST_CHECK(!ExtractDestinations(s, whichType, addresses, nRequired));

        // TX_WITNESS_V0_SCRIPTHASH
        s.clear();
        s << OP_0 << ToByteVector(CScriptID(redeemScript));
        BOOST_CHECK(!ExtractDestinations(s, whichType, addresses, nRequired));
    }

    BOOST_AUTO_TEST_CASE(script_standard_getscriptfor_test)
    {
        BOOST_TEST_MESSAGE("Running Script Standard GetScriptFor Test");

        CKey keys[3];
        CPubKey pubkeys[3];
        for (int i = 0; i < 3; i++)
        {
            keys[i].MakeNewKey(true);
            pubkeys[i] = keys[i].GetPubKey();
        }

        CScript expected, result;

        // CKeyID
        expected.clear();
        expected << OP_DUP << OP_HASH160 << ToByteVector(pubkeys[0].GetID()) << OP_EQUALVERIFY << OP_CHECKSIG;
        result = GetScriptForDestination(pubkeys[0].GetID());
        BOOST_CHECK(result == expected);

        // CScriptID
        CScript redeemScript(result);
        expected.clear();
        expected << OP_HASH160 << ToByteVector(CScriptID(redeemScript)) << OP_EQUAL;
        result = GetScriptForDestination(CScriptID(redeemScript));
        BOOST_CHECK(result == expected);

        // CNoDestination
        expected.clear();
        result = GetScriptForDestination(CNoDestination());
        BOOST_CHECK(result == expected);

        // GetScriptForRawPubKey
        expected.clear();
        expected << ToByteVector(pubkeys[0]) << OP_CHECKSIG;
        result = GetScriptForRawPubKey(pubkeys[0]);
        BOOST_CHECK(result == expected);

        // GetScriptForMultisig
        expected.clear();
        expected << OP_2 <<
                 ToByteVector(pubkeys[0]) <<
                 ToByteVector(pubkeys[1]) <<
                 ToByteVector(pubkeys[2]) <<
                 OP_3 << OP_CHECKMULTISIG;
        result = GetScriptForMultisig(2, std::vector<CPubKey>(pubkeys, pubkeys + 3));
        BOOST_CHECK(result == expected);

        // GetScriptForWitness
        CScript witnessScript;

        witnessScript << ToByteVector(pubkeys[0]) << OP_CHECKSIG;
        expected.clear();
        expected << OP_0 << ToByteVector(pubkeys[0].GetID());
        result = GetScriptForWitness(witnessScript);
        BOOST_CHECK(result == expected);

        witnessScript.clear();
        witnessScript << OP_DUP << OP_HASH160 << ToByteVector(pubkeys[0].GetID()) << OP_EQUALVERIFY << OP_CHECKSIG;
        result = GetScriptForWitness(witnessScript);
        BOOST_CHECK(result == expected);

        witnessScript.clear();
        witnessScript << OP_1 << ToByteVector(pubkeys[0]) << OP_1 << OP_CHECKMULTISIG;

        uint256 scriptHash;
        CSHA256().Write(&witnessScript[0], witnessScript.size())
                .Finalize(scriptHash.begin());

        expected.clear();
        expected << OP_0 << ToByteVector(scriptHash);
        result = GetScriptForWitness(witnessScript);
        BOOST_CHECK(result == expected);
    }

    BOOST_AUTO_TEST_CASE(script_standard_ismine_test)
    {
        BOOST_TEST_MESSAGE("Running Script Standard Is Mine Test");

        CKey keys[2];
        CPubKey pubkeys[2];
        for (int i = 0; i < 2; i++)
        {
            keys[i].MakeNewKey(true);
            pubkeys[i] = keys[i].GetPubKey();
        }

        CKey uncompressedKey;
        uncompressedKey.MakeNewKey(false);
        CPubKey uncompressedPubkey = uncompressedKey.GetPubKey();

        CScript scriptPubKey;
        isminetype result;
        bool isInvalid;

        // P2PK compressed
        {
            CBasicKeyStore keystore;
            scriptPubKey.clear();
            scriptPubKey << ToByteVector(pubkeys[0]) << OP_CHECKSIG;

            // Keystore does not have key
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);

            // Keystore has key
            keystore.AddKey(keys[0]);
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_SPENDABLE);
            BOOST_CHECK(!isInvalid);
        }

        // P2PK uncompressed
        {
            CBasicKeyStore keystore;
            scriptPubKey.clear();
            scriptPubKey << ToByteVector(uncompressedPubkey) << OP_CHECKSIG;

            // Keystore does not have key
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);

            // Keystore has key
            keystore.AddKey(uncompressedKey);
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_SPENDABLE);
            BOOST_CHECK(!isInvalid);
        }

        // P2PKH compressed
        {
            CBasicKeyStore keystore;
            scriptPubKey.clear();
            scriptPubKey << OP_DUP << OP_HASH160 << ToByteVector(pubkeys[0].GetID()) << OP_EQUALVERIFY << OP_CHECKSIG;

            // Keystore does not have key
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);

            // Keystore has key
            keystore.AddKey(keys[0]);
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_SPENDABLE);
            BOOST_CHECK(!isInvalid);
        }

        // P2PKH uncompressed
        {
            CBasicKeyStore keystore;
            scriptPubKey.clear();
            scriptPubKey << OP_DUP << OP_HASH160 << ToByteVector(uncompressedPubkey.GetID()) << OP_EQUALVERIFY
                         << OP_CHECKSIG;

            // Keystore does not have key
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);

            // Keystore has key
            keystore.AddKey(uncompressedKey);
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_SPENDABLE);
            BOOST_CHECK(!isInvalid);
        }

        // P2SH
        {
            CBasicKeyStore keystore;

            CScript redeemScript;
            redeemScript << OP_DUP << OP_HASH160 << ToByteVector(pubkeys[0].GetID()) << OP_EQUALVERIFY << OP_CHECKSIG;

            scriptPubKey.clear();
            scriptPubKey << OP_HASH160 << ToByteVector(CScriptID(redeemScript)) << OP_EQUAL;

            // Keystore does not have redeemScript or key
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);

            // Keystore has redeemScript but no key
            keystore.AddCScript(redeemScript);
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);

            // Keystore has redeemScript and key
            keystore.AddKey(keys[0]);
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_SPENDABLE);
            BOOST_CHECK(!isInvalid);
        }

        // P2WPKH compressed
        {
            CBasicKeyStore keystore;
            keystore.AddKey(keys[0]);

            scriptPubKey.clear();
            scriptPubKey << OP_0 << ToByteVector(pubkeys[0].GetID());

            // Keystore has key, but no P2SH redeemScript
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);

            // Keystore has key and P2SH redeemScript
            keystore.AddCScript(scriptPubKey);
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_SPENDABLE);
            BOOST_CHECK(!isInvalid);
        }

        // P2WPKH uncompressed
        {
            CBasicKeyStore keystore;
            keystore.AddKey(uncompressedKey);

            scriptPubKey.clear();
            scriptPubKey << OP_0 << ToByteVector(uncompressedPubkey.GetID());

            // Keystore has key, but no P2SH redeemScript
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);

            // Keystore has key and P2SH redeemScript
            keystore.AddCScript(scriptPubKey);
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(isInvalid);
        }

        // scriptPubKey multisig
        {
            CBasicKeyStore keystore;

            scriptPubKey.clear();
            scriptPubKey << OP_2 <<
                         ToByteVector(uncompressedPubkey) <<
                         ToByteVector(pubkeys[1]) <<
                         OP_2 << OP_CHECKMULTISIG;

            // Keystore does not have any keys
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);

            // Keystore has 1/2 keys
            keystore.AddKey(uncompressedKey);

            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);

            // Keystore has 2/2 keys
            keystore.AddKey(keys[1]);

            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_SPENDABLE);
            BOOST_CHECK(!isInvalid);
        }

        // P2SH multisig
        {
            CBasicKeyStore keystore;
            keystore.AddKey(uncompressedKey);
            keystore.AddKey(keys[1]);

            CScript redeemScript;
            redeemScript << OP_2 <<
                         ToByteVector(uncompressedPubkey) <<
                         ToByteVector(pubkeys[1]) <<
                         OP_2 << OP_CHECKMULTISIG;

            scriptPubKey.clear();
            scriptPubKey << OP_HASH160 << ToByteVector(CScriptID(redeemScript)) << OP_EQUAL;

            // Keystore has no redeemScript
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);

            // Keystore has redeemScript
            keystore.AddCScript(redeemScript);
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_SPENDABLE);
            BOOST_CHECK(!isInvalid);
        }

        // P2WSH multisig with compressed keys
        {
            CBasicKeyStore keystore;
            keystore.AddKey(keys[0]);
            keystore.AddKey(keys[1]);

            CScript witnessScript;
            witnessScript << OP_2 <<
                          ToByteVector(pubkeys[0]) <<
                          ToByteVector(pubkeys[1]) <<
                          OP_2 << OP_CHECKMULTISIG;

            uint256 scriptHash;
            CSHA256().Write(&witnessScript[0], witnessScript.size())
                    .Finalize(scriptHash.begin());

            scriptPubKey.clear();
            scriptPubKey << OP_0 << ToByteVector(scriptHash);

            // Keystore has keys, but no witnessScript or P2SH redeemScript
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);

            // Keystore has keys and witnessScript, but no P2SH redeemScript
            keystore.AddCScript(witnessScript);
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);

            // Keystore has keys, witnessScript, P2SH redeemScript
            keystore.AddCScript(scriptPubKey);
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_SPENDABLE);
            BOOST_CHECK(!isInvalid);
        }

        // P2WSH multisig with uncompressed key
        {
            CBasicKeyStore keystore;
            keystore.AddKey(uncompressedKey);
            keystore.AddKey(keys[1]);

            CScript witnessScript;
            witnessScript << OP_2 <<
                          ToByteVector(uncompressedPubkey) <<
                          ToByteVector(pubkeys[1]) <<
                          OP_2 << OP_CHECKMULTISIG;

            uint256 scriptHash;
            CSHA256().Write(&witnessScript[0], witnessScript.size())
                    .Finalize(scriptHash.begin());

            scriptPubKey.clear();
            scriptPubKey << OP_0 << ToByteVector(scriptHash);

            // Keystore has keys, but no witnessScript or P2SH redeemScript
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);

            // Keystore has keys and witnessScript, but no P2SH redeemScript
            keystore.AddCScript(witnessScript);
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);

            // Keystore has keys, witnessScript, P2SH redeemScript
            keystore.AddCScript(scriptPubKey);
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(isInvalid);
        }

        // P2WSH multisig wrapped in P2SH
        {
            CBasicKeyStore keystore;

            CScript witnessScript;
            witnessScript << OP_2 <<
                          ToByteVector(pubkeys[0]) <<
                          ToByteVector(pubkeys[1]) <<
                          OP_2 << OP_CHECKMULTISIG;

            uint256 scriptHash;
            CSHA256().Write(&witnessScript[0], witnessScript.size())
                    .Finalize(scriptHash.begin());

            CScript redeemScript;
            redeemScript << OP_0 << ToByteVector(scriptHash);

            scriptPubKey.clear();
            scriptPubKey << OP_HASH160 << ToByteVector(CScriptID(redeemScript)) << OP_EQUAL;

            // Keystore has no witnessScript, P2SH redeemScript, or keys
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);

            // Keystore has witnessScript and P2SH redeemScript, but no keys
            keystore.AddCScript(redeemScript);
            keystore.AddCScript(witnessScript);
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);

            // Keystore has keys, witnessScript, P2SH redeemScript
            keystore.AddKey(keys[0]);
            keystore.AddKey(keys[1]);
            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_SPENDABLE);
            BOOST_CHECK(!isInvalid);
        }

        // OP_RETURN
        {
            CBasicKeyStore keystore;
            keystore.AddKey(keys[0]);

            scriptPubKey.clear();
            scriptPubKey << OP_RETURN << ToByteVector(pubkeys[0]);

            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);
        }

        // OP_RVN_ASSET at front of script
        {
            CBasicKeyStore keystore;
            keystore.AddKey(keys[0]);

            scriptPubKey.clear();
            scriptPubKey << OP_RVN_ASSET << ToByteVector(pubkeys[0]);

            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);
        }

        // Nonstandard
        {
            CBasicKeyStore keystore;
            keystore.AddKey(keys[0]);

            scriptPubKey.clear();
            scriptPubKey << OP_9 << OP_ADD << OP_11 << OP_EQUAL;

            result = IsMine(keystore, scriptPubKey, isInvalid);
            BOOST_CHECK_EQUAL(result, ISMINE_NO);
            BOOST_CHECK(!isInvalid);
        }
    }

    BOOST_AUTO_TEST_CASE(pq_only_asset_signs_without_classical_key_test)
    {
        CKey classicalKey;
        classicalKey.MakeNewKey(true);
        const CKeyID classicalID = classicalKey.GetPubKey().GetID();

        CPQKey pqKey;
        pqKey.MakeNewKey();
        BOOST_REQUIRE(pqKey.IsValid());
        const CPQPubKey pqPubKey = pqKey.GetPubKey();
        const uint256 program = pqPubKey.GetWitnessProgram();
        const CKeyID assetID(Hash160(program.begin(), program.end()));
        CKeyID decodedAssetID;
        uint256 decodedProgram;
        BOOST_CHECK(DecodePQOnlyAssetDestination(
            EncodePQAssetDestination(assetID, program), decodedAssetID,
            decodedProgram));
        BOOST_CHECK(decodedAssetID == assetID);
        BOOST_CHECK(decodedProgram == program);
        BOOST_CHECK(!DecodePQOnlyAssetDestination(
            EncodePQAssetDestination(classicalID, program), decodedAssetID,
            decodedProgram));

        CBasicKeyStore keystore;
        BOOST_REQUIRE(keystore.AddPQKeyPubKey(pqKey, pqPubKey));
        BOOST_CHECK(!keystore.HaveKey(classicalID));
        CBasicKeyStore noPQKey;
        BOOST_REQUIRE(noPQKey.AddKey(classicalKey));

        CScript transfer = GetScriptForDestination(classicalID);
        CAssetTransfer("RAVENTEST", COIN).ConstructTransaction(transfer);
        CScript owner = GetScriptForDestination(classicalID);
        CNewAsset("RAVENTEST", COIN, 0, 1, 0, "").ConstructOwnerTransaction(owner);
        CScript reissue = GetScriptForDestination(classicalID);
        CReissueAsset("RAVENTEST", COIN, 0, 1, "").ConstructTransaction(reissue);

        for (const CScript& legacy : {transfer, owner, reissue}) {
            CScript pqOnly;
            BOOST_REQUIRE(BuildPQOnlyAssetScript(legacy, program, pqOnly, 2));
            uint256 parsed;
            BOOST_REQUIRE(IsPQOnlyAssetScript(pqOnly, parsed));
            BOOST_CHECK(parsed == program);
            CScript tagged;
            BOOST_REQUIRE(BuildPQAssetTaggedScript(legacy, program, tagged));
            BOOST_CHECK(!IsPQOnlyAssetScript(tagged, parsed));

            // This generic query has no origin height, so the preactivation
            // anyone-can-spend output must not be credited as protected custody.
            BOOST_CHECK_EQUAL(IsMine(keystore, pqOnly), ISMINE_NO);

            CMutableTransaction funding;
            funding.vin.emplace_back(COutPoint(uint256S("01"), 0));
            funding.vout.emplace_back(0, pqOnly);
            const CTransaction funded(funding);
            CMutableTransaction spending;
            spending.vin.emplace_back(COutPoint(funded.GetHash(), 0));
            spending.vout.emplace_back(0, legacy);

            BOOST_REQUIRE(SignSignature(keystore, funded, spending, 0, SIGHASH_ALL));
            BOOST_CHECK(spending.vin[0].scriptSig.empty());
            BOOST_CHECK(spending.vin[0].scriptWitness.IsNull());
            ScriptError error = SCRIPT_ERR_UNKNOWN_ERROR;
            BOOST_CHECK(VerifyScript(spending.vin[0].scriptSig, pqOnly,
                        &spending.vin[0].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS,
                        MutableTransactionSignatureChecker(&spending, 0, 0), &error));
            BOOST_CHECK_EQUAL(error, SCRIPT_ERR_OK);

            CMutableTransaction classicalAttempt = spending;
            BOOST_CHECK(!SignSignature(noPQKey, funded, classicalAttempt, 0, SIGHASH_ALL));
        }
    }

BOOST_AUTO_TEST_SUITE_END()
