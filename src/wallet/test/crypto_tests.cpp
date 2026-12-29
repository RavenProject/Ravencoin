// Copyright (c) 2014-2016 The Bitcoin Core developers
// Copyright (c) 2017-2019 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "test/test_raven.h"
#include "utilstrencodings.h"
#include "wallet/crypter.h"

#include <vector>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(wallet_crypto, BasicTestingSetup)

    class TestCrypter
    {
    public:
        static void TestPassphraseSingle(const std::vector<unsigned char> &vchSalt, const SecureString &passphrase, uint32_t rounds,
                                         const std::vector<unsigned char> &correctKey = std::vector<unsigned char>(),
                                         const std::vector<unsigned char> &correctIV = std::vector<unsigned char>())
        {
            CCrypter crypt;
            crypt.SetKeyFromPassphrase(passphrase, vchSalt, rounds, 0);

            if (!correctKey.empty())
                BOOST_CHECK_MESSAGE(memcmp(crypt.vchKey.data(), correctKey.data(), crypt.vchKey.size()) == 0, \
            HexStr(crypt.vchKey.begin(), crypt.vchKey.end()) + std::string(" != ") + HexStr(correctKey.begin(), correctKey.end()));
            if (!correctIV.empty())
                BOOST_CHECK_MESSAGE(memcmp(crypt.vchIV.data(), correctIV.data(), crypt.vchIV.size()) == 0,
                                    HexStr(crypt.vchIV.begin(), crypt.vchIV.end()) + std::string(" != ") + HexStr(correctIV.begin(), correctIV.end()));
        }

        static void TestPassphrase(const std::vector<unsigned char> &vchSalt, const SecureString &passphrase, uint32_t rounds,
                                   const std::vector<unsigned char> &correctKey = std::vector<unsigned char>(),
                                   const std::vector<unsigned char> &correctIV = std::vector<unsigned char>())
        {
            TestPassphraseSingle(vchSalt, passphrase, rounds, correctKey, correctIV);
            for (SecureString::const_iterator i(passphrase.begin()); i != passphrase.end(); ++i)
                TestPassphraseSingle(vchSalt, SecureString(i, passphrase.end()), rounds);
        }

        static void TestDecrypt(const CCrypter &crypt, const std::vector<unsigned char> &vchCiphertext, \
                        const std::vector<unsigned char> &vchPlaintext = std::vector<unsigned char>())
        {
            CKeyingMaterial vchDecrypted;
            crypt.Decrypt(vchCiphertext, vchDecrypted);
            if (vchPlaintext.size())
                BOOST_CHECK(CKeyingMaterial(vchPlaintext.begin(), vchPlaintext.end()) == vchDecrypted);
        }

        static void TestEncryptSingle(const CCrypter &crypt, const CKeyingMaterial &vchPlaintext,
                                      const std::vector<unsigned char> &vchCiphertextCorrect = std::vector<unsigned char>())
        {
            std::vector<unsigned char> vchCiphertext;
            crypt.Encrypt(vchPlaintext, vchCiphertext);

            if (!vchCiphertextCorrect.empty())
                BOOST_CHECK(vchCiphertext == vchCiphertextCorrect);

            const std::vector<unsigned char> vchPlaintext2(vchPlaintext.begin(), vchPlaintext.end());
            TestDecrypt(crypt, vchCiphertext, vchPlaintext2);
        }

        static void TestEncrypt(const CCrypter &crypt, const std::vector<unsigned char> &vchPlaintextIn, \
                       const std::vector<unsigned char> &vchCiphertextCorrect = std::vector<unsigned char>())
        {
            TestEncryptSingle(crypt, CKeyingMaterial(vchPlaintextIn.begin(), vchPlaintextIn.end()), vchCiphertextCorrect);
            for (std::vector<unsigned char>::const_iterator i(vchPlaintextIn.begin()); i != vchPlaintextIn.end(); ++i)
                TestEncryptSingle(crypt, CKeyingMaterial(i, vchPlaintextIn.end()));
        }

    };

    BOOST_AUTO_TEST_CASE(passphrase_test)
    {
        BOOST_TEST_MESSAGE("Running PassPhrase Test");

        // These are expensive.
        TestCrypter::TestPassphrase(ParseHex("0000deadbeef0000"), "test", 25000, \
                                ParseHex("fc7aba077ad5f4c3a0988d8daa4810d0d4a0e3bcb53af662998898f33df0556a"), \
                                ParseHex("cf2f2691526dd1aa220896fb8bf7c369"));

        std::string hash(GetRandHash().ToString());
        std::vector<unsigned char> vchSalt(8);
        GetRandBytes(vchSalt.data(), vchSalt.size());
        uint32_t rounds = InsecureRand32();
        if (rounds > 30000)
            rounds = 30000;
        TestCrypter::TestPassphrase(vchSalt, SecureString(hash.begin(), hash.end()), rounds);
    }

    BOOST_AUTO_TEST_CASE(encrypt_test)
    {
        BOOST_TEST_MESSAGE("Running Encrypt Test");

        std::vector<unsigned char> vchSalt = ParseHex("0000deadbeef0000");
        BOOST_CHECK(vchSalt.size() == WALLET_CRYPTO_SALT_SIZE);
        CCrypter crypt;
        crypt.SetKeyFromPassphrase("passphrase", vchSalt, 25000, 0);
        TestCrypter::TestEncrypt(crypt, ParseHex("22bcade09ac03ff6386914359cfe885cfeb5f77ff0d670f102f619687453b29d"));

        for (int i = 0; i != 100; i++)
        {
            uint256 hash(GetRandHash());
            TestCrypter::TestEncrypt(crypt, std::vector<unsigned char>(hash.begin(), hash.end()));
        }

    }

    BOOST_AUTO_TEST_CASE(decrypt_test)
    {
        BOOST_TEST_MESSAGE("Running Decrypt Test");

        std::vector<unsigned char> vchSalt = ParseHex("0000deadbeef0000");
        BOOST_CHECK(vchSalt.size() == WALLET_CRYPTO_SALT_SIZE);
        CCrypter crypt;
        crypt.SetKeyFromPassphrase("passphrase", vchSalt, 25000, 0);

        // Some corner cases the came up while testing
        TestCrypter::TestDecrypt(crypt, ParseHex("795643ce39d736088367822cdc50535ec6f103715e3e48f4f3b1a60a08ef59ca"));
        TestCrypter::TestDecrypt(crypt, ParseHex("de096f4a8f9bd97db012aa9d90d74de8cdea779c3ee8bc7633d8b5d6da703486"));
        TestCrypter::TestDecrypt(crypt, ParseHex("32d0a8974e3afd9c6c3ebf4d66aa4e6419f8c173de25947f98cf8b7ace49449c"));
        TestCrypter::TestDecrypt(crypt, ParseHex("e7c055cca2faa78cb9ac22c9357a90b4778ded9b2cc220a14cea49f931e596ea"));
        TestCrypter::TestDecrypt(crypt, ParseHex("b88efddd668a6801d19516d6830da4ae9811988ccbaf40df8fbb72f3f4d335fd"));
        TestCrypter::TestDecrypt(crypt, ParseHex("8cae76aa6a43694e961ebcb28c8ca8f8540b84153d72865e8561ddd93fa7bfa9"));

        for (int i = 0; i != 100; i++)
        {
            uint256 hash(GetRandHash());
            TestCrypter::TestDecrypt(crypt, std::vector<unsigned char>(hash.begin(), hash.end()));
        }
    }


    // In-memory test data only: no wallet.dat, network, or real seed material.
    class UnlockTestKeyStore : public CCryptoKeyStore
    {
    public:
        using CCryptoKeyStore::EncryptKeys;
        using CCryptoKeyStore::EncryptBip39;
        using CCryptoKeyStore::Unlock;
    };

    static void CheckRejectedMasterKey(const CKeyingMaterial& candidate)
    {
        UnlockTestKeyStore store;
        CKeyingMaterial master(WALLET_CRYPTO_KEY_SIZE, 0x11);
        std::vector<unsigned char> secret(32, 0x01);
        CKey key;
        key.Set(secret.begin(), secret.end(), true);
        BOOST_REQUIRE(key.IsValid());
        const CPubKey pubkey = key.GetPubKey();

        const uint256 wordsHash;
        const std::vector<unsigned char> words{'t', 'e', 's', 't'};
        const std::vector<unsigned char> passphrase{'d', 'u', 'm', 'm', 'y'};
        const std::vector<unsigned char> seed(64, 0x42);
        BOOST_REQUIRE(store.AddKeyPubKey(key, pubkey));
        BOOST_REQUIRE(store.AddWords(wordsHash, words));
        BOOST_REQUIRE(store.AddPassphrase(passphrase));
        BOOST_REQUIRE(store.AddVchSeed(seed));
        BOOST_REQUIRE(store.EncryptKeys(master));
        BOOST_REQUIRE(store.EncryptBip39(master));
        BOOST_REQUIRE(store.Lock());
        BOOST_REQUIRE(store.IsLocked());

        // A known-good unlock and re-lock establish that the fixture is
        // internally consistent before exercising the rejection path.
        BOOST_REQUIRE(store.Unlock(master));
        CKey restored;
        BOOST_REQUIRE(store.GetKey(pubkey.GetID(), restored));
        BOOST_REQUIRE(restored.GetPubKey() == pubkey);
        BOOST_REQUIRE(store.Lock());

        uint256 beforeHash, afterHash;
        std::vector<unsigned char> beforeWords, beforePassphrase, beforeSeed;
        std::vector<unsigned char> afterWords, afterPassphrase, afterSeed;
        store.GetBip39Data(beforeHash, beforeWords, beforePassphrase, beforeSeed);

        unsigned notifications = 0;
        auto connection = store.NotifyStatusChanged.connect([&notifications](CCryptoKeyStore*) {
            ++notifications;
        });

        BOOST_CHECK(!store.Unlock(candidate));
        BOOST_CHECK(store.IsLocked());
        BOOST_CHECK_EQUAL(notifications, 0U);
        BOOST_CHECK(!store.GetKey(pubkey.GetID(), restored));
        store.GetBip39Data(afterHash, afterWords, afterPassphrase, afterSeed);
        BOOST_CHECK(beforeHash == afterHash);
        BOOST_CHECK(beforeWords == afterWords);
        BOOST_CHECK(beforePassphrase == afterPassphrase);
        BOOST_CHECK(beforeSeed == afterSeed);

        // A rejected candidate must not prevent a subsequent correct unlock.
        BOOST_REQUIRE(store.Unlock(master));
        BOOST_CHECK_EQUAL(notifications, 1U);
        BOOST_REQUIRE(store.GetKey(pubkey.GetID(), restored));
        BOOST_CHECK(restored.GetPubKey() == pubkey);
        store.GetBip39Data(afterHash, afterWords, afterPassphrase, afterSeed);
        BOOST_CHECK(afterHash == wordsHash);
        BOOST_CHECK(afterWords == words);
        BOOST_CHECK(afterPassphrase == passphrase);
        BOOST_CHECK(afterSeed == seed);
        connection.disconnect();
    }

    BOOST_AUTO_TEST_CASE(unlock_rejects_invalid_master_key_size)
    {
        CheckRejectedMasterKey(CKeyingMaterial(WALLET_CRYPTO_KEY_SIZE - 1, 0x22));
    }

    BOOST_AUTO_TEST_CASE(unlock_rejects_wrong_master_key)
    {
        CheckRejectedMasterKey(CKeyingMaterial(WALLET_CRYPTO_KEY_SIZE, 0x22));
    }

BOOST_AUTO_TEST_SUITE_END()
