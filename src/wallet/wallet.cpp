// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2021 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "wallet/wallet.h"

#include "base58.h"
#include "checkpoints.h"
#include "chain.h"
#include "wallet/coincontrol.h"
#include "consensus/consensus.h"
#include "consensus/validation.h"
#include "fs.h"
#include "hash.h"
#include "init.h"
#include "key.h"
#include "keystore.h"
#include "validation.h"
#include "net.h"
#include "policy/fees.h"
#include "policy/policy.h"
#include "policy/rbf.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "crypto/mldsa.h"
#include "script/script.h"
#include "script/sign.h"
#include "scheduler.h"
#include "timedata.h"
#include "txmempool.h"
#include "util.h"
#include "utilstrencodings.h"
#include "ui_interface.h"
#include "utilmoneystr.h"
#include "wallet/fees.h"
#include "wallet/bip39.h"
#include "wallet/pqderivation.h"

#include <assert.h>
#include <cstdio>
#include <set>

#include <boost/algorithm/string/classification.hpp>
#include <boost/algorithm/string/replace.hpp>
#include <boost/algorithm/string/split.hpp>
#include <boost/thread.hpp>
#include <random>
#include <tinyformat.h>

#include "assets/assets.h"
#include "assets/anchorbind.h"
#include "assets/authchain.h"
#include "consensus/authchain.h"

std::vector<CWalletRef> vpwallets;
/** Transaction fee set by the user */
CFeeRate payTxFee(DEFAULT_TRANSACTION_FEE);
unsigned int nTxConfirmTarget = DEFAULT_TX_CONFIRM_TARGET;
bool bSpendZeroConfChange = DEFAULT_SPEND_ZEROCONF_CHANGE;
bool fWalletRbf = DEFAULT_WALLET_RBF;

const char * DEFAULT_WALLET_DAT = "wallet.dat";
const uint32_t BIP32_HARDENED_KEY_LIMIT = 0x80000000;
static const char* const PQ_ASSET_ANCHOR_CHANGE_VOUT_KEY = "pq_asset_anchor_change_vout";
static_assert(CPQHDChain::MAX_COUNTER == pqderivation::HARDENED_LIMIT,
              "PQ HD counter limit mismatch");
static_assert(CPQHDChain::SEED_SOURCE_LEGACY_HD ==
                  pqderivation::SEED_SOURCE_LEGACY_HD,
              "PQ HD legacy seed source mismatch");
static_assert(CPQHDChain::SEED_SOURCE_BIP39 ==
                  pqderivation::SEED_SOURCE_BIP39,
              "PQ HD BIP39 seed source mismatch");

static CCriticalSection cs_pending_mnemonic;
static SecureString pending_mnemonic_words;
static SecureString pending_mnemonic_passphrase;
static bool pending_mnemonic_imported = false;

class ScopedSecureStringCleanser
{
private:
    SecureString& value;

public:
    explicit ScopedSecureStringCleanser(SecureString& valueIn) : value(valueIn) {}
    ~ScopedSecureStringCleanser() { ClearSecureString(value); }
};

static CKeyID Bip39SeedId(const SecureVector& seed)
{
    // Include the trailing zero to make this domain unambiguous. The raw
    // BIP39 seed remains the input to BIP32 derivation; this is metadata only.
    static const char domain[] = "Ravencoin BIP39 HD seed ID v1";
    uint160 hash;
    CHash160()
        .Write(reinterpret_cast<const unsigned char*>(domain), sizeof(domain))
        .Write(seed.data(), seed.size())
        .Finalize(hash.begin());
    return CKeyID(hash);
}

static CKeyID LegacyBip39SeedId()
{
    uint160 hash;
    CHash160().Finalize(hash.begin());
    return CKeyID(hash);
}

static bool MatchesBip44Keypath(const SecureVector& seed,
                                const std::string& path, const CPubKey& pubkey)
{
    unsigned int coin = 0;
    unsigned int account = 0;
    unsigned int change = 0;
    unsigned int index = 0;
    int consumed = 0;
    if (std::sscanf(path.c_str(), "m/44'/%u'/%u'/%u/%u%n",
                    &coin, &account, &change, &index, &consumed) != 4 ||
        consumed != static_cast<int>(path.size()) ||
        coin >= BIP32_HARDENED_KEY_LIMIT ||
        account >= BIP32_HARDENED_KEY_LIMIT ||
        change > 1 || index >= BIP32_HARDENED_KEY_LIMIT ||
        path != strprintf("m/44'/%u'/%u'/%u/%u",
                          coin, account, change, index))
        return false;

    CExtKey root, purposeKey, coinKey, accountKey, chainKey, childKey;
    root.SetSeed(seed.data(), seed.size());
    return root.Derive(purposeKey, 44 | BIP32_HARDENED_KEY_LIMIT) &&
           purposeKey.Derive(coinKey, coin | BIP32_HARDENED_KEY_LIMIT) &&
           coinKey.Derive(accountKey, account | BIP32_HARDENED_KEY_LIMIT) &&
           accountKey.Derive(chainKey, change) &&
           chainKey.Derive(childKey, index) &&
           childKey.key.GetPubKey() == pubkey;
}

static bool MigrateLegacyBip39SeedId(CWallet& wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    if (!wallet.IsBip44Enabled() || wallet.IsLocked())
        return true;

    SecureVector seed;
    if (!wallet.GetBip39Seed(seed))
        return false;
    const CKeyID oldId = LegacyBip39SeedId();
    const CKeyID newId = Bip39SeedId(seed);
    if (wallet.GetHDChain().seed_id != oldId)
        return true;
    if (newId.IsNull() || newId == oldId)
        return false;

    // The old constant ID could also label keys from a prior BIP44 seed.
    // Update only keys provably derived from the currently stored seed.
    // Replace those references and the current chain together so a failed
    // write leaves the legacy state intact.
    std::vector<std::pair<CTxDestination, CPubKey>> metadataUpdates;
    for (const auto& entry : wallet.mapKeyMetadata) {
        if (entry.second.hd_seed_id != oldId)
            continue;
        const CKeyID* keyId = boost::get<CKeyID>(&entry.first);
        CPubKey pubkey;
        if (keyId && wallet.GetPubKey(*keyId, pubkey) &&
            pubkey.IsValid() && pubkey.GetID() == *keyId &&
            MatchesBip44Keypath(seed, entry.second.hdKeypath, pubkey))
            metadataUpdates.emplace_back(entry.first, pubkey);
    }

    CHDChain migrated = wallet.GetHDChain();
    migrated.seed_id = newId;
    // The synchronous transaction commit supplies durability; skip the
    // separate checkpoint so transaction-begin failure leaves no side effect.
    CWalletDB walletdb(wallet.GetDBHandle(), "r+", false);
    if (!walletdb.TxnBegin(DB_TXN_SYNC))
        return false;
    for (const auto& update : metadataUpdates) {
        CKeyMetadata metadata = wallet.mapKeyMetadata.at(update.first);
        metadata.hd_seed_id = newId;
        if (!walletdb.WriteKeyMetadata(update.second, metadata)) {
            walletdb.TxnAbort();
            return false;
        }
    }
    if (!walletdb.WriteHDChain(migrated)) {
        walletdb.TxnAbort();
        return false;
    }
    if (!walletdb.TxnCommit(DB_TXN_SYNC))
        return false;

    wallet.SetHDChain(migrated, true);
    for (const auto& update : metadataUpdates)
        wallet.mapKeyMetadata.at(update.first).hd_seed_id = newId;
    return true;
}

void SetPendingMnemonicInput(SecureString words, SecureString passphrase, bool imported)
{
    ScopedSecureStringCleanser cleanseWords(words);
    ScopedSecureStringCleanser cleansePassphrase(passphrase);
    SecureString lockedWords;
    SecureString lockedPassphrase;
    ScopedSecureStringCleanser cleanseLockedWords(lockedWords);
    ScopedSecureStringCleanser cleanseLockedPassphrase(lockedPassphrase);
    lockedWords.reserve(words.size() > 64 ? words.size() : 64);
    lockedPassphrase.reserve(passphrase.size() > 64 ? passphrase.size() : 64);
    lockedWords.assign(words.begin(), words.end());
    lockedPassphrase.assign(passphrase.begin(), passphrase.end());
    ClearSecureString(words);
    ClearSecureString(passphrase);

    LOCK(cs_pending_mnemonic);
    ClearSecureString(pending_mnemonic_words);
    ClearSecureString(pending_mnemonic_passphrase);
    pending_mnemonic_words.swap(lockedWords);
    pending_mnemonic_passphrase.swap(lockedPassphrase);
    pending_mnemonic_imported = imported;
}

bool TakePendingMnemonicInput(
    SecureString& wordsOut, SecureString& passphraseOut)
{
    LOCK(cs_pending_mnemonic);
    ClearSecureString(wordsOut);
    ClearSecureString(passphraseOut);
    const bool haveInput = !pending_mnemonic_words.empty() ||
        !pending_mnemonic_passphrase.empty();
    wordsOut.swap(pending_mnemonic_words);
    passphraseOut.swap(pending_mnemonic_passphrase);
    ClearSecureString(pending_mnemonic_words);
    ClearSecureString(pending_mnemonic_passphrase);
    pending_mnemonic_imported = false;
    return haveInput;
}

void ClearPendingMnemonicInput()
{
    LOCK(cs_pending_mnemonic);
    ClearSecureString(pending_mnemonic_words);
    ClearSecureString(pending_mnemonic_passphrase);
    pending_mnemonic_imported = false;
}

bool HasPendingMnemonicInput()
{
    LOCK(cs_pending_mnemonic);
    return !pending_mnemonic_words.empty() ||
        !pending_mnemonic_passphrase.empty();
}

bool IsPendingMnemonicInputImport()
{
    LOCK(cs_pending_mnemonic);
    return pending_mnemonic_imported && !pending_mnemonic_words.empty();
}

/**
 * Fees smaller than this (in satoshi) are considered zero fee (for transaction creation)
 * Override with -mintxfee
 */
CFeeRate CWallet::minTxFee = CFeeRate(DEFAULT_TRANSACTION_MINFEE);
/**
 * If fee estimation does not have enough data to provide estimates, use this fee instead.
 * Has no effect if not using fee estimation
 * Override with -fallbackfee
 */
CFeeRate CWallet::fallbackFee = CFeeRate(DEFAULT_FALLBACK_FEE);

CFeeRate CWallet::m_discard_rate = CFeeRate(DEFAULT_DISCARD_FEE);

const uint256 CMerkleTx::ABANDON_HASH(uint256S("0000000000000000000000000000000000000000000000000000000000000001"));

/** @defgroup mapWallet
 *
 * @{
 */

struct CompareValueOnly
{
    bool operator()(const CInputCoin& t1,
                    const CInputCoin& t2) const
    {
        return t1.txout.nValue < t2.txout.nValue;
    }
};

struct CompareAssetValueOnly
{
    bool operator()(const std::pair<CInputCoin, CAmount>& t1,
                    const std::pair<CInputCoin, CAmount>& t2) const
    {
        return t1.second < t2.second;
    }
};

std::string COutput::ToString() const
{
    return strprintf("COutput(%s, %d, %d) [%s]", tx->GetHash().ToString(), i, nDepth, FormatMoney(tx->tx->vout[i].nValue));
}

class CAffectedKeysVisitor : public boost::static_visitor<void> {
private:
    const CKeyStore &keystore;
    std::vector<CKeyID> &vKeys;

public:
    CAffectedKeysVisitor(const CKeyStore &keystoreIn, std::vector<CKeyID> &vKeysIn) : keystore(keystoreIn), vKeys(vKeysIn) {}

    void Process(const CScript &script) {
        txnouttype type;
        std::vector<CTxDestination> vDest;
        int nRequired;
        if (ExtractDestinations(script, type, vDest, nRequired)) {
            for (const CTxDestination &dest : vDest)
                boost::apply_visitor(*this, dest);
        }
    }

    void operator()(const CKeyID &keyId) {
        if (keystore.HaveKey(keyId))
            vKeys.push_back(keyId);
    }

    void operator()(const CScriptID &scriptId) {
        CScript script;
        if (keystore.GetCScript(scriptId, script))
            Process(script);
    }

    void operator()(const CAssetAuthID &assetAuthId) {
        // P2AH destinations are not backed by keys
    }

    void operator()(const CNoDestination &none) {}
    void operator()(const WitnessV2PQDestination &dest) {}
    void operator()(const WitnessV3PQScriptDestination &dest) {}
};

const CWalletTx* CWallet::GetWalletTx(const uint256& hash) const
{
    LOCK(cs_wallet);
    std::map<uint256, CWalletTx>::const_iterator it = mapWallet.find(hash);
    if (it == mapWallet.end())
        return nullptr;
    return &(it->second);
}

CPubKey CWallet::GenerateNewKey(CWalletDB &walletdb, bool internal)
{
    AssertLockHeld(cs_wallet); // mapKeyMetadata
    bool fCompressed = CanSupportFeature(FEATURE_COMPRPUBKEY); // default to compressed public keys if we want 0.6.0 wallets

    CKey secret;

    // Create new metadata
    int64_t nCreationTime = GetTime();
    CKeyMetadata metadata(nCreationTime);

    // use HD key derivation if HD was enabled during wallet creation
    if (IsHDEnabled()) {
        DeriveNewChildKey(walletdb, metadata, secret, (CanSupportFeature(FEATURE_HD_SPLIT) ? internal : false));
    } else {
        secret.MakeNewKey(fCompressed);
    }

    // Compressed public keys were introduced in version 0.6.0
    if (fCompressed && !SetMinVersion(FEATURE_COMPRPUBKEY, &walletdb))
        throw std::runtime_error(std::string(__func__) + ": writing min version failed");

    CPubKey pubkey = secret.GetPubKey();
    assert(secret.VerifyPubKey(pubkey));

    mapKeyMetadata[pubkey.GetID()] = metadata;
    UpdateTimeFirstKey(nCreationTime);

    if (!AddKeyPubKeyWithDB(walletdb, secret, pubkey)) {
        throw std::runtime_error(std::string(__func__) + ": AddKey failed");
    }
    return pubkey;
}

void CWallet::DeriveNewChildKey(CWalletDB &walletdb, CKeyMetadata& metadata, CKey& secret, bool internal)
{
    AssertLockHeld(cs_wallet);

    // for now we use a fixed keypath scheme of m/0'/0'/k
    CExtKey masterKey;             //hd master key

    CExtKey purposeKey;             //key at m/purpose'
    CExtKey coinTypeKey;            //key at m/purpose'/coin_type'

    CExtKey accountKey;            //key at m/0'
    CExtKey chainChildKey;         //key at m/0'/0' (external) or m/0'/1' (internal)
    CExtKey childKey;              //key at m/0'/0'/<n>'


    uint32_t nAccountIndex = 0; // TODO add HDAccounts management

    // try to get the seed
    if (!hdChain.IsBip44()) {
        CKey seed;                     //seed (256bit)
        if (!GetKey(hdChain.seed_id, seed))
            throw std::runtime_error(std::string(__func__) + ": seed not found");
        masterKey.SetSeed(seed.begin(), seed.size());
    } else {
        SecureVector seed;
        if (!GetBip39Seed(seed))
            throw std::runtime_error(std::string(__func__) + ": invalid BIP39 seed size");
        masterKey.SetSeed(seed.data(), seed.size());
    }

    // Select which chain we are using depending on if this is a change address or not
    uint32_t& nChildIndex = internal ? hdChain.nInternalChainCounter : hdChain.nExternalChainCounter;

    do {

			if(hdChain.IsBip44())
			{
				// Use BIP44 keypath scheme i.e. m / purpose' / coin_type' / account' / change / address_index

				// derive m/purpose'
				masterKey.Derive(purposeKey, 44 | BIP32_HARDENED_KEY_LIMIT);
				// derive m/purpose'/coin_type'
				purposeKey.Derive(coinTypeKey, GetParams().ExtCoinType() | BIP32_HARDENED_KEY_LIMIT);
				// derive m/purpose'/coin_type'/account'
				coinTypeKey.Derive(accountKey, nAccountIndex | BIP32_HARDENED_KEY_LIMIT);
				// derive m/purpose'/coin_type'/account'/change
				accountKey.Derive(chainChildKey, internal ? 1 : 0);
				// derive m/purpose'/coin_type'/account'/change/address_index
				chainChildKey.Derive(childKey, nChildIndex);
			}
			else
			{
				// Use BIP32 keypath scheme i.e. m / account' / change' / address_index'

				// derive m/account'
				masterKey.Derive(accountKey, nAccountIndex | BIP32_HARDENED_KEY_LIMIT);
				// derive m/account'/change
				accountKey.Derive(chainChildKey, BIP32_HARDENED_KEY_LIMIT + (internal ? 1 : 0));
				// derive m/account'/change/address_index
				chainChildKey.Derive(childKey, BIP32_HARDENED_KEY_LIMIT |  nChildIndex);
			}

        // increment childkey index
        nChildIndex++;
    } while (HaveKey(childKey.key.GetPubKey().GetID()));

    secret = childKey.key;

    if(hdChain.IsBip44())
        metadata.hdKeypath = strprintf("m/44'/%d'/%d'/%d/%d", GetParams().ExtCoinType(), nAccountIndex, internal, nChildIndex - 1);
    else
        metadata.hdKeypath = strprintf("m/%d'/%d'/%d'", nAccountIndex, internal, nChildIndex - 1);

    metadata.hd_seed_id = hdChain.seed_id;

    // update the chain model in the database
    if (!walletdb.WriteHDChain(hdChain))
        throw std::runtime_error(std::string(__func__) + ": Writing HD chain model failed");

}

bool CWallet::AddKeyPubKeyWithDB(CWalletDB &walletdb, const CKey& secret, const CPubKey &pubkey)
{
    AssertLockHeld(cs_wallet); // mapKeyMetadata

    // CCryptoKeyStore has no concept of wallet databases, but calls AddCryptedKey
    // which is overridden below.  To avoid flushes, the database handle is
    // tunneled through to it.
    bool needsDB = !pwalletdbEncryption;
    if (needsDB) {
        pwalletdbEncryption = &walletdb;
    }
    if (!CCryptoKeyStore::AddKeyPubKey(secret, pubkey)) {
        if (needsDB) pwalletdbEncryption = nullptr;
        return false;
    }
    if (needsDB) pwalletdbEncryption = nullptr;

    // check if we need to remove from watch-only
    CScript script;
    script = GetScriptForDestination(pubkey.GetID());
    if (HaveWatchOnly(script)) {
        RemoveWatchOnly(script);
    }
    script = GetScriptForRawPubKey(pubkey);
    if (HaveWatchOnly(script)) {
        RemoveWatchOnly(script);
    }

    if (!IsCrypted()) {
        return walletdb.WriteKey(pubkey,
                                                 secret.GetPrivKey(),
                                                 mapKeyMetadata[pubkey.GetID()]);
    }
    return true;
}

bool CWallet::AddKeyPubKey(const CKey& secret, const CPubKey &pubkey)
{
    CWalletDB walletdb(*dbw);
    return CWallet::AddKeyPubKeyWithDB(walletdb, secret, pubkey);
}

bool CWallet::AddPQKeyPubKey(const CPQKey &key, const CPQPubKey &pubkey)
{
    AssertLockHeld(cs_wallet);
    CWalletDB walletdb(*dbw);
    return AddPQKeyPubKeyWithDB(walletdb, key, pubkey);
}

void CWallet::ErasePQKeyFromMemory(const uint256& witnessProgram)
{
    LOCK(cs_KeyStore);
    mapPQKeys.erase(witnessProgram);
    mapPQPubKeys.erase(witnessProgram);
    mapCryptedPQKeys.erase(witnessProgram);
}

bool CWallet::AddPQKeyPubKeyWithDB(CWalletDB& walletdb, const CPQKey& key,
                                   const CPQPubKey& pubkey)
{
    AssertLockHeld(cs_wallet);
    if (!key.IsValid() || !pubkey.IsValid())
        return false;

    const uint256 witnessProgram = pubkey.GetWitnessProgram();
    bool hadPlainKey = false;
    bool hadPubKey = false;
    bool hadCryptedKey = false;
    CPQKey previousPlainKey;
    CPQPubKey previousPubKey;
    std::pair<CPQPubKey, std::vector<unsigned char>> previousCryptedKey;
    {
        LOCK(cs_KeyStore);
        const auto plainIt = mapPQKeys.find(witnessProgram);
        if (plainIt != mapPQKeys.end()) {
            hadPlainKey = true;
            previousPlainKey = plainIt->second;
        }
        const auto pubIt = mapPQPubKeys.find(witnessProgram);
        if (pubIt != mapPQPubKeys.end()) {
            hadPubKey = true;
            previousPubKey = pubIt->second;
        }
        const auto cryptedIt = mapCryptedPQKeys.find(witnessProgram);
        if (cryptedIt != mapCryptedPQKeys.end()) {
            hadCryptedKey = true;
            previousCryptedKey = cryptedIt->second;
        }
    }

    auto restoreMemory = [&]() {
        LOCK(cs_KeyStore);
        if (hadPlainKey)
            mapPQKeys[witnessProgram] = previousPlainKey;
        else
            mapPQKeys.erase(witnessProgram);
        if (hadPubKey)
            mapPQPubKeys[witnessProgram] = previousPubKey;
        else
            mapPQPubKeys.erase(witnessProgram);
        if (hadCryptedKey)
            mapCryptedPQKeys[witnessProgram] = previousCryptedKey;
        else
            mapCryptedPQKeys.erase(witnessProgram);
    };

    const bool needsDB = !pwalletdbEncryption;
    if (needsDB)
        pwalletdbEncryption = &walletdb;

    bool added = false;
    try {
        added = CCryptoKeyStore::AddPQKeyPubKey(key, pubkey);
    } catch (...) {
        if (needsDB)
            pwalletdbEncryption = nullptr;
        restoreMemory();
        throw;
    }
    if (needsDB)
        pwalletdbEncryption = nullptr;
    if (!added) {
        restoreMemory();
        return false;
    }

    // The encrypted keystore path has already persisted an encrypted cpqkey
    // record through AddCryptedPQKey(). Never recreate a plaintext pqkey.
    if (IsCrypted())
        return true;

    try {
        if (walletdb.WritePQKey(witnessProgram, pubkey, key.GetKeyData()))
            return true;
    } catch (...) {
        restoreMemory();
        throw;
    }
    restoreMemory();
    return false;
}

bool CWallet::GenerateNewPQKey(CPQPubKey& pubkeyOut, uint32_t* indexOut)
{
    LOCK(cs_wallet);
    pubkeyOut = CPQPubKey();

    if (!IsHDEnabled() || IsLocked() || !pqHDChain.IsValid()) {
        return false;
    }

    SecureVector walletSeed;
    const uint8_t seedSource = hdChain.IsBip44()
        ? pqderivation::SEED_SOURCE_BIP39
        : pqderivation::SEED_SOURCE_LEGACY_HD;
    if (hdChain.IsBip44()) {
        if (!GetBip39Seed(walletSeed))
            return false;
    } else {
        CKey seed;
        if (!GetKey(hdChain.seed_id, seed) ||
            seed.size() != pqderivation::LEGACY_SEED_BYTES) {
            return false;
        }
        walletSeed.assign(seed.begin(), seed.end());
    }

    const uint32_t coinType = GetParams().ExtCoinType();
    uint256 lineageId;
    if (!pqderivation::GetLineageId(walletSeed.data(), walletSeed.size(),
                                    seedSource, coinType, lineageId)) {
        return false;
    }

    CPQHDChain allocationChain = pqHDChain;
    if (!allocationChain.IsInitialized() ||
        allocationChain.nSeedSource != seedSource ||
        allocationChain.nCoinType != coinType ||
        allocationChain.lineage_id != lineageId) {
        allocationChain.SetLineage(seedSource, coinType, lineageId);
    }
    if (!allocationChain.IsInitialized() ||
        allocationChain.nExternalChainCounter >= pqderivation::HARDENED_LIMIT) {
        return false;
    }

    uint32_t candidateIndex = allocationChain.nExternalChainCounter;
    uint32_t nextCounter = candidateIndex;
    CPQKey candidateKey;
    CPQPubKey candidatePubKey;
    bool found = false;
    while (candidateIndex < pqderivation::HARDENED_LIMIT) {
        SecureVector pqSeed;
        if (!pqderivation::DeriveSeed(walletSeed.data(), walletSeed.size(),
                                      coinType, candidateIndex,
                                      pqSeed)) {
            return false;
        }
        const bool generated = candidateKey.SetSeed(pqSeed.data());
        SecureVector().swap(pqSeed);
        if (!generated)
            return false;

        candidatePubKey = candidateKey.GetPubKey();
        nextCounter = candidateIndex + 1;
        if (!HavePQKey(candidatePubKey.GetWitnessProgram())) {
            found = true;
            break;
        }
        candidateIndex = nextCounter;
    }
    SecureVector().swap(walletSeed);
    if (!found)
        return false;

    // Allocate the result before changing persistent state so a post-commit
    // allocation failure cannot make the caller observe a false failure.
    pubkeyOut = candidatePubKey;

    CPQHDChain updatedChain = allocationChain;
    updatedChain.nExternalChainCounter = nextCounter;
    CWalletDB walletdb(*dbw);
    if (!walletdb.TxnBegin(DB_TXN_SYNC)) {
        pubkeyOut = CPQPubKey();
        return false;
    }

    bool addedToMemory = false;
    bool transactionActive = true;
    auto abortGeneration = [&]() {
        if (transactionActive && !walletdb.TxnAbort())
            LogPrintf("GenerateNewPQKey: failed to abort wallet transaction\n");
        transactionActive = false;
        if (addedToMemory)
            ErasePQKeyFromMemory(candidatePubKey.GetWitnessProgram());
        pubkeyOut = CPQPubKey();
        return false;
    };

    try {
        if (!AddPQKeyPubKeyWithDB(walletdb, candidateKey, candidatePubKey))
            return abortGeneration();
        addedToMemory = true;
        if (!walletdb.WritePQHDChain(updatedChain))
            return abortGeneration();
        if (!walletdb.TxnCommit(DB_TXN_SYNC)) {
            // TxnCommit consumes the transaction handle even on failure.
            transactionActive = false;
            ErasePQKeyFromMemory(candidatePubKey.GetWitnessProgram());
            pubkeyOut = CPQPubKey();
            return false;
        }
        transactionActive = false;
    } catch (...) {
        return abortGeneration();
    }

    pqHDChain = updatedChain;
    if (indexOut)
        *indexOut = candidateIndex;
    return true;
}

bool CWallet::RecoverPQKey(uint32_t index, bool& addedOut)
{
    LOCK(cs_wallet);
    addedOut = false;
    if (index >= pqderivation::HARDENED_LIMIT || !IsHDEnabled() ||
        IsLocked() || !pqHDChain.IsValid()) {
        return false;
    }

    SecureVector walletSeed;
    const uint8_t seedSource = hdChain.IsBip44()
        ? pqderivation::SEED_SOURCE_BIP39
        : pqderivation::SEED_SOURCE_LEGACY_HD;
    if (hdChain.IsBip44()) {
        if (!GetBip39Seed(walletSeed))
            return false;
    } else {
        CKey seed;
        if (!GetKey(hdChain.seed_id, seed) ||
            seed.size() != pqderivation::LEGACY_SEED_BYTES) {
            return false;
        }
        walletSeed.assign(seed.begin(), seed.end());
    }

    const uint32_t coinType = GetParams().ExtCoinType();
    uint256 lineageId;
    if (!pqderivation::GetLineageId(walletSeed.data(), walletSeed.size(),
                                    seedSource, coinType, lineageId)) {
        return false;
    }

    CPQHDChain allocationChain = pqHDChain;
    if (!allocationChain.IsInitialized() ||
        allocationChain.nSeedSource != seedSource ||
        allocationChain.nCoinType != coinType ||
        allocationChain.lineage_id != lineageId) {
        allocationChain.SetLineage(seedSource, coinType, lineageId);
    }
    if (!allocationChain.IsInitialized())
        return false;

    SecureVector pqSeed;
    if (!pqderivation::DeriveSeed(walletSeed.data(), walletSeed.size(),
                                  coinType, index, pqSeed)) {
        return false;
    }
    SecureVector().swap(walletSeed);
    CPQKey candidateKey;
    const bool generated = candidateKey.SetSeed(pqSeed.data());
    SecureVector().swap(pqSeed);
    if (!generated)
        return false;
    const CPQPubKey candidatePubKey = candidateKey.GetPubKey();
    const bool keyExists = HavePQKey(candidatePubKey.GetWitnessProgram());

    CPQHDChain updatedChain = allocationChain;
    updatedChain.nExternalChainCounter = std::max(
        allocationChain.nExternalChainCounter, index + 1);
    const bool chainChanged = !pqHDChain.IsInitialized() ||
        pqHDChain.nSeedSource != updatedChain.nSeedSource ||
        pqHDChain.nCoinType != updatedChain.nCoinType ||
        pqHDChain.lineage_id != updatedChain.lineage_id ||
        pqHDChain.nExternalChainCounter != updatedChain.nExternalChainCounter;
    if (keyExists && !chainChanged)
        return true;

    CWalletDB walletdb(*dbw);
    if (!walletdb.TxnBegin(DB_TXN_SYNC))
        return false;

    bool addedToMemory = false;
    bool transactionActive = true;
    auto abortRecovery = [&]() {
        if (transactionActive && !walletdb.TxnAbort())
            LogPrintf("RecoverPQKey: failed to abort wallet transaction\n");
        transactionActive = false;
        if (addedToMemory)
            ErasePQKeyFromMemory(candidatePubKey.GetWitnessProgram());
        return false;
    };

    try {
        if (!keyExists) {
            if (!AddPQKeyPubKeyWithDB(walletdb, candidateKey, candidatePubKey))
                return abortRecovery();
            addedToMemory = true;
        }
        if (chainChanged && !walletdb.WritePQHDChain(updatedChain))
            return abortRecovery();
        if (!walletdb.TxnCommit(DB_TXN_SYNC)) {
            transactionActive = false;
            if (addedToMemory)
                ErasePQKeyFromMemory(candidatePubKey.GetWitnessProgram());
            return false;
        }
        transactionActive = false;
    } catch (...) {
        return abortRecovery();
    }

    pqHDChain = updatedChain;
    addedOut = !keyExists;
    return true;
}

bool CWallet::AddCryptedKey(const CPubKey &vchPubKey,
                            const std::vector<unsigned char> &vchCryptedSecret)
{
    const CKeyID keyID = vchPubKey.GetID();
    const bool wasCrypted = IsCrypted();
    bool hadPrevious = false;
    std::pair<CPubKey, std::vector<unsigned char>> previous;
    {
        LOCK(cs_KeyStore);
        const auto it = mapCryptedKeys.find(keyID);
        if (it != mapCryptedKeys.end()) {
            hadPrevious = true;
            previous = it->second;
        }
    }

    if (!CCryptoKeyStore::AddCryptedKey(vchPubKey, vchCryptedSecret))
        return false;

    bool persisted = false;
    {
        LOCK(cs_wallet);
        if (pwalletdbEncryption)
            persisted = pwalletdbEncryption->WriteCryptedKey(vchPubKey,
                                                              vchCryptedSecret,
                                                              mapKeyMetadata[keyID]);
        else
            persisted = CWalletDB(*dbw).WriteCryptedKey(vchPubKey,
                                                        vchCryptedSecret,
                                                        mapKeyMetadata[keyID]);
    }

    if (!persisted) {
        {
            LOCK(cs_KeyStore);
            if (hadPrevious)
                mapCryptedKeys[keyID] = std::move(previous);
            else
                mapCryptedKeys.erase(keyID);
        }
        if (!wasCrypted)
            ResetCryptedOnAddFailure();
    }
    return persisted;
}

bool CWallet::AddCryptedPQKey(const CPQPubKey &pqPubKey,
                              const std::vector<unsigned char> &vchCryptedSecret)
{
    const uint256 witnessProgram = pqPubKey.GetWitnessProgram();
    const bool wasCrypted = IsCrypted();
    bool hadPrevious = false;
    std::pair<CPQPubKey, std::vector<unsigned char>> previous;
    {
        LOCK(cs_KeyStore);
        const auto it = mapCryptedPQKeys.find(witnessProgram);
        if (it != mapCryptedPQKeys.end()) {
            hadPrevious = true;
            previous = it->second;
        }
    }

    if (!CCryptoKeyStore::AddCryptedPQKey(pqPubKey, vchCryptedSecret))
        return false;

    bool persisted = false;
    {
        LOCK(cs_wallet);
        if (pwalletdbEncryption)
            persisted = pwalletdbEncryption->WriteCryptedPQKey(witnessProgram, pqPubKey, vchCryptedSecret);
        else
            persisted = CWalletDB(*dbw).WriteCryptedPQKey(witnessProgram, pqPubKey, vchCryptedSecret);
    }

    if (!persisted) {
        {
            LOCK(cs_KeyStore);
            if (hadPrevious)
                mapCryptedPQKeys[witnessProgram] = std::move(previous);
            else
                mapCryptedPQKeys.erase(witnessProgram);
        }
        if (!wasCrypted)
            ResetCryptedOnAddFailure();
    }
    return persisted;
}

bool CWallet::LoadKeyMetadata(const CTxDestination& keyID, const CKeyMetadata &meta)
{
    AssertLockHeld(cs_wallet); // mapKeyMetadata
    UpdateTimeFirstKey(meta.nCreateTime);
    mapKeyMetadata[keyID] = meta;
    return true;
}

bool CWallet::LoadCryptedKey(const CPubKey &vchPubKey, const std::vector<unsigned char> &vchCryptedSecret)
{
    return CCryptoKeyStore::AddCryptedKey(vchPubKey, vchCryptedSecret);
}

bool CWallet::LoadCryptedPQKey(const CPQPubKey &pqPubKey, const std::vector<unsigned char> &vchCryptedSecret)
{
    return CCryptoKeyStore::AddCryptedPQKey(pqPubKey, vchCryptedSecret);
}

bool CWallet::LoadCryptedWords(const uint256& hash, const std::vector<unsigned char> &vchCryptedWords)
{
    return CCryptoKeyStore::AddCryptedWords(hash, vchCryptedWords);
}

bool CWallet::LoadCryptedPassphrase(const std::vector<unsigned char> &vchCryptedPassphrase)
{
    return CCryptoKeyStore::AddCryptedPassphrase(vchCryptedPassphrase);
}

bool CWallet::LoadCryptedVchSeed(const std::vector<unsigned char> &vchCryptedVchSeed)
{
    return CCryptoKeyStore::AddCryptedVchSeed(vchCryptedVchSeed);
}

bool CWallet::LoadWords(const uint256& hash, const std::vector<unsigned char> &vchWords)
{
    return CCryptoKeyStore::AddWords(hash, vchWords);
}

bool CWallet::LoadWords(const uint256& hash, SecureVector vchWords)
{
    return CCryptoKeyStore::AddWords(hash, std::move(vchWords));
}

bool CWallet::LoadPassphrase(const std::vector<unsigned char> &vchPassphrase)
{
    return CCryptoKeyStore::AddPassphrase(vchPassphrase);
}

bool CWallet::LoadPassphrase(SecureVector vchPassphrase)
{
    return CCryptoKeyStore::AddPassphrase(std::move(vchPassphrase));
}

bool CWallet::LoadVchSeed(const std::vector<unsigned char> &vchSeed)
{
    return CCryptoKeyStore::AddVchSeed(vchSeed);
}

bool CWallet::LoadVchSeed(SecureVector vchSeed)
{
    return CCryptoKeyStore::AddVchSeed(std::move(vchSeed));
}

void CWallet::GetBip39Data(uint256& hash, std::vector<unsigned char> &vchWords, std::vector<unsigned char> &vchPassphrase, std::vector<unsigned char>& vchSeed)
{
    CCryptoKeyStore::GetBip39Data(hash, vchWords, vchPassphrase, vchSeed);
}

/**
 * Update wallet first key creation time. This should be called whenever keys
 * are added to the wallet, with the oldest key creation time.
 */
void CWallet::UpdateTimeFirstKey(int64_t nCreateTime)
{
    AssertLockHeld(cs_wallet);
    if (nCreateTime <= 1) {
        // Cannot determine birthday information, so set the wallet birthday to
        // the beginning of time.
        nTimeFirstKey = 1;
    } else if (!nTimeFirstKey || nCreateTime < nTimeFirstKey) {
        nTimeFirstKey = nCreateTime;
    }
}

bool CWallet::AddCScript(const CScript& redeemScript)
{
    if (!CCryptoKeyStore::AddCScript(redeemScript))
        return false;
    return CWalletDB(*dbw).WriteCScript(Hash160(redeemScript), redeemScript);
}

bool CWallet::LoadCScript(const CScript& redeemScript)
{
    /* A sanity check was added in pull #3843 to avoid adding redeemScripts
     * that never can be redeemed. However, old wallets may still contain
     * these. Do not add them to the wallet and warn. */
    if (redeemScript.size() > MAX_SCRIPT_ELEMENT_SIZE)
    {
        std::string strAddr = EncodeDestination(CScriptID(redeemScript));
        LogPrintf("%s: Warning: This wallet contains a redeemScript of size %i which exceeds maximum size %i thus can never be redeemed. Do not use address %s.\n",
            __func__, redeemScript.size(), MAX_SCRIPT_ELEMENT_SIZE, strAddr);
        return true;
    }

    return CCryptoKeyStore::AddCScript(redeemScript);
}

bool CWallet::AddAssetAuthPreimage(const std::vector<unsigned char>& vchPreimage)
{
    uint256 hash;
    CSHA256().Write(vchPreimage.data(), vchPreimage.size()).Finalize(hash.begin());
    // Adding a known preimage again changes nothing: it hashes to the same record.
    std::vector<unsigned char> vchStored;
    if (GetAssetAuthPreimage(hash, vchStored))
        return true;
    if (!CCryptoKeyStore::AddAssetAuthPreimage(vchPreimage))
        return false;
    return CWalletDB(*dbw).WriteAssetAuthPreimage(hash, vchPreimage);
}

bool CWallet::AddWitnessV3Script(const CScript& witnessScript)
{
    uint256 hash;
    CSHA256().Write(witnessScript.data(), witnessScript.size()).Finalize(hash.begin());
    // Adding a known script again changes nothing: it hashes to the same record.
    if (HaveWitnessV3Script(hash))
        return true;
    if (!CCryptoKeyStore::AddWitnessV3Script(witnessScript))
        return false;
    return CWalletDB(*dbw).WriteWitnessV3Script(hash, witnessScript);
}

bool CWallet::DummySignPQScript(const CScript& scriptPubKey, int witnessVersion, const std::vector<unsigned char>& witnessProgram,
                                CMutableTransaction& txNew, int nIn) const
{
    if (witnessVersion != 3 || witnessProgram.size() != 32)
        return false;
    CScript witnessScript;
    int nRequired = 0;
    bool fSingle = false;
    std::vector<std::vector<unsigned char>> keys;
    if (!GetWitnessV3Script(uint256(witnessProgram), witnessScript) ||
        !ParsePQScriptTemplate(witnessScript, nRequired, keys, fSingle))
        return false;
    SignatureData dummy;
    if (!fSingle)
        dummy.scriptWitness.stack.push_back(std::vector<unsigned char>());
    for (int i = 0; i < nRequired; ++i)
        dummy.scriptWitness.stack.push_back(std::vector<unsigned char>(mldsa::SIGNATURE_BYTES + 1, 0));
    dummy.scriptWitness.stack.push_back(std::vector<unsigned char>(witnessScript.begin(), witnessScript.end()));
    UpdateTransaction(txNew, nIn, dummy);
    return true;
}

bool CWallet::LoadWitnessV3Script(const CScript& witnessScript)
{
    return CCryptoKeyStore::AddWitnessV3Script(witnessScript);
}

bool CWallet::LoadAssetAuthPreimage(const std::vector<unsigned char>& vchPreimage)
{
    if (vchPreimage.size() > MAX_SCRIPT_ELEMENT_SIZE)
    {
        LogPrintf("%s: Warning: This wallet contains a P2AH preimage of size %i which exceeds maximum size %i and can never be used.\n",
            __func__, vchPreimage.size(), MAX_SCRIPT_ELEMENT_SIZE);
        return true;
    }

    return CCryptoKeyStore::AddAssetAuthPreimage(vchPreimage);
}

bool CWallet::AddWatchOnly(const CScript& dest)
{
    if (!CCryptoKeyStore::AddWatchOnly(dest))
        return false;
    const CKeyMetadata& meta = mapKeyMetadata[CScriptID(dest)];
    UpdateTimeFirstKey(meta.nCreateTime);
    NotifyWatchonlyChanged(true);
    return CWalletDB(*dbw).WriteWatchOnly(dest, meta);
}

bool CWallet::AddWatchOnly(const CScript& dest, int64_t nCreateTime)
{
    mapKeyMetadata[CScriptID(dest)].nCreateTime = nCreateTime;
    return AddWatchOnly(dest);
}

bool CWallet::RemoveWatchOnly(const CScript &dest)
{
    AssertLockHeld(cs_wallet);
    if (!CCryptoKeyStore::RemoveWatchOnly(dest))
        return false;
    if (!HaveWatchOnly())
        NotifyWatchonlyChanged(false);
    if (!CWalletDB(*dbw).EraseWatchOnly(dest))
        return false;

    return true;
}

bool CWallet::LoadWatchOnly(const CScript &dest)
{
    return CCryptoKeyStore::AddWatchOnly(dest);
}

bool CWallet::Unlock(const SecureString& strWalletPassphrase)
{
    CCrypter crypter;
    CKeyingMaterial _vMasterKey;

    {
        LOCK(cs_wallet);
        if (fEncryptionRewritePending)
            return false;
        for (const MasterKeyMap::value_type& pMasterKey : mapMasterKeys)
        {
            if(!crypter.SetKeyFromPassphrase(strWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                return false;
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, _vMasterKey))
                continue; // try another master key
            if (CCryptoKeyStore::Unlock(_vMasterKey)) {
                if (!MigrateLegacyBip39SeedId(*this)) {
                    Lock();
                    return false;
                }
                return true;
            }
        }
    }
    return false;
}

bool CWallet::IsEncryptionRewritePending() const
{
    LOCK(cs_wallet);
    return fEncryptionRewritePending;
}

void CWallet::SetEncryptionRewritePending(bool pending)
{
    AssertLockHeld(cs_wallet);
    fEncryptionRewritePending = pending;
}

bool CWallet::Lock()
{
    {
        LOCK(cs_wallet);
        if (!LockKeyStore())
            return false;

        // Remove the redundant HD-chain copies before publishing the locked
        // state. Derivation follows the same cs_wallet -> cs_KeyStore order.
        hdChain.ClearSensitiveData();
    }

    NotifyStatusChanged(this);
    return true;
}

bool CWallet::ChangeWalletPassphrase(const SecureString& strOldWalletPassphrase, const SecureString& strNewWalletPassphrase)
{
    bool fWasLocked = IsLocked();

    {
        LOCK(cs_wallet);
        if (fEncryptionRewritePending)
            return false;
        Lock();

        CCrypter crypter;
        CKeyingMaterial _vMasterKey;
        for (MasterKeyMap::value_type& pMasterKey : mapMasterKeys)
        {
            if(!crypter.SetKeyFromPassphrase(strOldWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                return false;
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, _vMasterKey))
                return false;
            if (CCryptoKeyStore::Unlock(_vMasterKey))
            {
                int64_t nStartTime = GetTimeMillis();
                crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod);
                pMasterKey.second.nDeriveIterations = static_cast<unsigned int>(pMasterKey.second.nDeriveIterations * (100 / ((double)(GetTimeMillis() - nStartTime))));

                nStartTime = GetTimeMillis();
                crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod);
                pMasterKey.second.nDeriveIterations = (pMasterKey.second.nDeriveIterations + static_cast<unsigned int>(pMasterKey.second.nDeriveIterations * 100 / ((double)(GetTimeMillis() - nStartTime)))) / 2;

                if (pMasterKey.second.nDeriveIterations < 25000)
                    pMasterKey.second.nDeriveIterations = 25000;

                LogPrintf("Wallet passphrase changed to an nDeriveIterations of %i\n", pMasterKey.second.nDeriveIterations);

                if (!crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                    return false;
                if (!crypter.Encrypt(_vMasterKey, pMasterKey.second.vchCryptedKey))
                    return false;
                CWalletDB(*dbw).WriteMasterKey(pMasterKey.first, pMasterKey.second);
                if (fWasLocked)
                    Lock();
                return true;
            }
        }
    }

    return false;
}

void CWallet::SetBestChain(const CBlockLocator& loc)
{
    CWalletDB walletdb(*dbw);
    walletdb.WriteBestBlock(loc);
}

bool CWallet::SetMinVersion(enum WalletFeature nVersion, CWalletDB* pwalletdbIn, bool fExplicit)
{
    LOCK(cs_wallet); // nWalletVersion
    if (nWalletVersion >= nVersion)
        return true;

    // when doing an explicit upgrade, if we pass the max version permitted, upgrade all the way
    if (fExplicit && nVersion > nWalletMaxVersion)
            nVersion = FEATURE_LATEST;

    // Persist first. A failed database write must not make a later retry skip
    // the min-version record because only the in-memory version was advanced.
    {
        CWalletDB* pwalletdb = pwalletdbIn ? pwalletdbIn : new CWalletDB(*dbw);
        const bool fWriteSuccess = nVersion <= 40000 || pwalletdb->WriteMinVersion(nVersion);
        if (!pwalletdbIn)
            delete pwalletdb;
        if (!fWriteSuccess)
            return false;
    }

    nWalletVersion = nVersion;
    if (nVersion > nWalletMaxVersion)
        nWalletMaxVersion = nVersion;
    return true;
}

bool CWallet::SetMaxVersion(int nVersion)
{
    LOCK(cs_wallet); // nWalletVersion, nWalletMaxVersion
    // cannot downgrade below current version
    if (nWalletVersion > nVersion)
        return false;

    nWalletMaxVersion = nVersion;

    return true;
}

std::set<uint256> CWallet::GetConflicts(const uint256& txid) const
{
    std::set<uint256> result;
    AssertLockHeld(cs_wallet);

    std::map<uint256, CWalletTx>::const_iterator it = mapWallet.find(txid);
    if (it == mapWallet.end())
        return result;
    const CWalletTx& wtx = it->second;

    std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range;

    for (const CTxIn& txin : wtx.tx->vin)
    {
        if (mapTxSpends.count(txin.prevout) <= 1)
            continue;  // No conflict if zero or one spends
        range = mapTxSpends.equal_range(txin.prevout);
        for (TxSpends::const_iterator _it = range.first; _it != range.second; ++_it)
            result.insert(_it->second);
    }
    return result;
}

bool CWallet::HasWalletSpend(const uint256& txid) const
{
    AssertLockHeld(cs_wallet);
    auto iter = mapTxSpends.lower_bound(COutPoint(txid, 0));
    return (iter != mapTxSpends.end() && iter->first.hash == txid);
}

void CWallet::Flush(bool shutdown)
{
    dbw->Flush(shutdown);
}

void CWallet::SyncMetaData(std::pair<TxSpends::iterator, TxSpends::iterator> range)
{
    // We want all the wallet transactions in range to have the same metadata as
    // the oldest (smallest nOrderPos).
    // So: find smallest nOrderPos:

    int nMinOrderPos = std::numeric_limits<int>::max();
    const CWalletTx* copyFrom = nullptr;
    for (TxSpends::iterator it = range.first; it != range.second; ++it)
    {
        const uint256& hash = it->second;
        int n = mapWallet[hash].nOrderPos;
        if (n < nMinOrderPos)
        {
            nMinOrderPos = n;
            copyFrom = &mapWallet[hash];
        }
    }
    // Now copy data from copyFrom to rest:
    for (TxSpends::iterator it = range.first; it != range.second; ++it)
    {
        const uint256& hash = it->second;
        CWalletTx* copyTo = &mapWallet[hash];
        if (copyFrom == copyTo) continue;
        assert(copyFrom && "Oldest wallet transaction in range assumed to have been found.");
        if (!copyFrom->IsEquivalentTo(*copyTo)) continue;
        copyTo->mapValue = copyFrom->mapValue;
        copyTo->vOrderForm = copyFrom->vOrderForm;
        // fTimeReceivedIsTxTime not copied on purpose
        // nTimeReceived not copied on purpose
        copyTo->nTimeSmart = copyFrom->nTimeSmart;
        copyTo->fFromMe = copyFrom->fFromMe;
        copyTo->strFromAccount = copyFrom->strFromAccount;
        // nOrderPos not copied on purpose
        // cached members not copied on purpose
    }
}

/**
 * Outpoint is spent if any non-conflicted transaction
 * spends it:
 */
bool CWallet::IsSpent(const uint256& hash, unsigned int n) const
{
    const COutPoint outpoint(hash, n);
    std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range;
    range = mapTxSpends.equal_range(outpoint);

    for (TxSpends::const_iterator it = range.first; it != range.second; ++it)
    {
        const uint256& wtxid = it->second;
        std::map<uint256, CWalletTx>::const_iterator mit = mapWallet.find(wtxid);
        if (mit != mapWallet.end()) {
            int depth = mit->second.GetDepthInMainChain();
            if (depth > 0  || (depth == 0 && !mit->second.isAbandoned()))
                return true; // Spent
        }
    }
    return false;
}

void CWallet::AddToSpends(const COutPoint& outpoint, const uint256& wtxid)
{
    mapTxSpends.insert(std::make_pair(outpoint, wtxid));

    std::pair<TxSpends::iterator, TxSpends::iterator> range;
    range = mapTxSpends.equal_range(outpoint);
    SyncMetaData(range);
}


void CWallet::AddToSpends(const uint256& wtxid)
{
    auto it = mapWallet.find(wtxid);
    assert(it != mapWallet.end());
    CWalletTx& thisTx = it->second;
    if (thisTx.IsCoinBase()) // Coinbases don't spend anything!
        return;

    for (const CTxIn& txin : thisTx.tx->vin)
        AddToSpends(txin.prevout, wtxid);
}

bool CWallet::CompleteEncryptionRewrite()
{
    AssertLockHeld(cs_wallet);
    if (!fEncryptionRewritePending)
        return false;

    if (!dbw->Rewrite())
        return false;

    int previousMinVersion = 0;
    {
        CWalletDB walletdb(*dbw);
        bool markerPending = false;
        if (!walletdb.ReadEncryptionRewritePending(markerPending, previousMinVersion) ||
            !markerPending)
            return false;
        if (!walletdb.TxnBegin(DB_TXN_SYNC))
            return false;
        if (!walletdb.WriteMinVersion(previousMinVersion) ||
            !walletdb.EraseEncryptionRewritePending()) {
            walletdb.TxnAbort();
            return false;
        }
        if (!walletdb.TxnCommit(DB_TXN_SYNC))
            return false;
    }

    {
        CWalletDB walletdb(*dbw, "r");
        bool markerPending = true;
        int ignoredPreviousMinVersion = 0;
        if (!walletdb.ReadEncryptionRewritePending(
                markerPending, ignoredPreviousMinVersion) || markerPending)
            return false;
    }
    {
        CDB rawdb(*dbw, "r");
        int storedMinVersion = 0;
        if (!rawdb.Read(std::string("minversion"), storedMinVersion) ||
            storedMinVersion != previousMinVersion)
            return false;
    }

    fEncryptionRewritePending = false;
    return true;
}

bool CWallet::EncryptWallet(const SecureString& strWalletPassphrase)
{
    if (IsCrypted())
        return false;

    // Encryption must end with a rewrite, which refuses a Berkeley DB that
    // leaves page slack uncleared (FINDING-168). Find that out now, before
    // any key state changes, so the wallet stays unencrypted and usable.
    if (!dbw->ClearsFullPages()) {
        LogPrintf("EncryptWallet: refusing; this Berkeley DB build does not clear new pages in full\n");
        return false;
    }

    CKeyingMaterial _vMasterKey;

    _vMasterKey.resize(WALLET_CRYPTO_KEY_SIZE);
    GetStrongRandBytes(&_vMasterKey[0], WALLET_CRYPTO_KEY_SIZE);

    CMasterKey kMasterKey;

    kMasterKey.vchSalt.resize(WALLET_CRYPTO_SALT_SIZE);
    GetStrongRandBytes(&kMasterKey.vchSalt[0], WALLET_CRYPTO_SALT_SIZE);

    CCrypter crypter;
    int64_t nStartTime = GetTimeMillis();
    crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, 25000, kMasterKey.nDerivationMethod);
    kMasterKey.nDeriveIterations = static_cast<unsigned int>(2500000 / ((double)(GetTimeMillis() - nStartTime)));

    nStartTime = GetTimeMillis();
    crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod);
    kMasterKey.nDeriveIterations = (kMasterKey.nDeriveIterations + static_cast<unsigned int>(kMasterKey.nDeriveIterations * 100 / ((double)(GetTimeMillis() - nStartTime)))) / 2;

    if (kMasterKey.nDeriveIterations < 25000)
        kMasterKey.nDeriveIterations = 25000;

    LogPrintf("Encrypting Wallet with an nDeriveIterations of %i\n", kMasterKey.nDeriveIterations);

    if (!crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod))
        return false;
    if (!crypter.Encrypt(_vMasterKey, kMasterKey.vchCryptedKey))
        return false;

    {
        LOCK(cs_wallet);
        const unsigned int previousMasterKeyMaxID = nMasterKeyMaxID;
        const int previousWalletVersion = nWalletVersion;
        const int previousWalletMaxVersion = nWalletMaxVersion;
        const unsigned int masterKeyID = ++nMasterKeyMaxID;
        mapMasterKeys[masterKeyID] = kMasterKey;

        auto abortEncryptionSetup = [&](bool transactionActive) {
            if (pwalletdbEncryption) {
                if (transactionActive)
                    pwalletdbEncryption->TxnAbort();
                delete pwalletdbEncryption;
                pwalletdbEncryption = nullptr;
            }
            mapMasterKeys.erase(masterKeyID);
            nMasterKeyMaxID = previousMasterKeyMaxID;
            nWalletVersion = previousWalletVersion;
            nWalletMaxVersion = previousWalletMaxVersion;
            return false;
        };

        // EncryptKeys cannot be rolled back after it has successfully
        // replaced the live plaintext maps. From that point on, close the
        // database transaction exactly once, retain the encrypted in-memory
        // state as an unambiguous signal to callers, and require a restart.
        auto failEncryptionAfterKeyMutation = [&](bool transactionActive) {
            if (pwalletdbEncryption) {
                if (transactionActive && !pwalletdbEncryption->TxnAbort()) {
                    LogPrintf("EncryptWallet: failed to abort wallet database transaction\n");
                }
                delete pwalletdbEncryption;
                pwalletdbEncryption = nullptr;
            }
            if (!Lock())
                LogPrintf("EncryptWallet: failed to lock quarantined wallet\n");
            return false;
        };

        bool transactionActive = false;
        bool keysMutated = false;
        try {
            assert(!pwalletdbEncryption);
            pwalletdbEncryption = new CWalletDB(*dbw);
            if (!pwalletdbEncryption->TxnBegin(DB_TXN_SYNC)) {
                return abortEncryptionSetup(false);
            }
            transactionActive = true;
            if (!pwalletdbEncryption->WriteMasterKey(masterKeyID, kMasterKey)) {
                return abortEncryptionSetup(true);
            }

            // Encryption was introduced in version 0.4.0. Persist the version
            // before mutating the in-memory keystore so a write failure can abort
            // cleanly.
            if (!SetMinVersion(FEATURE_WALLETCRYPT, pwalletdbEncryption, true)) {
                return abortEncryptionSetup(true);
            }

            if (!EncryptKeys(_vMasterKey))
            {
                // EncryptKeys is failure-atomic in memory. Abort the database
                // transaction and restore the setup metadata for a clean retry.
                return abortEncryptionSetup(true);
            }
            keysMutated = true;
            fEncryptionRewritePending = true;

            if(hdChain.IsBip44()) {
                if (!pwalletdbEncryption->EraseBip39Words(false) ||
                    !pwalletdbEncryption->EraseBip39Passphrase(false) ||
                    !pwalletdbEncryption->EraseBip39VchSeed(false)) {
                    return failEncryptionAfterKeyMutation(true);
                }

                if (!EncryptBip39(_vMasterKey))
                {
                    return failEncryptionAfterKeyMutation(true);
                }

                if (!pwalletdbEncryption->WriteBip39Words(nWordHash, vchCryptedBip39Words, true)) {
                    return failEncryptionAfterKeyMutation(true);
                }

                if (!vchCryptedBip39Passphrase.empty()) {
                    if (!pwalletdbEncryption->WriteBip39Passphrase(vchCryptedBip39Passphrase, true)) {
                        return failEncryptionAfterKeyMutation(true);
                    }
                }

                if (!vchCryptedBip39VchSeed.empty()) {
                    if (!pwalletdbEncryption->WriteBip39VchSeed(vchCryptedBip39VchSeed, true)) {
                        return failEncryptionAfterKeyMutation(true);
                    }
                }
            }

            const int previousMinVersion = nWalletVersion;
            if (!pwalletdbEncryption->WriteEncryptionRewritePending(previousMinVersion) ||
                !pwalletdbEncryption->WriteMinVersion(
                    WALLET_ENCRYPTION_REWRITE_MIN_VERSION)) {
                return failEncryptionAfterKeyMutation(true);
            }

            const bool transactionCommitted =
                pwalletdbEncryption->TxnCommit(DB_TXN_SYNC);
            // TxnCommit consumes the transaction handle even on failure.
            transactionActive = false;
            if (!transactionCommitted) {
                return failEncryptionAfterKeyMutation(false);
            }

            delete pwalletdbEncryption;
            pwalletdbEncryption = nullptr;

            if (!Lock() || !CCryptoKeyStore::Unlock(_vMasterKey))
                return failEncryptionAfterKeyMutation(false);

            // if we are using HD, replace the HD seed with a new one
            if (IsHDEnabled() && !hdChain.IsBip44()) {
                if (!SetHDSeed(GenerateNewSeed())) {
                    return failEncryptionAfterKeyMutation(false);
                }
            }

            if (!hdChain.IsBip44() && !NewKeyPoolInternal(true))
                return failEncryptionAfterKeyMutation(false);

            if (!Lock())
                return failEncryptionAfterKeyMutation(false);

            // Need to completely rewrite the wallet file; if we don't, bdb might keep
            // bits of the unencrypted private key in slack space in the database file.
            if (!CompleteEncryptionRewrite())
                return false;
        } catch (const std::exception& e) {
            LogPrintf("EncryptWallet: exception while encrypting wallet: %s\n", e.what());
            return keysMutated
                ? failEncryptionAfterKeyMutation(transactionActive)
                : abortEncryptionSetup(transactionActive);
        } catch (...) {
            LogPrintf("EncryptWallet: unknown exception while encrypting wallet\n");
            return keysMutated
                ? failEncryptionAfterKeyMutation(transactionActive)
                : abortEncryptionSetup(transactionActive);
        }
    }
    NotifyStatusChanged(this);

    return true;
}

DBErrors CWallet::ReorderTransactions()
{
    LOCK(cs_wallet);
    CWalletDB walletdb(*dbw);

    // Old wallets didn't have any defined order for transactions
    // Probably a bad idea to change the output of this

    // First: get all CWalletTx and CAccountingEntry into a sorted-by-time multimap.
    typedef std::pair<CWalletTx*, CAccountingEntry*> TxPair;
    typedef std::multimap<int64_t, TxPair > TxItems;
    TxItems txByTime;

    for (std::map<uint256, CWalletTx>::iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
    {
        CWalletTx* wtx = &((*it).second);
        txByTime.insert(std::make_pair(wtx->nTimeReceived, TxPair(wtx, nullptr)));
    }
    std::list<CAccountingEntry> acentries;
    walletdb.ListAccountCreditDebit("", acentries);
    for (CAccountingEntry& entry : acentries)
    {
        txByTime.insert(std::make_pair(entry.nTime, TxPair(nullptr, &entry)));
    }

    nOrderPosNext = 0;
    std::vector<int64_t> nOrderPosOffsets;
    for (TxItems::iterator it = txByTime.begin(); it != txByTime.end(); ++it)
    {
        CWalletTx *const pwtx = (*it).second.first;
        CAccountingEntry *const pacentry = (*it).second.second;
        int64_t& nOrderPos = (pwtx != nullptr) ? pwtx->nOrderPos : pacentry->nOrderPos;

        if (nOrderPos == -1)
        {
            nOrderPos = nOrderPosNext++;
            nOrderPosOffsets.push_back(nOrderPos);

            if (pwtx)
            {
                if (!walletdb.WriteTx(*pwtx))
                    return DB_LOAD_FAIL;
            }
            else
                if (!walletdb.WriteAccountingEntry(pacentry->nEntryNo, *pacentry))
                    return DB_LOAD_FAIL;
        }
        else
        {
            int64_t nOrderPosOff = 0;
            for (const int64_t& nOffsetStart : nOrderPosOffsets)
            {
                if (nOrderPos >= nOffsetStart)
                    ++nOrderPosOff;
            }
            nOrderPos += nOrderPosOff;
            nOrderPosNext = std::max(nOrderPosNext, nOrderPos + 1);

            if (!nOrderPosOff)
                continue;

            // Since we're changing the order, write it back
            if (pwtx)
            {
                if (!walletdb.WriteTx(*pwtx))
                    return DB_LOAD_FAIL;
            }
            else
                if (!walletdb.WriteAccountingEntry(pacentry->nEntryNo, *pacentry))
                    return DB_LOAD_FAIL;
        }
    }
    walletdb.WriteOrderPosNext(nOrderPosNext);

    return DB_LOAD_OK;
}

int64_t CWallet::IncOrderPosNext(CWalletDB *pwalletdb)
{
    AssertLockHeld(cs_wallet); // nOrderPosNext
    int64_t nRet = nOrderPosNext++;
    if (pwalletdb) {
        pwalletdb->WriteOrderPosNext(nOrderPosNext);
    } else {
        CWalletDB(*dbw).WriteOrderPosNext(nOrderPosNext);
    }
    return nRet;
}

bool CWallet::AccountMove(std::string strFrom, std::string strTo, CAmount nAmount, std::string strComment)
{
    CWalletDB walletdb(*dbw);
    if (!walletdb.TxnBegin())
        return false;

    int64_t nNow = GetAdjustedTime();

    // Debit
    CAccountingEntry debit;
    debit.nOrderPos = IncOrderPosNext(&walletdb);
    debit.strAccount = strFrom;
    debit.nCreditDebit = -nAmount;
    debit.nTime = nNow;
    debit.strOtherAccount = strTo;
    debit.strComment = strComment;
    AddAccountingEntry(debit, &walletdb);

    // Credit
    CAccountingEntry credit;
    credit.nOrderPos = IncOrderPosNext(&walletdb);
    credit.strAccount = strTo;
    credit.nCreditDebit = nAmount;
    credit.nTime = nNow;
    credit.strOtherAccount = strFrom;
    credit.strComment = strComment;
    AddAccountingEntry(credit, &walletdb);

    if (!walletdb.TxnCommit())
        return false;

    return true;
}

bool CWallet::GetAccountPubkey(CPubKey &pubKey, std::string strAccount, bool bForceNew)
{
    CWalletDB walletdb(*dbw);

    CAccount account;
    walletdb.ReadAccount(strAccount, account);

    if (!bForceNew) {
        if (!account.vchPubKey.IsValid()) {
            for (const auto& item : mapAddressBook) {
                if (item.second.name != strAccount || item.second.purpose != "receive")
                    continue;

                // Only reuse a key this wallet can sign for. GetPubKey also
                // answers for watch-only keys (importpubkey/importmulti add
                // "receive" entries), and handing those out as the account
                // address would send payments to someone else's key.
                const CKeyID* keyID = boost::get<CKeyID>(&item.first);
                if (keyID && HaveKey(*keyID) && GetPubKey(*keyID, account.vchPubKey))
                    break;
            }

            if (!account.vchPubKey.IsValid())
                bForceNew = true;
            else
                walletdb.WriteAccount(strAccount, account);
        }

        if (!bForceNew) {
            // Check if the current key has been used
            CScript scriptPubKey = GetScriptForDestination(account.vchPubKey.GetID());
            for (std::map<uint256, CWalletTx>::iterator it = mapWallet.begin();
                 it != mapWallet.end() && account.vchPubKey.IsValid();
                 ++it)
                for (const CTxOut& txout : (*it).second.tx->vout)
                    if (txout.scriptPubKey == scriptPubKey) {
                        bForceNew = true;
                        break;
                    }
        }
    }

    // Generate a new key
    if (bForceNew) {
        if (!GetKeyFromPool(account.vchPubKey, false))
            return false;

        SetAddressBook(account.vchPubKey.GetID(), strAccount, "receive");
        walletdb.WriteAccount(strAccount, account);
    }

    pubKey = account.vchPubKey;

    return true;
}

void CWallet::MarkDirty()
{
    {
        LOCK(cs_wallet);
        for (std::pair<const uint256, CWalletTx>& item : mapWallet)
            item.second.MarkDirty();
    }
}

bool CWallet::MarkReplaced(const uint256& originalHash, const uint256& newHash)
{
    LOCK(cs_wallet);

    auto mi = mapWallet.find(originalHash);

    // There is a bug if MarkReplaced is not called on an existing wallet transaction.
    assert(mi != mapWallet.end());

    CWalletTx& wtx = (*mi).second;

    // Ensure for now that we're not overwriting data
    assert(wtx.mapValue.count("replaced_by_txid") == 0);

    wtx.mapValue["replaced_by_txid"] = newHash.ToString();

    CWalletDB walletdb(*dbw, "r+");

    bool success = true;
    if (!walletdb.WriteTx(wtx)) {
        LogPrintf("%s: Updating walletdb tx %s failed", __func__, wtx.GetHash().ToString());
        success = false;
    }

    NotifyTransactionChanged(this, originalHash, CT_UPDATED);

    return success;
}

bool CWallet::AddToWallet(const CWalletTx& wtxIn, bool fFlushOnClose)
{
    LOCK(cs_wallet);

    CWalletDB walletdb(*dbw, "r+", fFlushOnClose);

    uint256 hash = wtxIn.GetHash();

    // Inserts only if not already there, returns tx inserted or tx found
    std::pair<std::map<uint256, CWalletTx>::iterator, bool> ret = mapWallet.insert(std::make_pair(hash, wtxIn));
    CWalletTx& wtx = (*ret.first).second;
    wtx.BindWallet(this);
    bool fInsertedNew = ret.second;
    if (fInsertedNew)
    {
        wtx.nTimeReceived = GetAdjustedTime();
        wtx.nOrderPos = IncOrderPosNext(&walletdb);
        wtxOrdered.insert(std::make_pair(wtx.nOrderPos, TxPair(&wtx, nullptr)));
        wtx.nTimeSmart = ComputeTimeSmart(wtx);
        AddToSpends(hash);
    }

    bool fUpdated = false;
    if (!fInsertedNew)
    {
        // Merge
        if (!wtxIn.hashUnset() && wtxIn.hashBlock != wtx.hashBlock)
        {
            wtx.hashBlock = wtxIn.hashBlock;
            fUpdated = true;
        }
        // If no longer abandoned, update
        if (wtxIn.hashBlock.IsNull() && wtx.isAbandoned())
        {
            wtx.hashBlock = wtxIn.hashBlock;
            fUpdated = true;
        }
        if (wtxIn.nIndex != -1 && (wtxIn.nIndex != wtx.nIndex))
        {
            wtx.nIndex = wtxIn.nIndex;
            fUpdated = true;
        }
        if (wtxIn.fFromMe && wtxIn.fFromMe != wtx.fFromMe)
        {
            wtx.fFromMe = wtxIn.fFromMe;
            fUpdated = true;
        }
        // If we have a witness-stripped version of this transaction, and we
        // see a new version with a witness, then we must be upgrading a pre-segwit
        // wallet.  Store the new version of the transaction with the witness,
        // as the stripped-version must be invalid.
        // TODO: Store all versions of the transaction, instead of just one.
        if (wtxIn.tx->HasWitness() && !wtx.tx->HasWitness()) {
            wtx.SetTx(wtxIn.tx);
            fUpdated = true;
        }
    }

    //// debug print
    LogPrintf("AddToWallet %s  %s%s\n", wtxIn.GetHash().ToString(), (fInsertedNew ? "new" : ""), (fUpdated ? "update" : ""));

    // Write to disk
    if (fInsertedNew || fUpdated)
        if (!walletdb.WriteTx(wtx))
            return false;

    // Break debit/credit balance caches:
    wtx.MarkDirty();

    // Notify UI of new or updated transaction
    NotifyTransactionChanged(this, hash, fInsertedNew ? CT_NEW : CT_UPDATED);

    // notify an external script when a wallet transaction comes in or is updated
    std::string strCmd = gArgs.GetArg("-walletnotify", "");

    if (!strCmd.empty())
    {
        boost::replace_all(strCmd, "%s", wtxIn.GetHash().GetHex());
        boost::thread t(runCommand, strCmd); // thread runs free
    }

    return true;
}

bool CWallet::LoadToWallet(const CWalletTx& wtxIn)
{
    uint256 hash = wtxIn.GetHash();

    mapWallet[hash] = wtxIn;
    CWalletTx& wtx = mapWallet[hash];
    wtx.BindWallet(this);
    wtxOrdered.insert(std::make_pair(wtx.nOrderPos, TxPair(&wtx, nullptr)));
    AddToSpends(hash);
    for (const CTxIn& txin : wtx.tx->vin) {
        auto it = mapWallet.find(txin.prevout.hash);
        if (it != mapWallet.end()) {
            CWalletTx& prevtx = it->second;
            if (prevtx.nIndex == -1 && !prevtx.hashUnset()) {
                MarkConflicted(prevtx.hashBlock, wtx.GetHash());
            }
        }
    }

    return true;
}

/**
 * Add a transaction to the wallet, or update it.  pIndex and posInBlock should
 * be set when the transaction was known to be included in a block.  When
 * pIndex == nullptr, then wallet state is not updated in AddToWallet, but
 * notifications happen and cached balances are marked dirty.
 *
 * If fUpdate is true, existing transactions will be updated.
 * TODO: One exception to this is that the abandoned state is cleared under the
 * assumption that any further notification of a transaction that was considered
 * abandoned is an indication that it is not safe to be considered abandoned.
 * Abandoned state should probably be more carefully tracked via different
 * posInBlock signals or by checking mempool presence when necessary.
 */
bool CWallet::AddToWalletIfInvolvingMe(const CTransactionRef& ptx, const CBlockIndex* pIndex, int posInBlock, bool fUpdate)
{
    const CTransaction& tx = *ptx;
    {
        AssertLockHeld(cs_wallet);

        if (pIndex != nullptr) {
            for (const CTxIn& txin : tx.vin) {
                std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(txin.prevout);
                while (range.first != range.second) {
                    if (range.first->second != tx.GetHash()) {
                        LogPrintf("Transaction %s (in block %s) conflicts with wallet transaction %s (both spend %s:%i)\n", tx.GetHash().ToString(), pIndex->GetBlockHash().ToString(), range.first->second.ToString(), range.first->first.hash.ToString(), range.first->first.n);
                        MarkConflicted(pIndex->GetBlockHash(), range.first->second);
                    }
                    range.first++;
                }
            }
        }

        bool fExisted = mapWallet.count(tx.GetHash()) != 0;
        if (fExisted && !fUpdate) return false;
        bool hasOwnedOutput = false;
        for (const CTxOut& txout : tx.vout) {
            if (IsMine(txout, pIndex)) {
                hasOwnedOutput = true;
                break;
            }
        }
        if (fExisted || hasOwnedOutput || IsFromMe(tx))
        {
            /* Check if any keys in the wallet keypool that were supposed to be unused
             * have appeared in a new transaction. If so, remove those keys from the keypool.
             * This can happen when restoring an old wallet backup that does not contain
             * the mostly recently created transactions from newer versions of the wallet.
             */

            // loop though all outputs
            for (const CTxOut& txout: tx.vout) {
                // extract addresses and check if they match with an unused keypool key
                std::vector<CKeyID> vAffected;
                CAffectedKeysVisitor(*this, vAffected).Process(txout.scriptPubKey);
                for (const CKeyID &keyid : vAffected) {
                    std::map<CKeyID, int64_t>::const_iterator mi = m_pool_key_to_index.find(keyid);
                    if (mi != m_pool_key_to_index.end()) {
                        LogPrintf("%s: Detected a used keypool key, mark all keypool key up to this key as used\n", __func__);
                        MarkReserveKeysAsUsed(mi->second);

                        if (!TopUpKeyPool()) {
                            LogPrintf("%s: Topping up keypool failed (locked wallet)\n", __func__);
                        }
                    }
                }
            }

            CWalletTx wtx(this, ptx);

            // Get merkle branch if transaction was found in a block
            if (pIndex != nullptr)
                wtx.SetMerkleBranch(pIndex, posInBlock);

            return AddToWallet(wtx, false);
        }
    }
    return false;
}

bool CWallet::TransactionCanBeAbandoned(const uint256& hashTx) const
{
    LOCK2(cs_main, cs_wallet);
    const CWalletTx* wtx = GetWalletTx(hashTx);
    return wtx && !wtx->isAbandoned() && wtx->GetDepthInMainChain() <= 0 && !wtx->InMempool();
}

bool CWallet::AbandonTransaction(const uint256& hashTx)
{
    LOCK2(cs_main, cs_wallet);

    CWalletDB walletdb(*dbw, "r+");

    std::set<uint256> todo;
    std::set<uint256> done;

    // Can't mark abandoned if confirmed or in mempool
    auto it = mapWallet.find(hashTx);
    assert(it != mapWallet.end());
    CWalletTx& origtx = it->second;
    if (origtx.GetDepthInMainChain() > 0 || origtx.InMempool()) {
        return false;
    }

    todo.insert(hashTx);

    while (!todo.empty()) {
        uint256 now = *todo.begin();
        todo.erase(now);
        done.insert(now);
        auto it = mapWallet.find(now);
        assert(it != mapWallet.end());
        CWalletTx& wtx = it->second;
        int currentconfirm = wtx.GetDepthInMainChain();
        // If the orig tx was not in block, none of its spends can be
        assert(currentconfirm <= 0);
        // if (currentconfirm < 0) {Tx and spends are already conflicted, no need to abandon}
        if (currentconfirm == 0 && !wtx.isAbandoned()) {
            // If the orig tx was not in block/mempool, none of its spends can be in mempool
            assert(!wtx.InMempool());
            wtx.nIndex = -1;
            wtx.setAbandoned();
            wtx.MarkDirty();
            walletdb.WriteTx(wtx);
            NotifyTransactionChanged(this, wtx.GetHash(), CT_UPDATED);
            // Iterate over all its outputs, and mark transactions in the wallet that spend them abandoned too
            TxSpends::const_iterator iter = mapTxSpends.lower_bound(COutPoint(hashTx, 0));
            while (iter != mapTxSpends.end() && iter->first.hash == now) {
                if (!done.count(iter->second)) {
                    todo.insert(iter->second);
                }
                iter++;
            }
            // If a transaction changes 'conflicted' state, that changes the balance
            // available of the outputs it spends. So force those to be recomputed
            for (const CTxIn& txin : wtx.tx->vin)
            {
                auto it = mapWallet.find(txin.prevout.hash);
                if (it != mapWallet.end()) {
                    it->second.MarkDirty();
                }
            }
        }
    }

    return true;
}

void CWallet::MarkConflicted(const uint256& hashBlock, const uint256& hashTx)
{
    LOCK2(cs_main, cs_wallet);

    int conflictconfirms = 0;
    if (mapBlockIndex.count(hashBlock)) {
        CBlockIndex* pindex = mapBlockIndex[hashBlock];
        if (chainActive.Contains(pindex)) {
            conflictconfirms = -(chainActive.Height() - pindex->nHeight + 1);
        }
    }
    // If number of conflict confirms cannot be determined, this means
    // that the block is still unknown or not yet part of the main chain,
    // for example when loading the wallet during a reindex. Do nothing in that
    // case.
    if (conflictconfirms >= 0)
        return;

    // Do not flush the wallet here for performance reasons
    CWalletDB walletdb(*dbw, "r+", false);

    std::set<uint256> todo;
    std::set<uint256> done;

    todo.insert(hashTx);

    while (!todo.empty()) {
        uint256 now = *todo.begin();
        todo.erase(now);
        done.insert(now);
        auto it = mapWallet.find(now);
        assert(it != mapWallet.end());
        CWalletTx& wtx = it->second;
        int currentconfirm = wtx.GetDepthInMainChain();
        if (conflictconfirms < currentconfirm) {
            // Block is 'more conflicted' than current confirm; update.
            // Mark transaction as conflicted with this block.
            wtx.nIndex = -1;
            wtx.hashBlock = hashBlock;
            wtx.MarkDirty();
            walletdb.WriteTx(wtx);
            // Iterate over all its outputs, and mark transactions in the wallet that spend them conflicted too
            TxSpends::const_iterator iter = mapTxSpends.lower_bound(COutPoint(now, 0));
            while (iter != mapTxSpends.end() && iter->first.hash == now) {
                 if (!done.count(iter->second)) {
                     todo.insert(iter->second);
                 }
                 iter++;
            }
            // If a transaction changes 'conflicted' state, that changes the balance
            // available of the outputs it spends. So force those to be recomputed
            for (const CTxIn& txin : wtx.tx->vin) {
                auto it = mapWallet.find(txin.prevout.hash);
                if (it != mapWallet.end()) {
                    it->second.MarkDirty();
                }
            }
        }
    }
}

void CWallet::SyncTransaction(const CTransactionRef& ptx, const CBlockIndex *pindex, int posInBlock) {
    const CTransaction& tx = *ptx;

    if (!AddToWalletIfInvolvingMe(ptx, pindex, posInBlock, true))
        return; // Not one of ours

    // If a transaction changes 'conflicted' state, that changes the balance
    // available of the outputs it spends. So force those to be
    // recomputed, also:
    for (const CTxIn& txin : tx.vin) {
        auto it = mapWallet.find(txin.prevout.hash);
        if (it != mapWallet.end()) {
            it->second.MarkDirty();
        }
    }
}

void CWallet::TransactionAddedToMempool(const CTransactionRef& ptx) {
    LOCK2(cs_main, cs_wallet);
    SyncTransaction(ptx);
}

void CWallet::BlockConnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex *pindex, const std::vector<CTransactionRef>& vtxConflicted) {
    LOCK2(cs_main, cs_wallet);
    // TODO: Temporarily ensure that mempool removals are notified before
    // connected transactions.  This shouldn't matter, but the abandoned
    // state of transactions in our wallet is currently cleared when we
    // receive another notification and there is a race condition where
    // notification of a connected conflict might cause an outside process
    // to abandon a transaction and then have it inadvertently cleared by
    // the notification that the conflicted transaction was evicted.

    for (const CTransactionRef& ptx : vtxConflicted) {
        SyncTransaction(ptx);
    }
    for (size_t i = 0; i < pblock->vtx.size(); i++) {
        SyncTransaction(pblock->vtx[i], pindex, i);
    }
}

void CWallet::BlockDisconnected(const std::shared_ptr<const CBlock>& pblock) {
    LOCK2(cs_main, cs_wallet);

    for (const CTransactionRef& ptx : pblock->vtx) {
        SyncTransaction(ptx);
    }
}



static bool HasRequiredPQAssetKey(const CWallet& wallet, const CTxOut& output,
                                  int depth, const CBlockIndex* originBlock,
                                  int activationHeight);

isminetype CWallet::IsMine(const CTxIn &txin) const
{
    {
        LOCK2(cs_main, cs_wallet);
        std::map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(txin.prevout.hash);
        if (mi != mapWallet.end())
        {
            const CWalletTx& prev = (*mi).second;
            if (txin.prevout.n < prev.tx->vout.size()) {
                const CBlockIndex* originBlock = nullptr;
                prev.GetDepthInMainChain(originBlock);
                return IsMine(prev.tx->vout[txin.prevout.n], originBlock);
            }
        }
    }
    return ISMINE_NO;
}

CAmount CWallet::GetDebit(const CTxIn &txin, const isminefilter& filter) const {
    CAssetOutputEntry assetData;
    return GetDebit(txin, filter, assetData);
}

// Note that this function doesn't distinguish between a 0-valued input,
// and a not-"is mine" (according to the filter) input.
CAmount CWallet::GetDebit(const CTxIn &txin, const isminefilter& filter, CAssetOutputEntry& assetData) const
{
    {
        LOCK2(cs_main, cs_wallet);
        std::map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(txin.prevout.hash);
        if (mi != mapWallet.end())
        {
            const CWalletTx& prev = (*mi).second;
            if (txin.prevout.n < prev.tx->vout.size()) {
                const CBlockIndex* originBlock = nullptr;
                prev.GetDepthInMainChain(originBlock);
                if (IsMine(prev.tx->vout[txin.prevout.n], originBlock) & filter) {
                    // if asset get that assets data from the scriptPubKey
                    if (prev.tx->vout[txin.prevout.n].scriptPubKey.IsAssetScript())
                        GetAssetData(prev.tx->vout[txin.prevout.n].scriptPubKey, assetData);

                    return prev.tx->vout[txin.prevout.n].nValue;
                }
            }
        }
    }
    return 0;
}

isminetype CWallet::IsMine(const CTxOut& txout) const
{
    return ::IsMine(*this, txout.scriptPubKey);
}

isminetype CWallet::IsMine(const CTxOut& txout, const CBlockIndex* originBlock) const
{
    LOCK2(cs_main, cs_wallet);
    const int activationHeight =
        GetPQAssetActivationHeightForPrev(
            originBlock ? originBlock->pprev : chainActive.Tip(),
            GetParams().GetConsensus());
    uint256 pqOnlyProgram;
    if (IsPQOnlyAssetScript(txout.scriptPubKey, pqOnlyProgram)) {
        if (activationHeight < 0 ||
            (originBlock && originBlock->nHeight < activationHeight))
            return ISMINE_NO;
        int nHolderVersion = 2;
        GetPQAssetProgramVersion(txout.scriptPubKey, pqOnlyProgram, nHolderVersion);
        if (nHolderVersion == 3) {
            // Held at a PQ script: same standing as the matching v3 output, so a
            // shared multisig or timelocked holding is tracked as watch-only.
            const CScript holder = CScript() << OP_3 << ToByteVector(pqOnlyProgram);
            return ::IsMine(*this, holder);
        }
        if (nHolderVersion == 4) {
            // Held by a P2AH: tracked when the preimage is known; moved only via
            // spendassetauth, never by signature-based coin selection.
            return HaveAssetAuthPreimage(pqOnlyProgram) ? ISMINE_WATCH_SOLVABLE : ISMINE_NO;
        }
        return HavePQKey(pqOnlyProgram) ? ISMINE_SPENDABLE : ISMINE_NO;
    }

    const isminetype mine = IsMine(txout);
    if (!(mine & ISMINE_SPENDABLE) || !txout.scriptPubKey.IsAssetScript())
        return mine;

    return HasRequiredPQAssetKey(*this, txout, originBlock ? 1 : 0,
                                 originBlock, activationHeight) ? mine : ISMINE_NO;
}

CAmount CWallet::GetCredit(const CTxOut& txout, const isminefilter& filter) const
{
    if (!MoneyRange(txout.nValue))
        throw std::runtime_error(std::string(__func__) + ": value out of range");
    return ((IsMine(txout) & filter) ? txout.nValue : 0);
}

CAmount CWallet::GetCredit(const CTxOut& txout, const isminefilter& filter,
                           const CBlockIndex* originBlock) const
{
    if (!MoneyRange(txout.nValue))
        throw std::runtime_error(std::string(__func__) + ": value out of range");
    return ((IsMine(txout, originBlock) & filter) ? txout.nValue : 0);
}

//! The address book lists a P2AH under its address. ExtractDestination gives an asset
//! it holds as the 20-byte holder ID, which isn't in the book, so look at the holder.
static CTxDestination AddressBookDestination(const CScript& script, const CTxDestination& address)
{
    uint256 program;
    int nVersion = 0;
    if (script.IsP2AHHeldAssetScript() && GetPQAssetProgramVersion(script, program, nVersion) && nVersion == 4)
        return CAssetAuthID(program);
    return address;
}

bool CWallet::IsChange(const CTxOut& txout) const
{
    // TODO: fix handling of 'change' outputs. The assumption is that any
    // payment to a script that is ours, but is not in the address book
    // is change. That assumption is likely to break when we implement multisignature
    // wallets that return change back into a multi-signature-protected address;
    // a better way of identifying which outputs are 'the send' and which are
    // 'the change' will need to be implemented (maybe extend CWalletTx to remember
    // which output, if any, was change).
    if (::IsMine(*this, txout.scriptPubKey))
    {
        CTxDestination address;
        if (!ExtractDestination(txout.scriptPubKey, address))
            return true;

        LOCK(cs_wallet);
        if (!mapAddressBook.count(AddressBookDestination(txout.scriptPubKey, address)))
            return true;
    }
    return false;
}

bool CWallet::IsChange(const CTxOut& txout, const CBlockIndex* originBlock) const
{
    if (IsMine(txout, originBlock)) {
        CTxDestination address;
        if (!ExtractDestination(txout.scriptPubKey, address))
            return true;

        LOCK(cs_wallet);
        if (!mapAddressBook.count(AddressBookDestination(txout.scriptPubKey, address)))
            return true;
    }
    return false;
}

bool CWallet::IsChange(const CWalletTx& wtx, unsigned int outputIndex,
                       const CBlockIndex* originBlock) const
{
    if (outputIndex >= wtx.tx->vout.size())
        return false;

    // Pins and returned signer RVN: one index or a comma-separated list.
    const auto marker = wtx.mapValue.find(PQ_ASSET_ANCHOR_CHANGE_VOUT_KEY);
    if (marker != wtx.mapValue.end()) {
        std::vector<std::string> indexes;
        boost::split(indexes, marker->second, boost::is_any_of(","));
        for (const std::string& strIndex : indexes) {
            int markedIndex = -1;
            if (!ParseInt32(strIndex, &markedIndex) || markedIndex < 0 ||
                static_cast<unsigned int>(markedIndex) != outputIndex)
                continue;
            const CTxOut& markedOutput = wtx.tx->vout[outputIndex];
            if (markedOutput.nValue > 0 && IsPQWitnessV2Program(markedOutput.scriptPubKey) &&
                (IsMine(markedOutput, originBlock) & ISMINE_SPENDABLE))
                return true;
            break;
        }
    }

    return IsChange(wtx.tx->vout[outputIndex], originBlock);
}

CAmount CWallet::GetChange(const CTxOut& txout) const
{
    if (!MoneyRange(txout.nValue))
        throw std::runtime_error(std::string(__func__) + ": value out of range");
    return (IsChange(txout) ? txout.nValue : 0);
}

bool CWallet::IsMine(const CTransaction& tx) const
{
    LOCK2(cs_main, cs_wallet);
    const CBlockIndex* originBlock = nullptr;
    const auto known = mapWallet.find(tx.GetHash());
    if (known != mapWallet.end())
        known->second.GetDepthInMainChain(originBlock);
    for (const CTxOut& txout : tx.vout)
        if (IsMine(txout, originBlock))
            return true;
    return false;
}

bool CWallet::IsFromMe(const CTransaction& tx) const
{
    return (GetDebit(tx, ISMINE_ALL) > 0 || HasMyAssets(tx));
}

CAmount CWallet::HasMyAssets(const CTransaction& tx) const
{
    for (const CTxIn& txin : tx.vin)
    {
        CAssetOutputEntry assetData;
        GetDebit(txin, ISMINE_ALL, assetData);
        if (assetData.nAmount > 0)
            return true;
    }

    return false;
}

CAmount CWallet::GetDebit(const CTransaction& tx, const isminefilter& filter) const
{
    CAmount nDebit = 0;
    for (const CTxIn& txin : tx.vin)
    {
        nDebit += GetDebit(txin, filter);
        if (!MoneyRange(nDebit))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
    }
    return nDebit;
}

bool CWallet::IsAllFromMe(const CTransaction& tx, const isminefilter& filter) const
{
    LOCK2(cs_main, cs_wallet);

    for (const CTxIn& txin : tx.vin)
    {
        auto mi = mapWallet.find(txin.prevout.hash);
        if (mi == mapWallet.end())
            return false; // any unknown inputs can't be from us

        const CWalletTx& prev = (*mi).second;

        if (txin.prevout.n >= prev.tx->vout.size())
            return false; // invalid input!

        const CBlockIndex* originBlock = nullptr;
        prev.GetDepthInMainChain(originBlock);
        if (!(IsMine(prev.tx->vout[txin.prevout.n], originBlock) & filter))
            return false;
    }
    return true;
}

CAmount CWallet::GetCredit(const CTransaction& tx, const isminefilter& filter) const
{
    LOCK2(cs_main, cs_wallet);
    const CBlockIndex* originBlock = nullptr;
    const auto known = mapWallet.find(tx.GetHash());
    if (known != mapWallet.end())
        known->second.GetDepthInMainChain(originBlock);
    CAmount nCredit = 0;
    for (const CTxOut& txout : tx.vout)
    {
        nCredit += GetCredit(txout, filter, originBlock);
        if (!MoneyRange(nCredit))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
    }
    return nCredit;
}

CAmount CWallet::GetChange(const CTransaction& tx) const
{
    LOCK2(cs_main, cs_wallet);
    const CBlockIndex* originBlock = nullptr;
    const auto known = mapWallet.find(tx.GetHash());
    if (known != mapWallet.end())
        known->second.GetDepthInMainChain(originBlock);
    CAmount nChange = 0;
    for (unsigned int i = 0; i < tx.vout.size(); ++i)
    {
        const CTxOut& txout = tx.vout[i];
        if (!MoneyRange(txout.nValue))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
        const bool isChange = known != mapWallet.end()
            ? IsChange(known->second, i, originBlock)
            : IsChange(txout, originBlock);
        nChange += isChange ? txout.nValue : 0;
        if (!MoneyRange(nChange))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
    }
    return nChange;
}

CAmount CWallet::GetChange(const CWalletTx& wtx) const
{
    LOCK2(cs_main, cs_wallet);
    const CBlockIndex* originBlock = nullptr;
    wtx.GetDepthInMainChain(originBlock);
    CAmount change = 0;
    for (unsigned int i = 0; i < wtx.tx->vout.size(); ++i) {
        const CTxOut& output = wtx.tx->vout[i];
        if (!MoneyRange(output.nValue))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
        if (IsChange(wtx, i, originBlock))
            change += output.nValue;
        if (!MoneyRange(change))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
    }
    return change;
}

CPubKey CWallet::GenerateNewSeed()
{
    return GenerateNewSeed(nullptr);
}

CPubKey CWallet::GenerateNewSeed(CWalletDB* pwalletdb)
{
    LOCK(cs_wallet);

    // If bip44 is not set to true on wallet creation
    if (!hdChain.IsBip44()) {
        hdChain.nVersion = CHDChain::VERSION_HD_CHAIN_SPLIT;
        CKey key;
        key.MakeNewKey(true);
        return DeriveNewSeed(key);
    }

    CHDChain newHdChain(this);
	newHdChain.UseBip44(hdChain.IsBip44());

	// Empty mnemonic means "generate a new one for me". Consuming these
	// arguments also removes every application-owned ordinary-string copy.
	SecureString vchMnemonic;
	SecureString vchMnemonicPassphrase;
	ScopedSecureStringCleanser cleanseMnemonic(vchMnemonic);
	ScopedSecureStringCleanser cleanseMnemonicPassphrase(vchMnemonicPassphrase);
	gArgs.TakeArgSecure("-mnemonic", vchMnemonic);
	gArgs.TakeArgSecure("-mnemonicpassphrase", vchMnemonicPassphrase);

    SecureString pendingWords;
    SecureString pendingPassphrase;
    ScopedSecureStringCleanser cleansePendingWords(pendingWords);
    ScopedSecureStringCleanser cleansePendingPassphrase(pendingPassphrase);
    if (TakePendingMnemonicInput(pendingWords, pendingPassphrase)) {
        if (!pendingWords.empty())
            vchMnemonic.swap(pendingWords);
        if (!pendingPassphrase.empty())
            vchMnemonicPassphrase.swap(pendingPassphrase);
    }

	SecureVector& vchSeed = newHdChain.vchSeed;
	if (!newHdChain.SetMnemonic(vchMnemonic, vchMnemonicPassphrase, vchSeed))
		throw std::runtime_error(std::string(__func__) + ": SetMnemonic failed");

	if (!AddVchSeed(vchSeed))
		throw std::runtime_error(std::string(__func__) + ": storing BIP39 seed failed");

	newHdChain.seed_id = Bip39SeedId(vchSeed);

	SetHDChain(newHdChain, false, pwalletdb);

	// BIP39 uses a 64-byte seed, which is not a public key. The BIP44 caller
	// uses the persisted chain ID and ignores this legacy return value.
	return CPubKey();

}

CPubKey CWallet::DeriveNewSeed(const CKey& key)
{
    int64_t nCreationTime = GetTime();
    CKeyMetadata metadata(nCreationTime);

    // calculate the seed
    CPubKey seed = key.GetPubKey();
    assert(key.VerifyPubKey(seed));

    // set the hd keypath to "s" -> Seed, refers the seed to itself
    metadata.hdKeypath     = "s";
    metadata.hd_seed_id = seed.GetID();

    {
        LOCK(cs_wallet);

        // mem store the metadata
        mapKeyMetadata[seed.GetID()] = metadata;

        // write the key&metadata to the database
        if (!AddKeyPubKey(key, seed))
            throw std::runtime_error(std::string(__func__) + ": AddKeyPubKey failed");
    }

    return seed;
}

bool CWallet::SetHDSeed(const CPubKey& seed)
{
    LOCK(cs_wallet);
    // store the keyid (hash160) together with
    // the child index counter in the database
    // as a hdchain object
    CHDChain newHdChain(this);
    newHdChain.nVersion = CanSupportFeature(FEATURE_HD_SPLIT) ? CHDChain::VERSION_HD_CHAIN_SPLIT : CHDChain::VERSION_HD_BASE;
    newHdChain.seed_id = seed.GetID();
    SetHDChain(newHdChain, false);

    return true;
}

bool CWallet::SetHDChain(const CHDChain& chain, bool memonly)
{
    return SetHDChain(chain, memonly, nullptr);
}

bool CWallet::SetHDChain(const CHDChain& chain, bool memonly, CWalletDB* pwalletdb)
{
    LOCK(cs_wallet);
    if (!memonly) {
        const bool written = pwalletdb ? pwalletdb->WriteHDChain(chain)
                                       : CWalletDB(*dbw).WriteHDChain(chain);
        if (!written)
            throw std::runtime_error(std::string(__func__) + ": writing chain failed");
    }

    if (&chain != &hdChain) {
        hdChain.ClearSensitiveData();
        hdChain = chain;
    }
    return true;
}

bool CWallet::LoadPQHDChain(const CPQHDChain& chain)
{
    LOCK(cs_wallet);
    if (!chain.IsInitialized())
        return false;
    pqHDChain = chain;
    return true;
}

bool CWallet::IsHDEnabled() const
{
    return !hdChain.seed_id.IsNull();
}

bool CWallet::IsBip44Enabled() const
{
    return IsHDEnabled() && hdChain.bUse_bip44;
}

int64_t CWalletTx::GetTxTime() const
{
    int64_t n = nTimeSmart;
    return n ? n : nTimeReceived;
}

void CWalletTx::GetAmounts(std::list<COutputEntry>& listReceived,
                           std::list<COutputEntry>& listSent, CAmount& nFee, std::string& strSentAccount, const isminefilter& filter) const {

    std::list<CAssetOutputEntry> assetsReceived;
    std::list<CAssetOutputEntry> assetsSent;
    GetAmounts(listReceived, listSent, nFee, strSentAccount, filter, assetsReceived, assetsSent);
}

void CWalletTx::GetAmounts(std::list<COutputEntry>& listReceived,
                           std::list<COutputEntry>& listSent, CAmount& nFee, std::string& strSentAccount, const isminefilter& filter, std::list<CAssetOutputEntry>& assetsReceived, std::list<CAssetOutputEntry>& assetsSent) const
{
    nFee = 0;
    listReceived.clear();
    listSent.clear();
    strSentAccount = strFromAccount;

    // Compute fee:
    CAmount nDebit = GetDebit(filter);
    if (nDebit > 0) // debit>0 means we signed/sent this transaction
    {
        CAmount nValueOut = tx->GetValueOut(AreEnforcedValuesDeployed());
        nFee = nDebit - nValueOut;
    }

    // Sent/received.
    const CBlockIndex* originBlock = nullptr;
    {
        LOCK(cs_main);
        GetDepthInMainChain(originBlock);
    }
    for (unsigned int i = 0; i < tx->vout.size(); ++i)
    {
        const CTxOut& txout = tx->vout[i];
        isminetype fIsMine = pwallet->IsMine(txout, originBlock);
        // Only need to handle txouts if AT LEAST one of these is true:
        //   1) they debit from us (sent)
        //   2) the output is to us (received)
        if (nDebit > 0)
        {
            // Don't report 'change' txouts
            if (pwallet->IsChange(*this, i, originBlock))
                continue;
        }
        else if (!(fIsMine & filter))
            continue;

        // In either case, we need to get the destination address
        CTxDestination address;

        if (!ExtractDestination(txout.scriptPubKey, address) && !txout.scriptPubKey.IsUnspendable())
        {
            LogPrintf("%s: Failing on the %d tx\n", __func__, i);
            LogPrintf("CWalletTx::GetAmounts: Unknown transaction type found, txid %s\n",
                     this->GetHash().ToString());
            address = CNoDestination();
        }

        if (!txout.scriptPubKey.IsAssetScript()) {
            COutputEntry output = {address, txout.nValue, (int) i};

            // If we are debited by the transaction, add the output as a "sent" entry
            if (nDebit > 0)
                listSent.push_back(output);

            // If we are receiving the output, add it as a "received" entry
            if (fIsMine & filter)
                listReceived.push_back(output);
        }

        /** RVN START */
        if (AreAssetsDeployed()) {
            if (txout.scriptPubKey.IsAssetScript()) {
                CAssetOutputEntry assetoutput;
                assetoutput.vout = i;
                GetAssetData(txout.scriptPubKey, assetoutput);

                // The only asset type we send is transfer_asset. We need to skip all other types for the sent category
                if (nDebit > 0 && assetoutput.type == TX_TRANSFER_ASSET)
                    assetsSent.emplace_back(assetoutput);

                if (fIsMine & filter)
                    assetsReceived.emplace_back(assetoutput);
            }
        }
        /** RVN END */
    }

}

/**
 * Scan active chain for relevant transactions after importing keys. This should
 * be called whenever new keys are added to the wallet, with the oldest key
 * creation time.
 *
 * @return Earliest timestamp that could be successfully scanned from. Timestamp
 * returned will be higher than startTime if relevant blocks could not be read.
 */
int64_t CWallet::RescanFromTime(int64_t startTime, bool update)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    // Find starting block. May be null if nCreateTime is greater than the
    // highest blockchain timestamp, in which case there is nothing that needs
    // to be scanned.
    CBlockIndex* const startBlock = chainActive.FindEarliestAtLeast(startTime - TIMESTAMP_WINDOW);
    LogPrintf("%s: Rescanning last %i blocks\n", __func__, startBlock ? chainActive.Height() - startBlock->nHeight + 1 : 0);

    if (startBlock) {
        const CBlockIndex* const failedBlock = ScanForWalletTransactions(startBlock, nullptr, update);
        if (failedBlock) {
            return failedBlock->GetBlockTimeMax() + TIMESTAMP_WINDOW + 1;
        }
    }
    return startTime;
}

/**
 * Scan the block chain (starting in pindexStart) for transactions
 * from or to us. If fUpdate is true, found transactions that already
 * exist in the wallet will be updated.
 *
 * Returns null if scan was successful. Otherwise, if a complete rescan was not
 * possible (due to pruning or corruption), returns pointer to the most recent
 * block that could not be scanned.
 *
 * If pindexStop is not a nullptr, the scan will stop at the block-index
 * defined by pindexStop
 */
CBlockIndex* CWallet::ScanForWalletTransactions(CBlockIndex* pindexStart, CBlockIndex* pindexStop, bool fUpdate)
{
    int64_t nNow = GetTime();
    const CChainParams& chainParams = GetParams();

    if (pindexStop) {
        assert(pindexStop->nHeight >= pindexStart->nHeight);
    }

    CBlockIndex* pindex = pindexStart;
    CBlockIndex* ret = nullptr;
    {
        LOCK2(cs_main, cs_wallet);
        fAbortRescan = false;
        fScanningWallet = true;

        ShowProgress(_("Rescanning..."), 0); // show rescan progress in GUI as dialog or on splashscreen, if -rescan on startup
        double dProgressStart = GuessVerificationProgress(chainParams.TxData(), pindex);
        double dProgressTip = GuessVerificationProgress(chainParams.TxData(), chainActive.Tip());
        while (pindex && !fAbortRescan)
        {
            if (pindex->nHeight % 100 == 0 && dProgressTip - dProgressStart > 0.0)
                ShowProgress(_("Rescanning..."), std::max(1, std::min(99, (int)((GuessVerificationProgress(chainParams.TxData(), pindex) - dProgressStart) / (dProgressTip - dProgressStart) * 100))));
            if (GetTime() >= nNow + 60) {
                nNow = GetTime();
                LogPrintf("Still rescanning. At block %d. Progress=%f\n", pindex->nHeight, GuessVerificationProgress(chainParams.TxData(), pindex));
            }

            CBlock block;
            if (ReadBlockFromDisk(block, pindex, GetParams().GetConsensus())) {
                for (size_t posInBlock = 0; posInBlock < block.vtx.size(); ++posInBlock) {
                    AddToWalletIfInvolvingMe(block.vtx[posInBlock], pindex, posInBlock, fUpdate);
                }
            } else {
                ret = pindex;
            }
            if (pindex == pindexStop) {
                break;
            }
            pindex = chainActive.Next(pindex);
        }
        if (pindex && fAbortRescan) {
            LogPrintf("Rescan aborted at block %d. Progress=%f\n", pindex->nHeight, GuessVerificationProgress(chainParams.TxData(), pindex));
        }
        ShowProgress(_("Rescanning..."), 100); // hide progress dialog in GUI

        fScanningWallet = false;
    }
    return ret;
}

void CWallet::ReacceptWalletTransactions()
{
    // If transactions aren't being broadcasted, don't let them into local mempool either
    if (!fBroadcastTransactions)
        return;
    LOCK2(cs_main, cs_wallet);
    std::map<int64_t, CWalletTx*> mapSorted;

    // Sort pending wallet transactions based on their initial wallet insertion order
    for (std::pair<const uint256, CWalletTx>& item : mapWallet)
    {
        const uint256& wtxid = item.first;
        CWalletTx& wtx = item.second;
        assert(wtx.GetHash() == wtxid);

        int nDepth = wtx.GetDepthInMainChain();

        if (!wtx.IsCoinBase() && (nDepth == 0 && !wtx.isAbandoned())) {
            mapSorted.insert(std::make_pair(wtx.nOrderPos, &wtx));
        }
    }

    // Try to add wallet transactions to memory pool
    for (std::pair<const int64_t, CWalletTx*>& item : mapSorted)
    {
        CWalletTx& wtx = *(item.second);

        LOCK(mempool.cs);
        CValidationState state;
        wtx.AcceptToMemoryPool(maxTxFee, state);
    }
}

bool CWalletTx::RelayWalletTransaction(CConnman* connman)
{
    assert(pwallet->GetBroadcastTransactions());
    if (!IsCoinBase() && !isAbandoned() && GetDepthInMainChain() == 0)
    {
        /* GetDepthInMainChain already catches known conflicts. */
        CValidationState state;
        if (InMempool() || AcceptToMemoryPool(maxTxFee, state)) {
            LogPrintf("Relaying wtx %s\n", GetHash().ToString());
            if (connman) {
                CInv inv(MSG_TX, GetHash());
                connman->ForEachNode([&inv](CNode* pnode)
                {
                    pnode->PushInventory(inv);
                });
                return true;
            }
        }
    }
    return false;
}

std::set<uint256> CWalletTx::GetConflicts() const
{
    std::set<uint256> result;
    if (pwallet != nullptr)
    {
        uint256 myHash = GetHash();
        result = pwallet->GetConflicts(myHash);
        result.erase(myHash);
    }
    return result;
}

CAmount CWalletTx::GetDebit(const isminefilter& filter) const
{
    if (tx->vin.empty())
        return 0;

    CAmount debit = 0;
    if(filter & ISMINE_SPENDABLE)
    {
        if (fDebitCached)
            debit += nDebitCached;
        else
        {
            nDebitCached = pwallet->GetDebit(*this, ISMINE_SPENDABLE);
            fDebitCached = true;
            debit += nDebitCached;
        }
    }
    if(filter & ISMINE_WATCH_ONLY)
    {
        if(fWatchDebitCached)
            debit += nWatchDebitCached;
        else
        {
            nWatchDebitCached = pwallet->GetDebit(*this, ISMINE_WATCH_ONLY);
            fWatchDebitCached = true;
            debit += nWatchDebitCached;
        }
    }
    return debit;
}

CAmount CWalletTx::GetCredit(const isminefilter& filter) const
{
    // Must wait until coinbase is safely deep enough in the chain before valuing it
    if (IsCoinBase() && GetBlocksToMaturity() > 0)
        return 0;

    CAmount credit = 0;
    if (filter & ISMINE_SPENDABLE)
    {
        // GetBalance can assume transactions in mapWallet won't change
        if (fCreditCached)
            credit += nCreditCached;
        else
        {
            nCreditCached = pwallet->GetCredit(*this, ISMINE_SPENDABLE);
            fCreditCached = true;
            credit += nCreditCached;
        }
    }
    if (filter & ISMINE_WATCH_ONLY)
    {
        if (fWatchCreditCached)
            credit += nWatchCreditCached;
        else
        {
            nWatchCreditCached = pwallet->GetCredit(*this, ISMINE_WATCH_ONLY);
            fWatchCreditCached = true;
            credit += nWatchCreditCached;
        }
    }
    return credit;
}

CAmount CWalletTx::GetImmatureCredit(bool fUseCache) const
{
    if (IsCoinBase() && GetBlocksToMaturity() > 0 && IsInMainChain())
    {
        if (fUseCache && fImmatureCreditCached)
            return nImmatureCreditCached;
        nImmatureCreditCached = pwallet->GetCredit(*this, ISMINE_SPENDABLE);
        fImmatureCreditCached = true;
        return nImmatureCreditCached;
    }

    return 0;
}

CAmount CWalletTx::GetAvailableCredit(bool fUseCache) const
{
    if (pwallet == nullptr)
        return 0;

    // Must wait until coinbase is safely deep enough in the chain before valuing it
    if (IsCoinBase() && GetBlocksToMaturity() > 0)
        return 0;

    if (fUseCache && fAvailableCreditCached)
        return nAvailableCreditCached;

    CAmount nCredit = 0;
    uint256 hashTx = GetHash();
    for (unsigned int i = 0; i < tx->vout.size(); i++)
    {
        if (!pwallet->IsSpent(hashTx, i))
        {
            const CTxOut &txout = tx->vout[i];
            nCredit += pwallet->GetCredit(txout, ISMINE_SPENDABLE);
            if (!MoneyRange(nCredit))
                throw std::runtime_error(std::string(__func__) + " : value out of range");
        }
    }

    nAvailableCreditCached = nCredit;
    fAvailableCreditCached = true;
    return nCredit;
}

CAmount CWalletTx::GetImmatureWatchOnlyCredit(const bool& fUseCache) const
{
    if (IsCoinBase() && GetBlocksToMaturity() > 0 && IsInMainChain())
    {
        if (fUseCache && fImmatureWatchCreditCached)
            return nImmatureWatchCreditCached;
        nImmatureWatchCreditCached = pwallet->GetCredit(*this, ISMINE_WATCH_ONLY);
        fImmatureWatchCreditCached = true;
        return nImmatureWatchCreditCached;
    }

    return 0;
}

CAmount CWalletTx::GetAvailableWatchOnlyCredit(const bool& fUseCache) const
{
    if (pwallet == nullptr)
        return 0;

    // Must wait until coinbase is safely deep enough in the chain before valuing it
    if (IsCoinBase() && GetBlocksToMaturity() > 0)
        return 0;

    if (fUseCache && fAvailableWatchCreditCached)
        return nAvailableWatchCreditCached;

    CAmount nCredit = 0;
    for (unsigned int i = 0; i < tx->vout.size(); i++)
    {
        if (!pwallet->IsSpent(GetHash(), i))
        {
            const CTxOut &txout = tx->vout[i];
            nCredit += pwallet->GetCredit(txout, ISMINE_WATCH_ONLY);
            if (!MoneyRange(nCredit))
                throw std::runtime_error(std::string(__func__) + ": value out of range");
        }
    }

    nAvailableWatchCreditCached = nCredit;
    fAvailableWatchCreditCached = true;
    return nCredit;
}

CAmount CWalletTx::GetChange() const
{
    if (fChangeCached)
        return nChangeCached;
    nChangeCached = pwallet->GetChange(*this);
    fChangeCached = true;
    return nChangeCached;
}

bool CWalletTx::InMempool() const
{
    LOCK(mempool.cs);
    return mempool.exists(GetHash());
}

bool CWalletTx::IsTrusted() const
{
    // Quick answer in most cases
    if (!CheckFinalTx(*this))
        return false;
    int nDepth = GetDepthInMainChain();
    if (nDepth >= 1)
        return true;
    if (nDepth < 0)
        return false;
    if (!bSpendZeroConfChange || !IsFromMe(ISMINE_ALL)) // using wtx's cached debit
        return false;

    // Don't trust unconfirmed transactions from us unless they are in the mempool.
    if (!InMempool())
        return false;

    // Trusted if all inputs are from us and are in the mempool:
    for (const CTxIn& txin : tx->vin)
    {
        // Transactions not sent by us: not trusted
        const CWalletTx* parent = pwallet->GetWalletTx(txin.prevout.hash);
        if (parent == nullptr)
            return false;
        const CTxOut& parentOut = parent->tx->vout[txin.prevout.n];
        const CBlockIndex* originBlock = nullptr;
        parent->GetDepthInMainChain(originBlock);
        if (pwallet->IsMine(parentOut, originBlock) != ISMINE_SPENDABLE)
            return false;
    }
    return true;
}

bool CWalletTx::IsEquivalentTo(const CWalletTx& _tx) const
{
        CMutableTransaction tx1 = *this->tx;
        CMutableTransaction tx2 = *_tx.tx;
        for (auto& txin : tx1.vin) txin.scriptSig = CScript();
        for (auto& txin : tx2.vin) txin.scriptSig = CScript();
        return CTransaction(tx1) == CTransaction(tx2);
}

std::vector<uint256> CWallet::ResendWalletTransactionsBefore(int64_t nTime, CConnman* connman)
{
    std::vector<uint256> result;

    LOCK(cs_wallet);

    // Sort them in chronological order
    std::multimap<unsigned int, CWalletTx*> mapSorted;
    for (std::pair<const uint256, CWalletTx>& item : mapWallet)
    {
        CWalletTx& wtx = item.second;
        // Don't rebroadcast if newer than nTime:
        if (wtx.nTimeReceived > nTime)
            continue;
        mapSorted.insert(std::make_pair(wtx.nTimeReceived, &wtx));
    }
    for (std::pair<const unsigned int, CWalletTx*>& item : mapSorted)
    {
        CWalletTx& wtx = *item.second;
        if (wtx.RelayWalletTransaction(connman))
            result.push_back(wtx.GetHash());
    }
    return result;
}

void CWallet::ResendWalletTransactions(int64_t nBestBlockTime, CConnman* connman)
{
    // Do this infrequently and randomly to avoid giving away
    // that these are our transactions.
    if (GetTime() < nNextResend || !fBroadcastTransactions)
        return;
    bool fFirst = (nNextResend == 0);
    nNextResend = GetTime() + GetRand(30 * 60);
    if (fFirst)
        return;

    // Only do it if there's been a new block since last time
    if (nBestBlockTime < nLastResend)
        return;
    nLastResend = GetTime();

    // Rebroadcast unconfirmed txes older than 5 minutes before the last
    // block was found:
    std::vector<uint256> relayed = ResendWalletTransactionsBefore(nBestBlockTime-5*60, connman);
    if (!relayed.empty())
        LogPrintf("%s: rebroadcast %u unconfirmed transactions\n", __func__, relayed.size());
}

/** @} */ // end of mapWallet




/** @defgroup Actions
 *
 * @{
 */


CAmount CWallet::GetBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (pcoin->IsTrusted())
                nTotal += pcoin->GetAvailableCredit();
        }
    }

    return nTotal;
}

CAmount CWallet::GetUnconfirmedBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (!pcoin->IsTrusted() && pcoin->GetDepthInMainChain() == 0 && pcoin->InMempool())
                nTotal += pcoin->GetAvailableCredit();
        }
    }
    return nTotal;
}

CAmount CWallet::GetImmatureBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            nTotal += pcoin->GetImmatureCredit();
        }
    }
    return nTotal;
}

CAmount CWallet::GetWatchOnlyBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (pcoin->IsTrusted())
                nTotal += pcoin->GetAvailableWatchOnlyCredit();
        }
    }

    return nTotal;
}

CAmount CWallet::GetUnconfirmedWatchOnlyBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (!pcoin->IsTrusted() && pcoin->GetDepthInMainChain() == 0 && pcoin->InMempool())
                nTotal += pcoin->GetAvailableWatchOnlyCredit();
        }
    }
    return nTotal;
}

CAmount CWallet::GetImmatureWatchOnlyBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            nTotal += pcoin->GetImmatureWatchOnlyCredit();
        }
    }
    return nTotal;
}

// Calculate total balance in a different way from GetBalance. The biggest
// difference is that GetBalance sums up all unspent TxOuts paying to the
// wallet, while this sums up both spent and unspent TxOuts paying to the
// wallet, and then subtracts the values of TxIns spending from the wallet. This
// also has fewer restrictions on which unconfirmed transactions are considered
// trusted.
CAmount CWallet::GetLegacyBalance(const isminefilter& filter, int minDepth, const std::string* account) const
{
    LOCK2(cs_main, cs_wallet);

    CAmount balance = 0;
    for (const auto& entry : mapWallet) {
        const CWalletTx& wtx = entry.second;
        const CBlockIndex* originBlock = nullptr;
        const int depth = wtx.GetDepthInMainChain(originBlock);
        if (depth < 0 || !CheckFinalTx(*wtx.tx) || wtx.GetBlocksToMaturity() > 0) {
            continue;
        }

        // Loop through tx outputs and add incoming payments. For outgoing txs,
        // treat change outputs specially, as part of the amount debited.
        CAmount debit = wtx.GetDebit(filter);
        const bool outgoing = debit > 0;
        for (unsigned int i = 0; i < wtx.tx->vout.size(); ++i) {
            const CTxOut& out = wtx.tx->vout[i];
            if (outgoing && IsChange(wtx, i, originBlock)) {
                debit -= out.nValue;
            } else if (IsMine(out, originBlock) & filter && depth >= minDepth && (!account || *account == GetAccountName(out.scriptPubKey))) {
                balance += out.nValue;
            }
        }

        // For outgoing txs, subtract amount debited.
        if (outgoing && (!account || *account == wtx.strFromAccount)) {
            balance -= debit;
        }
    }

    if (account) {
        balance += CWalletDB(*dbw).GetAccountCreditDebit(*account);
    }

    return balance;
}

CAmount CWallet::GetAvailableBalance(const CCoinControl* coinControl) const
{
    LOCK2(cs_main, cs_wallet);

    CAmount balance = 0;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true, coinControl);
    for (const COutput& out : vCoins) {
        // A pin can only be spent beside its batch's assets, so ordinary coin
        // selection won't use it.
        if (out.fSpendable &&
            !IsBoundPQAnchor(out.tx->tx->vout[out.i].scriptPubKey, COutPoint(out.tx->GetHash(), out.i)) &&
            !(out.nDepth == 0 && IsPendingPQPin(*out.tx->tx, out.i))) {
            balance += out.tx->tx->vout[out.i].nValue;
        }
    }
    return balance;
}


void CWallet::AvailableCoins(std::vector<COutput> &vCoins, bool fOnlySafe, const CCoinControl *coinControl, const CAmount &nMinimumAmount, const CAmount &nMaximumAmount, const CAmount &nMinimumSumAmount, const uint64_t &nMaximumCount, const int &nMinDepth, const int &nMaxDepth) const
{
    std::map<std::string, std::vector<COutput> > mapAssetCoins;
    AvailableCoinsAll(vCoins, mapAssetCoins, true, false, fOnlySafe, coinControl, nMinimumAmount, nMaximumAmount, nMinimumSumAmount, nMaximumCount, nMinDepth, nMaxDepth);
}

void CWallet::AvailableAssets(std::map<std::string, std::vector<COutput> > &mapAssetCoins, bool fOnlySafe,
                              const CCoinControl *coinControl, const CAmount &nMinimumAmount,
                              const CAmount &nMaximumAmount, const CAmount &nMinimumSumAmount,
                              const uint64_t &nMaximumCount, const int &nMinDepth, const int &nMaxDepth) const
{
    if (!AreAssetsDeployed())
        return;

    std::vector<COutput> vCoins;

    AvailableCoinsAll(vCoins, mapAssetCoins, false, true, fOnlySafe, coinControl, nMinimumAmount, nMaximumAmount, nMinimumSumAmount, nMaximumCount, nMinDepth, nMaxDepth);
}

void CWallet::AvailableCoinsWithAssets(std::vector<COutput> &vCoins, std::map<std::string, std::vector<COutput> > &mapAssetCoins,
                              bool fOnlySafe, const CCoinControl *coinControl, const CAmount &nMinimumAmount,
                              const CAmount &nMaximumAmount, const CAmount &nMinimumSumAmount,
                              const uint64_t &nMaximumCount, const int &nMinDepth, const int &nMaxDepth) const
{
    AvailableCoinsAll(vCoins, mapAssetCoins, true, AreAssetsDeployed(), fOnlySafe, coinControl, nMinimumAmount, nMaximumAmount, nMinimumSumAmount, nMaximumCount, nMinDepth, nMaxDepth);
}

static bool HasRequiredPQAssetKey(const CWallet& wallet, const CTxOut& output,
                                  int depth, const CBlockIndex* originBlock,
                                  int activationHeight)
{
    if (activationHeight < 0 ||
        (depth > 0 && originBlock && originBlock->nHeight < activationHeight))
        return true;

    uint256 program;
    int nVersion = 0;
    if (!GetPQAssetProgramVersion(output.scriptPubKey, program, nVersion))
        return false;
    if (nVersion == 3)
        return ::IsMine(wallet, CScript() << OP_3 << ToByteVector(program)) == ISMINE_SPENDABLE;
    return nVersion != 4 && wallet.HavePQKey(program);
}

void CWallet::AvailableCoinsAll(std::vector<COutput>& vCoins, std::map<std::string, std::vector<COutput> >& mapAssetCoins, bool fGetRVN, bool fGetAssets, bool fOnlySafe, const CCoinControl *coinControl, const CAmount& nMinimumAmount, const CAmount& nMaximumAmount, const CAmount& nMinimumSumAmount, const uint64_t& nMaximumCount, const int& nMinDepth, const int& nMaxDepth) const {
    vCoins.clear();

    {
        LOCK2(cs_main, cs_wallet);

        const int pqAssetActivationHeight = GetPQAssetActivationHeightForPrev(chainActive.Tip(), GetParams().GetConsensus());

        CAmount nTotal = 0;

        /** RVN START */
        bool fRVNLimitHit = false;
        // A set of the hashes that have already been used
        std::set<uint256> usedMempoolHashes;

        std::map<std::string, CAmount> mapAssetTotals;
        std::map<uint256, COutPoint> mapOutPoints;
        std::set<std::string> setAssetMaxFound;
        // Turn the OutPoints into a map that is easily interatable.
        for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it) {
            const uint256 &wtxid = it->first;
            const CWalletTx *pcoin = &(*it).second;

            if (!CheckFinalTx(*pcoin))
                continue;

            if (pcoin->IsCoinBase() && pcoin->GetBlocksToMaturity() > 0)
                continue;

            const CBlockIndex* originBlock = nullptr;
            int nDepth = pcoin->GetDepthInMainChain(originBlock);
            if (nDepth < 0)
                continue;

            // We should not consider coins which aren't at least in our mempool
            // It's possible for these to be conflicted via ancestors which we may never be able to detect
            if (nDepth == 0 && !pcoin->InMempool())
                continue;

            bool safeTx = pcoin->IsTrusted();

            // We should not consider coins from transactions that are replacing
            // other transactions.
            //
            // Example: There is a transaction A which is replaced by bumpfee
            // transaction B. In this case, we want to prevent creation of
            // a transaction B' which spends an output of B.
            //
            // Reason: If transaction A were initially confirmed, transactions B
            // and B' would no longer be valid, so the user would have to create
            // a new transaction C to replace B'. However, in the case of a
            // one-block reorg, transactions B' and C might BOTH be accepted,
            // when the user only wanted one of them. Specifically, there could
            // be a 1-block reorg away from the chain where transactions A and C
            // were accepted to another chain where B, B', and C were all
            // accepted.
            if (nDepth == 0 && pcoin->mapValue.count("replaces_txid")) {
                safeTx = false;
            }

            // Similarly, we should not consider coins from transactions that
            // have been replaced. In the example above, we would want to prevent
            // creation of a transaction A' spending an output of A, because if
            // transaction B were initially confirmed, conflicting with A and
            // A', we wouldn't want to the user to create a transaction D
            // intending to replace A', but potentially resulting in a scenario
            // where A, A', and D could all be accepted (instead of just B and
            // D, or just A and A' like the user would want).
            if (nDepth == 0 && pcoin->mapValue.count("replaced_by_txid")) {
                safeTx = false;
            }

            if (fOnlySafe && !safeTx) {
                continue;
            }

            if (nDepth < nMinDepth || nDepth > nMaxDepth)
                continue;

            for (unsigned int i = 0; i < pcoin->tx->vout.size(); i++) {

                int nType;
                bool fIsOwner;
                bool isAssetScript = pcoin->tx->vout[i].scriptPubKey.IsAssetScript(nType, fIsOwner);

                // Verify the PQ key required by a protected asset output.
                if (fGetAssets && isAssetScript &&
                    !HasRequiredPQAssetKey(*this, pcoin->tx->vout[i], nDepth,
                                           originBlock, pqAssetActivationHeight))
                    continue;
                if (coinControl && !isAssetScript && coinControl->HasSelected() && !coinControl->fAllowOtherInputs && !coinControl->IsSelected(COutPoint((*it).first, i)))
                    continue;

                if (coinControl && isAssetScript && coinControl->HasAssetSelected() &&
                    (!coinControl->fAllowOtherInputs || coinControl->fRequireSelectedAssetInputs) &&
                    !coinControl->IsAssetSelected(COutPoint((*it).first, i)))
                    continue;

                if (IsLockedCoin((*it).first, i))
                    continue;

                if (IsSpent(wtxid, i))
                    continue;

                // Funding with watched coins must not pick a P2AH coin: it can't move
                // without owner tokens, so the transaction could never be mined.
                if (coinControl && coinControl->fAllowWatchOnly && !coinControl->IsSelected(COutPoint((*it).first, i)) &&
                    pcoin->tx->vout[i].scriptPubKey.IsPayToAssetAuthHash())
                    continue;

                isminetype mine = IsMine(pcoin->tx->vout[i], originBlock);

                if (mine == ISMINE_NO) {
                    continue;
                }

                bool fSpendableIn = ((mine & ISMINE_SPENDABLE) != ISMINE_NO) ||
                                    (coinControl && coinControl->fAllowWatchOnly &&
                                     (mine & ISMINE_WATCH_SOLVABLE) != ISMINE_NO);
                bool fSolvableIn = (mine & (ISMINE_SPENDABLE | ISMINE_WATCH_SOLVABLE)) != ISMINE_NO;

                std::string address;

                // Looking for Asset Tx OutPoints Only
                if (fGetAssets && AreAssetsDeployed() && isAssetScript) {

                    CAssetOutputEntry output_data;
                    if (!GetAssetData(pcoin->tx->vout[i].scriptPubKey, output_data))
                        continue;

                    address = EncodeDestination(output_data.destination);

                    // If we already have the maximum amount or size for this asset, skip it
                    if (setAssetMaxFound.count(output_data.assetName))
                        continue;

                    if (IsAssetNameAnRestricted(output_data.assetName)) {
                        if (passets->CheckForAssetSpendRestriction(output_data.assetName, AssetRestrictionDestination(pcoin->tx->vout[i].scriptPubKey, output_data.destination), AreAssetAuthDeployed())) {
                            continue;
                        }
                    }

                    // Initialize the map vector is it doesn't exist yet
                    if (!mapAssetCoins.count(output_data.assetName)) {
                        std::vector<COutput> vOutput;
                        mapAssetCoins.insert(std::make_pair(output_data.assetName, vOutput));
                    }

                    // Add the COutput to the map of available Asset Coins
                    mapAssetCoins.at(output_data.assetName).push_back(
                            COutput(pcoin, i, nDepth, fSpendableIn, fSolvableIn, safeTx));

                    // Initialize the map of current asset totals
                    if (!mapAssetTotals.count(output_data.assetName))
                        mapAssetTotals[output_data.assetName] = 0;

                    // Update the map of totals depending the which type of asset tx we are looking at
                    mapAssetTotals[output_data.assetName] += output_data.nAmount;

                    // Checks the sum amount of all UTXO's, and adds to the set of assets that we found the max for
                    if (nMinimumSumAmount != MAX_MONEY) {
                        if (mapAssetTotals[output_data.assetName] >= nMinimumSumAmount)
                            setAssetMaxFound.insert(output_data.assetName);
                    }

                    // Checks the maximum number of UTXO's, and addes to set of of asset that we found the max for
                    if (nMaximumCount > 0 && mapAssetCoins[output_data.assetName].size() >= nMaximumCount) {
                        setAssetMaxFound.insert(output_data.assetName);
                    }
                }

                if (fGetRVN) { // Looking for RVN Tx OutPoints Only
                    if (fRVNLimitHit) // We hit our limit
                        continue;

                    // We only want RVN OutPoints. Don't include Asset OutPoints
                    if (isAssetScript)
                        continue;

                    vCoins.push_back(COutput(pcoin, i, nDepth, fSpendableIn, fSolvableIn, safeTx));

                    // Checks the sum amount of all UTXO's.
                    if (nMinimumSumAmount != MAX_MONEY) {
                        nTotal += pcoin->tx->vout[i].nValue;

                        if (nTotal >= nMinimumSumAmount) {
                            fRVNLimitHit = true;
                        }
                    }

                    // Checks the maximum number of UTXO's.
                    if (nMaximumCount > 0 && vCoins.size() >= nMaximumCount) {
                        fRVNLimitHit = true;
                    }
                    continue;
                }
            }
        }
        /** RVN END */
    }
}

/** RVN START */

std::map<CTxDestination, std::vector<COutput>> CWallet::ListAssets() const
{
    // TODO: Add AssertLockHeld(cs_wallet) here.
    //
    // Because the return value from this function contains pointers to
    // CWalletTx objects, callers to this function really should acquire the
    // cs_wallet lock before calling it. However, the current caller doesn't
    // acquire this lock yet. There was an attempt to add the missing lock in
    // https://github.com/bitcoin/bitcoin/pull/10340, but that change has been
    // postponed until after https://github.com/bitcoin/bitcoin/pull/10244 to
    // avoid adding some extra complexity to the Qt code.

    std::map<CTxDestination, std::vector<COutput>> result;

    std::map<std::string, std::vector<COutput> > mapAssets;
    AvailableAssets(mapAssets);

    LOCK2(cs_main, cs_wallet);
    for (auto asset : mapAssets) {
        for (auto &coin : asset.second) {
            CTxDestination address;
            if (coin.fSpendable &&
                ExtractDestination(FindNonChangeParentOutput(*coin.tx->tx, coin.i).scriptPubKey, address)) {
                result[address].emplace_back(std::move(coin));
            }
        }
    }

    std::vector<COutPoint> lockedCoins;
    ListLockedCoins(lockedCoins);
    const int pqAssetActivationHeight = GetPQAssetActivationHeightForPrev(chainActive.Tip(), GetParams().GetConsensus());
    for (const auto& output : lockedCoins) {
        auto it = mapWallet.find(output.hash);
        if (it != mapWallet.end()) {
            if (output.n >= it->second.tx->vout.size())
                continue;
            const CTxOut& txout = it->second.tx->vout[output.n];
            if (!txout.scriptPubKey.IsAssetScript()) // If not an asset script skip it
                continue;
            const CBlockIndex* originBlock = nullptr;
            int depth = it->second.GetDepthInMainChain(originBlock);
            if (depth >= 0 && IsMine(txout, originBlock) == ISMINE_SPENDABLE &&
                HasRequiredPQAssetKey(*this, txout, depth, originBlock,
                                      pqAssetActivationHeight)) {
                CTxDestination address;
                if (ExtractDestination(FindNonChangeParentOutput(*it->second.tx, output.n).scriptPubKey, address)) {
                    result[address].emplace_back(
                        &it->second, output.n, depth, true /* spendable */, true /* solvable */, false /* safe */);
                }
            }
        }
    }

    return result;
}

/** RVN END */

std::map<CTxDestination, std::vector<COutput>> CWallet::ListCoins() const
{
    // TODO: Add AssertLockHeld(cs_wallet) here.
    //
    // Because the return value from this function contains pointers to
    // CWalletTx objects, callers to this function really should acquire the
    // cs_wallet lock before calling it. However, the current caller doesn't
    // acquire this lock yet. There was an attempt to add the missing lock in
    // https://github.com/bitcoin/bitcoin/pull/10340, but that change has been
    // postponed until after https://github.com/bitcoin/bitcoin/pull/10244 to
    // avoid adding some extra complexity to the Qt code.

    std::map<CTxDestination, std::vector<COutput>> result;

    std::vector<COutput> availableCoins;
    AvailableCoins(availableCoins);

    LOCK2(cs_main, cs_wallet);
    for (auto& coin : availableCoins) {
        CTxDestination address;
        if (coin.fSpendable &&
            ExtractDestination(FindNonChangeParentOutput(*coin.tx->tx, coin.i).scriptPubKey, address)) {
            result[address].emplace_back(std::move(coin));
        }
    }

    std::vector<COutPoint> lockedCoins;
    ListLockedCoins(lockedCoins);
    for (const auto& output : lockedCoins) {
        auto it = mapWallet.find(output.hash);
        if (it != mapWallet.end()) {
            int depth = it->second.GetDepthInMainChain();
            if (depth >= 0 && output.n < it->second.tx->vout.size() &&
                IsMine(it->second.tx->vout[output.n]) == ISMINE_SPENDABLE) {
                CTxDestination address;
                if (ExtractDestination(FindNonChangeParentOutput(*it->second.tx, output.n).scriptPubKey, address)) {
                    result[address].emplace_back(
                            &it->second, output.n, depth, true /* spendable */, true /* solvable */, false /* safe */);
                }
            }
        }
    }

    return result;
}

const CTxOut& CWallet::FindNonChangeParentOutput(const CTransaction& tx, int output) const
{
    const CTransaction* ptx = &tx;
    int n = output;
    while (ptx->vin.size() > 0) {
        const CBlockIndex* originBlock = nullptr;
        const auto current = mapWallet.find(ptx->GetHash());
        if (current != mapWallet.end())
            current->second.GetDepthInMainChain(originBlock);
        if (current != mapWallet.end()
                ? !IsChange(current->second, n, originBlock)
                : !IsChange(ptx->vout[n], originBlock))
            break;
        const COutPoint& prevout = ptx->vin[0].prevout;
        auto it = mapWallet.find(prevout.hash);
        if (it == mapWallet.end() || it->second.tx->vout.size() <= prevout.n) {
            break;
        }
        const CBlockIndex* parentOrigin = nullptr;
        it->second.GetDepthInMainChain(parentOrigin);
        if (!IsMine(it->second.tx->vout[prevout.n], parentOrigin))
            break;
        ptx = it->second.tx.get();
        n = prevout.n;
    }
    return ptx->vout[n];
}

static void ApproximateBestSubset(const std::vector<CInputCoin>& vValue, const CAmount& nTotalLower, const CAmount& nTargetValue,
                                  std::vector<char>& vfBest, CAmount& nBest, int iterations = 1000)
{
    std::vector<char> vfIncluded;

    vfBest.assign(vValue.size(), true);
    nBest = nTotalLower;

    FastRandomContext insecure_rand;

    for (int nRep = 0; nRep < iterations && nBest != nTargetValue; nRep++)
    {
        vfIncluded.assign(vValue.size(), false);
        CAmount nTotal = 0;
        bool fReachedTarget = false;
        for (int nPass = 0; nPass < 2 && !fReachedTarget; nPass++)
        {
            for (unsigned int i = 0; i < vValue.size(); i++)
            {
                //The solver here uses a randomized algorithm,
                //the randomness serves no real security purpose but is just
                //needed to prevent degenerate behavior and it is important
                //that the rng is fast. We do not use a constant random sequence,
                //because there may be some privacy improvement by making
                //the selection random.
                if (nPass == 0 ? insecure_rand.randbool() : !vfIncluded[i])
                {
                    nTotal += vValue[i].txout.nValue;
                    vfIncluded[i] = true;
                    if (nTotal >= nTargetValue)
                    {
                        fReachedTarget = true;
                        if (nTotal < nBest)
                        {
                            nBest = nTotal;
                            vfBest = vfIncluded;
                        }
                        nTotal -= vValue[i].txout.nValue;
                        vfIncluded[i] = false;
                    }
                }
            }
        }
    }
}

static void ApproximateBestAssetSubset(const std::vector<std::pair<CInputCoin, CAmount> >& vValue, const CAmount& nTotalLower, const CAmount& nTargetValue,
                                  std::vector<char>& vfBest, CAmount& nBest, int iterations = 1000)
{
    std::vector<char> vfIncluded;

    vfBest.assign(vValue.size(), true);
    nBest = nTotalLower;

    FastRandomContext insecure_rand;

    for (int nRep = 0; nRep < iterations && nBest != nTargetValue; nRep++)
    {
        vfIncluded.assign(vValue.size(), false);
        CAmount nTotal = 0;
        bool fReachedTarget = false;
        for (int nPass = 0; nPass < 2 && !fReachedTarget; nPass++)
        {
            for (unsigned int i = 0; i < vValue.size(); i++)
            {
                //The solver here uses a randomized algorithm,
                //the randomness serves no real security purpose but is just
                //needed to prevent degenerate behavior and it is important
                //that the rng is fast. We do not use a constant random sequence,
                //because there may be some privacy improvement by making
                //the selection random.
                if (nPass == 0 ? insecure_rand.randbool() : !vfIncluded[i])
                {
                    nTotal += vValue[i].second;
                    vfIncluded[i] = true;
                    if (nTotal >= nTargetValue)
                    {
                        fReachedTarget = true;
                        if (nTotal < nBest)
                        {
                            nBest = nTotal;
                            vfBest = vfIncluded;
                        }
                        nTotal -= vValue[i].second;
                        vfIncluded[i] = false;
                    }
                }
            }
        }
    }
}

bool CWallet::SelectCoinsMinConf(const CAmount& nTargetValue, const int nConfMine, const int nConfTheirs, const uint64_t nMaxAncestors, std::vector<COutput> vCoins,
                                 std::set<CInputCoin>& setCoinsRet, CAmount& nValueRet) const
{
    setCoinsRet.clear();
    nValueRet = 0;

    // List of values less than target
    boost::optional<CInputCoin> coinLowestLarger;
    std::vector<CInputCoin> vValue;
    CAmount nTotalLower = 0;

    Shuffle(vCoins.begin(), vCoins.end(), FastRandomContext());

    for (const COutput &output : vCoins)
    {
        if (!output.fSpendable)
            continue;

        const CWalletTx *pcoin = output.tx;

        if (output.nDepth < (pcoin->IsFromMe(ISMINE_ALL) ? nConfMine : nConfTheirs))
            continue;

        if (!mempool.TransactionWithinChainLimit(pcoin->GetHash(), nMaxAncestors))
            continue;

        int i = output.i;

        CInputCoin coin = CInputCoin(pcoin, i);

        if (coin.txout.nValue == nTargetValue)
        {
            setCoinsRet.insert(coin);
            nValueRet += coin.txout.nValue;
            return true;
        }
        else if (coin.txout.nValue < nTargetValue + MIN_CHANGE)
        {
            vValue.push_back(coin);
            nTotalLower += coin.txout.nValue;
        }
        else if (!coinLowestLarger || coin.txout.nValue < coinLowestLarger->txout.nValue)
        {
            coinLowestLarger = coin;
        }
    }

    if (nTotalLower == nTargetValue)
    {
        for (const auto& input : vValue)
        {
            setCoinsRet.insert(input);
            nValueRet += input.txout.nValue;
        }
        return true;
    }

    if (nTotalLower < nTargetValue)
    {
        if (!coinLowestLarger)
            return false;
        setCoinsRet.insert(coinLowestLarger.get());
        nValueRet += coinLowestLarger->txout.nValue;
        return true;
    }

    // Solve subset sum by stochastic approximation
    std::sort(vValue.begin(), vValue.end(), CompareValueOnly());
    std::reverse(vValue.begin(), vValue.end());
    std::vector<char> vfBest;
    CAmount nBest;

    ApproximateBestSubset(vValue, nTotalLower, nTargetValue, vfBest, nBest);
    if (nBest != nTargetValue && nTotalLower >= nTargetValue + MIN_CHANGE)
        ApproximateBestSubset(vValue, nTotalLower, nTargetValue + MIN_CHANGE, vfBest, nBest);

    // If we have a bigger coin and (either the stochastic approximation didn't find a good solution,
    //                                   or the next bigger coin is closer), return the bigger coin
    if (coinLowestLarger &&
        ((nBest != nTargetValue && nBest < nTargetValue + MIN_CHANGE) || coinLowestLarger->txout.nValue <= nBest))
    {
        setCoinsRet.insert(coinLowestLarger.get());
        nValueRet += coinLowestLarger->txout.nValue;
    }
    else {
        for (unsigned int i = 0; i < vValue.size(); i++)
            if (vfBest[i])
            {
                setCoinsRet.insert(vValue[i]);
                nValueRet += vValue[i].txout.nValue;
            }

        if (LogAcceptCategory(BCLog::SELECTCOINS)) {
            LogPrint(BCLog::SELECTCOINS, "SelectCoins() best subset: ");
            for (unsigned int i = 0; i < vValue.size(); i++) {
                if (vfBest[i]) {
                    LogPrint(BCLog::SELECTCOINS, "%s ", FormatMoney(vValue[i].txout.nValue));
                }
            }
            LogPrint(BCLog::SELECTCOINS, "total %s\n", FormatMoney(nBest));
        }
    }

    return true;
}

/** Whether this exact output is a confirmed pin that still holds batch assets. */
bool IsBoundPQAnchor(const CScript& script, const COutPoint& outpoint)
{
    return panchorbindcache && IsLivePQPin(*panchorbindcache, outpoint, script);
}

/** Whether output n of an unconfirmed transaction will be a pin: the first
 *  native output to a post-quantum program that the transaction also pays an
 *  asset to. Plain sends leave it alone until it confirms and the bind state
 *  can say for sure. */
bool IsPendingPQPin(const CTransaction& tx, unsigned int n)
{
    return n < tx.vout.size() && GetPQPinOutputIndexes(tx.vout).count(n);
}

CAmount GetPQPinAmount()
{
    CAmount nPin = DEFAULT_PQ_PIN_AMOUNT;
    if (gArgs.IsArgSet("-pqpinamount") && !ParseMoney(gArgs.GetArg("-pqpinamount", ""), nPin))
        nPin = DEFAULT_PQ_PIN_AMOUNT;
    return std::max<CAmount>(nPin, 1);
}

bool ArePQPinsEnforced()
{
    AssertLockHeld(cs_main);
    if (!panchorbindcache || !chainActive.Tip() || !AreAssetAuthDeployed())
        return false;
    const int activation = GetPQAssetActivationHeightForPrev(chainActive.Tip(), GetParams().GetConsensus());
    return activation >= 0 && chainActive.Height() + 1 >= activation;
}

bool CWallet::GetPQPinRemainingBatch(const CWalletTx& wtx, unsigned int n, std::vector<COutPoint>& batch) const
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    batch.clear();
    if (n >= wtx.tx->vout.size())
        return false;
    const CScript& script = wtx.tx->vout[n].scriptPubKey;
    unsigned char version = 0;
    uint256 program;
    if (!GetPQNativeProgram(script, version, program))
        return false;
    const uint256 hash = wtx.GetHash();
    std::vector<COutPoint> all;
    const int depth = wtx.GetDepthInMainChain();
    if (depth > 0) {
        if (!panchorbindcache || !GetPQPinBatch(*panchorbindcache, COutPoint(hash, n), script, all))
            return false;
    } else if (depth == 0) {
        if (!IsPendingPQPin(*wtx.tx, n))
            return false;
        for (unsigned int i = 0; i < wtx.tx->vout.size(); ++i) {
            unsigned char holderVersion = 0;
            uint256 holderProgram;
            if (GetPQAssetHolderProgram(wtx.tx->vout[i].scriptPubKey, holderVersion, holderProgram) &&
                holderVersion == version && holderProgram == program)
                all.emplace_back(hash, i);
        }
    } else {
        return false;
    }
    // Batch outputs already spent (in a block or the mempool) have left the batch.
    for (const COutPoint& asset : all) {
        if (!IsSpent(asset.hash, asset.n))
            batch.push_back(asset);
    }
    return true;
}

/** RVN paid to a post-quantum address the same transaction pays an asset to: a
 *  pin, exempt from the dust rule like the mempool exempts it. */
static bool IsPQPinRecipient(const std::vector<CRecipient>& vecSend, const CScript& script)
{
    unsigned char version = 0;
    uint256 program;
    if (!GetPQNativeProgram(script, version, program))
        return false;
    for (const CRecipient& other : vecSend) {
        unsigned char assetVersion = 0;
        uint256 assetProgram;
        if (GetPQAssetHolderProgram(other.scriptPubKey, assetVersion, assetProgram) &&
            assetVersion == version && assetProgram == program)
            return true;
    }
    return false;
}

bool CWallet::SelectCoins(const std::vector<COutput>& vAvailableCoins, const CAmount& nTargetValue, std::set<CInputCoin>& setCoinsRet, CAmount& nValueRet, const CCoinControl* coinControl) const
{
    std::vector<COutput> vCoins(vAvailableCoins);

    // coin control -> return all selected outputs (we want all selected to go into the transaction for sure)
    if (coinControl && coinControl->HasSelected() && !coinControl->fAllowOtherInputs)
    {
        for (const COutput& out : vCoins)
        {
            if (!out.fSpendable)
                 continue;
            nValueRet += out.tx->tx->vout[out.i].nValue;
            setCoinsRet.insert(CInputCoin(out.tx, out.i));
        }
        return (nValueRet >= nTargetValue);
    }

    // calculate value from preset inputs and store them
    std::set<CInputCoin> setPresetCoins;
    CAmount nValueFromPresetInputs = 0;

    std::vector<COutPoint> vPresetInputs;
    if (coinControl)
        coinControl->ListSelected(vPresetInputs);
    for (const COutPoint& outpoint : vPresetInputs)
    {
        std::map<uint256, CWalletTx>::const_iterator it = mapWallet.find(outpoint.hash);
        if (it != mapWallet.end())
        {
            const CWalletTx* pcoin = &it->second;
            // Clearly invalid input, fail
            if (pcoin->tx->vout.size() <= outpoint.n)
                return false;
            nValueFromPresetInputs += pcoin->tx->vout[outpoint.n].nValue;
            setPresetCoins.insert(CInputCoin(pcoin, outpoint.n));
        }
        // Allow non-wallet inputs
    }

    // remove preset inputs from vCoins
    for (std::vector<COutput>::iterator it = vCoins.begin(); it != vCoins.end() && coinControl && coinControl->HasSelected();)
    {
        if (setPresetCoins.count(CInputCoin(it->tx, it->i)))
            it = vCoins.erase(it);
        else
            ++it;
    }

    // A pin stays available for an explicit protected spend. Ordinary selection
    // must leave it alone: consensus rejects spending it without its batch.
    {
        LOCK(cs_main);
        for (std::vector<COutput>::iterator it = vCoins.begin(); it != vCoins.end();) {
            if (IsBoundPQAnchor(it->tx->tx->vout[it->i].scriptPubKey, COutPoint(it->tx->GetHash(), it->i)) ||
                (it->nDepth == 0 && IsPendingPQPin(*it->tx->tx, it->i)))
                it = vCoins.erase(it);
            else
                ++it;
        }
    }

    size_t nMaxChainLength = std::min(gArgs.GetArg("-limitancestorcount", DEFAULT_ANCESTOR_LIMIT), gArgs.GetArg("-limitdescendantcount", DEFAULT_DESCENDANT_LIMIT));
    bool fRejectLongChains = gArgs.GetBoolArg("-walletrejectlongchains", DEFAULT_WALLET_REJECT_LONG_CHAINS);

    bool res = nTargetValue <= nValueFromPresetInputs ||
        SelectCoinsMinConf(nTargetValue - nValueFromPresetInputs, 1, 6, 0, vCoins, setCoinsRet, nValueRet) ||
        SelectCoinsMinConf(nTargetValue - nValueFromPresetInputs, 1, 1, 0, vCoins, setCoinsRet, nValueRet) ||
        (bSpendZeroConfChange && SelectCoinsMinConf(nTargetValue - nValueFromPresetInputs, 0, 1, 2, vCoins, setCoinsRet, nValueRet)) ||
        (bSpendZeroConfChange && SelectCoinsMinConf(nTargetValue - nValueFromPresetInputs, 0, 1, std::min((size_t)4, nMaxChainLength/3), vCoins, setCoinsRet, nValueRet)) ||
        (bSpendZeroConfChange && SelectCoinsMinConf(nTargetValue - nValueFromPresetInputs, 0, 1, nMaxChainLength/2, vCoins, setCoinsRet, nValueRet)) ||
        (bSpendZeroConfChange && SelectCoinsMinConf(nTargetValue - nValueFromPresetInputs, 0, 1, nMaxChainLength, vCoins, setCoinsRet, nValueRet)) ||
        (bSpendZeroConfChange && !fRejectLongChains && SelectCoinsMinConf(nTargetValue - nValueFromPresetInputs, 0, 1, std::numeric_limits<uint64_t>::max(), vCoins, setCoinsRet, nValueRet));

    // because SelectCoinsMinConf clears the setCoinsRet, we now add the possible inputs to the coinset
    setCoinsRet.insert(setPresetCoins.begin(), setPresetCoins.end());

    // add preset inputs to the total value selected
    nValueRet += nValueFromPresetInputs;

    return res;
}

/** RVN START */
bool CWallet::CreateNewChangeAddress(CReserveKey& reservekey, CKeyID& keyID, std::string& strFailReason)
{
    // Called with coin control doesn't have a change_address
    // no coin control: send change to newly generated address
    // Note: We use a new key here to keep it from being obvious which side is the change.
    //  The drawback is that by not reusing a previous key, the change may be lost if a
    //  backup is restored, if the backup doesn't have the new private key for the change.
    //  If we reused the old key, it would be possible to add code to look for and
    //  rediscover unknown transactions that were written with keys of ours to recover
    //  post-backup change.

    // Reserve a new key pair from key pool
    CPubKey vchPubKey;
    bool ret;
    ret = reservekey.GetReservedKey(vchPubKey, true);
    if (!ret)
    {
        strFailReason = _("Keypool ran out, please call keypoolrefill first");
        return false;
    }

    keyID = vchPubKey.GetID();
    return true;
}

bool CWallet::SelectAssetsMinConf(const CAmount& nTargetValue, const int nConfMine, const int nConfTheirs, const uint64_t nMaxAncestors, const std::string& strAssetName, std::vector<COutput> vCoins,
                                 std::set<CInputCoin>& setCoinsRet, CAmount& nValueRet) const
{
    setCoinsRet.clear();
    nValueRet = 0;

    // List of values less than target
    boost::optional<CInputCoin> coinLowestLarger;
    boost::optional<CAmount> coinLowestLargerAmount;
    std::vector<std::pair<CInputCoin, CAmount> > vValue;
    std::map<COutPoint, CAmount> mapValueAmount;
    CAmount nTotalLower = 0;

    Shuffle(vCoins.begin(), vCoins.end(), FastRandomContext());
    #pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
    for (const COutput &output : vCoins)
    {
        if (!output.fSpendable)
            continue;

        const CWalletTx *pcoin = output.tx;

        if (output.nDepth < (pcoin->IsFromMe(ISMINE_ALL) ? nConfMine : nConfTheirs))
            continue;

        if (!mempool.TransactionWithinChainLimit(pcoin->GetHash(), nMaxAncestors))
            continue;

        int i = output.i;

        CInputCoin coin = CInputCoin(pcoin, i);

        //-------------------------------

        int nType = -1;
        bool fIsOwner = false;
        if (!coin.txout.scriptPubKey.IsAssetScript(nType, fIsOwner)) {
            continue;
        }

        CAmount nTempAmount = 0;
        if (nType == TX_NEW_ASSET && !fIsOwner) { // Root/Sub Asset
            CNewAsset assetTemp;
            std::string address;
            if (!AssetFromScript(coin.txout.scriptPubKey, assetTemp, address))
                continue;
            nTempAmount = assetTemp.nAmount;
        } else if (nType == TX_TRANSFER_ASSET) { // Transfer Asset
            CAssetTransfer transferTemp;
            std::string address;
            if (!TransferAssetFromScript(coin.txout.scriptPubKey, transferTemp, address))
                continue;
            nTempAmount = transferTemp.nAmount;
        } else if (nType == TX_NEW_ASSET && fIsOwner) { // Owner Asset
            std::string ownerName;
            std::string address;
            if (!OwnerAssetFromScript(coin.txout.scriptPubKey, ownerName, address))
                continue;
            nTempAmount = OWNER_ASSET_AMOUNT;
        } else if (nType == TX_REISSUE_ASSET) { // Reissue Asset
            CReissueAsset reissueTemp;
            std::string address;
            if (!ReissueAssetFromScript(coin.txout.scriptPubKey, reissueTemp, address))
                continue;
            nTempAmount = reissueTemp.nAmount;
        } else {
            continue;
        }

        if (nTempAmount == nTargetValue)
        {
            setCoinsRet.insert(coin);
            nValueRet += nTempAmount;
            return true;
        }
        else if (nTempAmount < nTargetValue + MIN_CHANGE)
        {
            vValue.push_back(std::make_pair(coin, nTempAmount));
            nTotalLower += nTempAmount;
        }
        else if (!coinLowestLarger || !coinLowestLargerAmount || nTempAmount < coinLowestLargerAmount)
        {
            coinLowestLarger = coin;
            coinLowestLargerAmount = nTempAmount;
        }
    }

    if (nTotalLower == nTargetValue)
    {
        for (const auto& pair : vValue)
        {
            setCoinsRet.insert(pair.first);
            nValueRet += pair.second;
        }
        return true;
    }

    if (nTotalLower < nTargetValue)
    {
        if (!coinLowestLarger || !coinLowestLargerAmount)
            return false;
        setCoinsRet.insert(coinLowestLarger.get());

        #pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
        nValueRet += coinLowestLargerAmount.get();
        return true;
    }

    // Solve subset sum by stochastic approximation
    std::sort(vValue.begin(), vValue.end(), CompareAssetValueOnly());
    std::reverse(vValue.begin(), vValue.end());
    std::vector<char> vfBest;
    CAmount nBest;

    ApproximateBestAssetSubset(vValue, nTotalLower, nTargetValue, vfBest, nBest);
    if (nBest != nTargetValue && nTotalLower >= nTargetValue + MIN_CHANGE)
        ApproximateBestAssetSubset(vValue, nTotalLower, nTargetValue + MIN_CHANGE, vfBest, nBest);

    // If we have a bigger coin and (either the stochastic approximation didn't find a good solution,
    //                                   or the next bigger coin is closer), return the bigger coin
    if (coinLowestLarger && coinLowestLargerAmount &&
        ((nBest != nTargetValue && nBest < nTargetValue + MIN_CHANGE) || coinLowestLargerAmount <= nBest))
    {
        setCoinsRet.insert(coinLowestLarger.get());
        nValueRet += coinLowestLargerAmount.get();
    }
    else {
        for (unsigned int i = 0; i < vValue.size(); i++)
            if (vfBest[i])
            {
                setCoinsRet.insert(vValue[i].first);
                nValueRet += vValue[i].second;
            }

        if (LogAcceptCategory(BCLog::SELECTCOINS)) {
            LogPrint(BCLog::SELECTCOINS, "SelectAssets() best subset: ");
            for (unsigned int i = 0; i < vValue.size(); i++) {
                if (vfBest[i]) {
                    LogPrint(BCLog::SELECTCOINS, "%s : %s", strAssetName, FormatMoney(vValue[i].second));
                }
            }
            LogPrint(BCLog::SELECTCOINS, "total %s : %s\n", strAssetName, FormatMoney(nBest));
        }
    }

    return true;
}


bool CWallet::SelectAssets(const std::map<std::string, std::vector<COutput> >& mapAvailableAssets, const std::map<std::string, CAmount>& mapAssetTargetValue, std::set<CInputCoin>& setCoinsRet, std::map<std::string, CAmount>& mapValueRet) const
{
    if (!AreAssetsDeployed())
        return false;

    size_t nMaxChainLength = std::min(gArgs.GetArg("-limitancestorcount", DEFAULT_ANCESTOR_LIMIT), gArgs.GetArg("-limitdescendantcount", DEFAULT_DESCENDANT_LIMIT));
    bool fRejectLongChains = gArgs.GetBoolArg("-walletrejectlongchains", DEFAULT_WALLET_REJECT_LONG_CHAINS);

    for (auto assetVector : mapAvailableAssets) {
        // Setup temporay variables
        std::vector<COutput> vAssets(assetVector.second);

        std::set<CInputCoin> tempCoinsRet;
        CAmount nTempAmountRet;
        CAmount nTempTargetValue;
        std::string strAssetName = assetVector.first;

        CAmount nValueFromPresetInputs = 0; // This is used with coincontrol, which assets doesn't support yet

        // If we dont have a target value for this asset, don't select coins for it
        if (!mapAssetTargetValue.count(strAssetName))
            continue;

        // If we dont have a target value greater than zero, don't select coins for it
        if (mapAssetTargetValue.at(strAssetName) <= 0)
            continue;

        // Add the starting value into the mapValueRet
        if (!mapValueRet.count(strAssetName))
            mapValueRet.insert(std::make_pair(strAssetName, 0));

        // assign our temporary variable
        nTempAmountRet = mapValueRet.at(strAssetName);
        nTempTargetValue = mapAssetTargetValue.at(strAssetName);

        bool res = nTempTargetValue <= nValueFromPresetInputs ||
                   SelectAssetsMinConf(nTempTargetValue - nValueFromPresetInputs, 1, 6, 0, strAssetName, vAssets, tempCoinsRet, nTempAmountRet) ||
                   SelectAssetsMinConf(nTempTargetValue - nValueFromPresetInputs, 1, 1, 0, strAssetName, vAssets, tempCoinsRet, nTempAmountRet) ||
                   (bSpendZeroConfChange && SelectAssetsMinConf(nTempTargetValue - nValueFromPresetInputs, 0, 1, 2, strAssetName, vAssets, tempCoinsRet, nTempAmountRet)) ||
                   (bSpendZeroConfChange && SelectAssetsMinConf(nTempTargetValue - nValueFromPresetInputs, 0, 1, std::min((size_t)4, nMaxChainLength/3), strAssetName, vAssets, tempCoinsRet, nTempAmountRet)) ||
                   (bSpendZeroConfChange && SelectAssetsMinConf(nTempTargetValue - nValueFromPresetInputs, 0, 1, nMaxChainLength/2, strAssetName, vAssets, tempCoinsRet, nTempAmountRet)) ||
                   (bSpendZeroConfChange && SelectAssetsMinConf(nTempTargetValue - nValueFromPresetInputs, 0, 1, nMaxChainLength, strAssetName, vAssets, tempCoinsRet, nTempAmountRet)) ||
                   (bSpendZeroConfChange && !fRejectLongChains && SelectAssetsMinConf(nTempTargetValue - nValueFromPresetInputs, 0, 1, std::numeric_limits<uint64_t>::max(), strAssetName, vAssets, tempCoinsRet, nTempAmountRet));

        if (res) {
            setCoinsRet.insert(tempCoinsRet.begin(), tempCoinsRet.end());
            mapValueRet.at(strAssetName) = nTempAmountRet + nValueFromPresetInputs;
        } else {
            return false;
        }
    }

    return true;
}

/** RVN END */

bool CWallet::SignTransaction(CMutableTransaction &tx)
{
    AssertLockHeld(cs_wallet); // mapWallet

    // sign the new tx
    CTransaction txNewConst(tx);
    int nIn = 0;
    for (const auto& input : tx.vin) {
        std::map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(input.prevout.hash);
        if(mi == mapWallet.end() || input.prevout.n >= mi->second.tx->vout.size()) {
            return false;
        }
        const CScript& scriptPubKey = mi->second.tx->vout[input.prevout.n].scriptPubKey;
        const CAmount& amount = mi->second.tx->vout[input.prevout.n].nValue;
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(
                                  this, &txNewConst, nIn, amount, SIGHASH_ALL,
                                  GetParams().GetConsensus().pqSignatureContext),
                              scriptPubKey, sigdata)) {
            return false;
        }
        UpdateTransaction(tx, nIn, sigdata);
        nIn++;
    }
    return true;
}

bool CWallet::FundTransaction(CMutableTransaction& tx, CAmount& nFeeRet, int& nChangePosInOut, std::string& strFailReason, bool lockUnspents, const std::set<int>& setSubtractFeeFromOutputs, CCoinControl coinControl)
{
    std::vector<CRecipient> vecSend;

    // Turn the txout set into a CRecipient vector.
    for (size_t idx = 0; idx < tx.vout.size(); idx++) {
        const CTxOut& txOut = tx.vout[idx];
        CRecipient recipient = {txOut.scriptPubKey, txOut.nValue, setSubtractFeeFromOutputs.count(idx) == 1};
        vecSend.push_back(recipient);
    }

    coinControl.fAllowOtherInputs = true;

    for (const CTxIn& txin : tx.vin) {
        coinControl.Select(txin.prevout);
    }

    // Acquire the locks to prevent races to the new locked unspents between the
    // CreateTransaction call and LockCoin calls (when lockUnspents is true).
    LOCK2(cs_main, cs_wallet);

    CReserveKey reservekey(this);
    CWalletTx wtx;
    if (!CreateTransaction(vecSend, wtx, reservekey, nFeeRet, nChangePosInOut, strFailReason, coinControl, false)) {
        return false;
    }

    if (nChangePosInOut != -1) {
        // We don't have the normal Create/Commit cycle, and don't want to risk
        // reusing change, so just remove the key from the keypool here.
        reservekey.KeepKey();
    }

    // Take the outputs from the new transaction: the requested ones keep their
    // order (their sizes may have had the fee subtracted), followed by any
    // post-quantum pins, with the change output where CreateTransaction put it.
    tx.vout = wtx.tx->vout;

    // Add new txins while keeping original txin scriptSig/order.
    for (const CTxIn& txin : wtx.tx->vin) {
        if (!coinControl.IsSelected(txin.prevout)) {
            tx.vin.push_back(txin);

            if (lockUnspents) {
                LockCoin(txin.prevout);
            }
        }
    }

    return true;
}

bool CWallet::CreateTransactionWithAssets(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet, int& nChangePosInOut,
                               std::string& strFailReason, const CCoinControl& coin_control, const std::vector<CNewAsset> assets, const CTxDestination destination, const AssetType& type, bool sign)
{
    CReissueAsset reissueAsset;
    return CreateTransactionAll(vecSend, wtxNew, reservekey, nFeeRet, nChangePosInOut, strFailReason, coin_control, true, assets, destination, false, false, reissueAsset, type, sign);
}

bool CWallet::CreateTransactionWithTransferAsset(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet, int& nChangePosInOut,
                                         std::string& strFailReason, const CCoinControl& coin_control, bool sign)
{
    CNewAsset asset;
    CReissueAsset reissueAsset;
    CTxDestination destination;
    AssetType assetType = AssetType::INVALID;
    return CreateTransactionAll(vecSend, wtxNew, reservekey, nFeeRet, nChangePosInOut, strFailReason, coin_control, false, asset, destination, true, false, reissueAsset, assetType, sign);
}

bool CWallet::CreateTransactionWithReissueAsset(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet, int& nChangePosInOut,
                                         std::string& strFailReason, const CCoinControl& coin_control, const CReissueAsset& reissueAsset, const CTxDestination destination, bool sign)
{
    CNewAsset asset;
    AssetType assetType = AssetType::REISSUE;
    return CreateTransactionAll(vecSend, wtxNew, reservekey, nFeeRet, nChangePosInOut, strFailReason, coin_control, false, asset, destination, false, true, reissueAsset, assetType, sign);
}

bool CWallet::CreateTransaction(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet, int& nChangePosInOut,
                                        std::string& strFailReason, const CCoinControl& coin_control, bool sign)
{

    CNewAsset asset;
    CReissueAsset reissueAsset;
    CTxDestination destination;
    AssetType assetType = AssetType::INVALID;
    return CreateTransactionAll(vecSend, wtxNew, reservekey, nFeeRet, nChangePosInOut, strFailReason, coin_control, false,  asset, destination, false, false, reissueAsset, assetType, sign);
}

bool CWallet::CreateTransactionAll(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey,
                                   CAmount& nFeeRet, int& nChangePosInOut, std::string& strFailReason,
                                   const CCoinControl& coin_control, bool fNewAsset, const CNewAsset& asset,
                                   const CTxDestination destination, bool fTransferAsset, bool fReissueAsset,
                                   const CReissueAsset& reissueAsset, const AssetType& assetType, bool sign)
{
    std::vector<CNewAsset> assets;
    assets.push_back(asset);
    return CreateTransactionAll(vecSend, wtxNew, reservekey, nFeeRet, nChangePosInOut, strFailReason, coin_control,
                                fNewAsset, assets, destination, fTransferAsset, fReissueAsset, reissueAsset, assetType,
                                sign);
}

bool CWallet::ChoosePQSigner(const std::vector<COutput>& vCoins, unsigned char nVersion, const uint256& program,
                             const std::set<COutPoint>& assetInputs, const std::set<COutPoint>& excluded,
                             const CCoinControl* coinControl, const COutput*& signer, bool& fReturn,
                             std::vector<COutPoint>& vBatchToMove) const
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    signer = nullptr;
    fReturn = false;
    vBatchToMove.clear();

    struct PinCandidate {
        const COutput* output;
        std::vector<COutPoint> batch;
    };
    const COutput* ordinary = nullptr;
    const COutput* dustOrdinary = nullptr;
    std::vector<PinCandidate> vPins;
    for (const COutput& output : vCoins) {
        if (!output.fSpendable)
            continue;
        const COutPoint outpoint(output.tx->GetHash(), output.i);
        const CTxOut& txout = output.tx->tx->vout[output.i];
        unsigned char version = 0;
        uint256 native;
        if (excluded.count(outpoint) || IsLockedCoin(outpoint.hash, outpoint.n) ||
            (coinControl && coinControl->HasSelected() && !coinControl->fAllowOtherInputs &&
             !coinControl->IsSelected(outpoint)) ||
            !GetPQNativeProgram(txout.scriptPubKey, version, native) || version != nVersion || native != program)
            continue;
        PinCandidate pin{&output, {}};
        if (GetPQPinRemainingBatch(*output.tx, output.i, pin.batch)) {
            vPins.push_back(pin);
        } else if (IsBoundPQAnchor(txout.scriptPubKey, outpoint)) {
            continue;
        } else if (IsDust(txout, ::dustRelayFee)) {
            if (!dustOrdinary)
                dustOrdinary = &output;
        } else if (!ordinary) {
            ordinary = &output;
        }
    }

    // 1. Ordinary RVN, returned in full so the address keeps a signer. RVN too
    //    small to return on its own is spent instead.
    if (ordinary) {
        signer = ordinary;
        fReturn = true;
        return true;
    }
    if (dustOrdinary) {
        signer = dustOrdinary;
        return true;
    }
    // 2. A pin whose remaining batch is already among the inputs: it is freed.
    for (const PinCandidate& pin : vPins) {
        if (std::all_of(pin.batch.begin(), pin.batch.end(),
                        [&](const COutPoint& asset) { return assetInputs.count(asset) > 0; })) {
            signer = pin.output;
            return true;
        }
    }
    // 3. The pin with the smallest batch the wallet can move whole.
    const PinCandidate* best = nullptr;
    for (const PinCandidate& pin : vPins) {
        const bool fMovable = std::all_of(pin.batch.begin(), pin.batch.end(), [&](const COutPoint& asset) {
            const auto it = mapWallet.find(asset.hash);
            if (it == mapWallet.end() || asset.n >= it->second.tx->vout.size() || IsLockedCoin(asset.hash, asset.n))
                return false;
            const CBlockIndex* originBlock = nullptr;
            it->second.GetDepthInMainChain(originBlock);
            return (IsMine(it->second.tx->vout[asset.n], originBlock) & ISMINE_SPENDABLE) != 0;
        });
        if (fMovable && (!best || pin.batch.size() < best->batch.size()))
            best = &pin;
    }
    if (!best)
        return false;
    signer = best->output;
    for (const COutPoint& asset : best->batch) {
        if (!assetInputs.count(asset))
            vBatchToMove.push_back(asset);
    }
    return true;
}

typedef std::pair<unsigned char, uint256> PQProgramKey;

/**
 * The pins these outputs still need: one RVN output for every post-quantum
 * program they pay an asset to (or that extraHolders names) without paying it
 * RVN. Consensus makes the first RVN output to the program its pin, so the
 * caller appends these before any other RVN it returns to the same program.
 */
static std::vector<CTxOut> MissingPQPins(const std::vector<CTxOut>& vout, const std::set<PQProgramKey>& extraHolders,
                                         CAmount nPin)
{
    std::vector<PQProgramKey> holders;
    std::set<PQProgramKey> seen;
    std::set<PQProgramKey> paid;
    for (const PQProgramKey& extra : extraHolders) {
        if (seen.insert(extra).second)
            holders.push_back(extra);
    }
    for (const CTxOut& out : vout) {
        unsigned char version = 0;
        uint256 program;
        if (GetPQNativeProgram(out.scriptPubKey, version, program))
            paid.insert(std::make_pair(version, program));
        else if (GetPQAssetHolderProgram(out.scriptPubKey, version, program) &&
                 seen.insert(std::make_pair(version, program)).second)
            holders.push_back(std::make_pair(version, program));
    }
    std::vector<CTxOut> pins;
    for (const PQProgramKey& holder : holders) {
        if (paid.count(holder))
            continue;
        const CScript script = holder.first == 3
            ? GetScriptForDestination(WitnessV3PQScriptDestination(holder.second))
            : GetScriptForDestination(WitnessV2PQDestination(holder.second));
        pins.emplace_back(nPin, script);
    }
    return pins;
}

CAmount AppendMissingPQPinOutputs(std::vector<CTxOut>& vout)
{
    LOCK(cs_main);
    if (!ArePQPinsEnforced())
        return 0;
    CAmount nAdded = 0;
    for (const CTxOut& pin : MissingPQPins(vout, std::set<PQProgramKey>(), GetPQPinAmount())) {
        vout.push_back(pin);
        nAdded += pin.nValue;
    }
    return nAdded;
}

bool CWallet::CreateTransactionAll(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey,
                                   CAmount& nFeeRet, int& nChangePosInOut, std::string& strFailReason,
                                   const CCoinControl& coin_control, bool fNewAsset,
                                   const std::vector<CNewAsset> assets, const CTxDestination destination,
                                   bool fTransferAsset, bool fReissueAsset, const CReissueAsset& reissueAsset,
                                   const AssetType& assetType, bool sign)
{
    /** RVN START */
    if (!AreAssetsDeployed() && (fTransferAsset || fNewAsset || fReissueAsset))
        return false;

    if (fNewAsset && (assets.size() < 1 || !IsValidDestination(destination) ||
                      !IsSupportedAssetDestination(destination)))
        return error("%s : Tried creating a new asset transaction and the asset was null or the destination was invalid", __func__);

    if ((fNewAsset && fTransferAsset) || (fReissueAsset && fTransferAsset) || (fReissueAsset && fNewAsset))
        return error("%s : Only one type of asset transaction allowed per transaction");

    if (fReissueAsset && (reissueAsset.IsNull() || !IsValidDestination(destination) ||
                          !IsSupportedAssetDestination(destination)))
        return error("%s : Tried reissuing an asset and the reissue data was null or the destination was invalid", __func__);

    /** RVN END */

    CAmount nValue = 0;
    std::map<std::string, CAmount> mapAssetValue;
    int nChangePosRequest = nChangePosInOut;
    unsigned int nSubtractFeeFromAmount = 0;
    for (const auto& recipient : vecSend)
    {
        /** RVN START */
        if (fTransferAsset || fReissueAsset || assetType == AssetType::SUB || assetType == AssetType::UNIQUE || assetType == AssetType::MSGCHANNEL || assetType == AssetType::SUB_QUALIFIER || assetType == AssetType::RESTRICTED) {
            CAssetTransfer assetTransfer;
            std::string address;
            if (TransferAssetFromScript(recipient.scriptPubKey, assetTransfer, address)) {
                if (!mapAssetValue.count(assetTransfer.strName))
                    mapAssetValue[assetTransfer.strName] = 0;

                if (assetTransfer.nAmount <= 0) {
                    strFailReason = _("Asset Transfer amounts must be greater than 0");
                    return false;
                }

                mapAssetValue[assetTransfer.strName] += assetTransfer.nAmount;
            }
        }
        /** RVN END */

        if (nValue < 0 || recipient.nAmount < 0)
        {
            strFailReason = _("Transaction amounts must not be negative");
            return false;
        }
        nValue += recipient.nAmount;

        if (recipient.fSubtractFeeFromAmount)
            nSubtractFeeFromAmount++;
    }
    if (vecSend.empty())
    {
        strFailReason = _("Transaction must have at least one recipient");
        return false;
    }

    {
        // Stop a payment that can never be spent before any coins are chosen.
        // Outputs the asset paths add are checked again below.
        nFeeRet = 0;
        std::vector<CTxOut> vRequested;
        for (const auto& recipient : vecSend)
            vRequested.emplace_back(recipient.nAmount, recipient.scriptPubKey);
        if (!boost::get<CNoDestination>(&coin_control.destChange))
            vRequested.emplace_back(0, GetScriptForDestination(coin_control.destChange));
        if (!CheckOutputsNotLost(vRequested, strFailReason))
            return false;
    }

    wtxNew.fTimeReceivedIsTxTime = true;
    wtxNew.BindWallet(this);
    CMutableTransaction txNew;

    // Discourage fee sniping.
    //
    // For a large miner the value of the transactions in the best block and
    // the mempool can exceed the cost of deliberately attempting to mine two
    // blocks to orphan the current best block. By setting nLockTime such that
    // only the next block can include the transaction, we discourage this
    // practice as the height restricted and limited blocksize gives miners
    // considering fee sniping fewer options for pulling off this attack.
    //
    // A simple way to think about this is from the wallet's point of view we
    // always want the blockchain to move forward. By setting nLockTime this
    // way we're basically making the statement that we only want this
    // transaction to appear in the next block; we don't want to potentially
    // encourage reorgs by allowing transactions to appear at lower heights
    // than the next block in forks of the best chain.
    //
    // Of course, the subsidy is high enough, and transaction volume low
    // enough, that fee sniping isn't a problem yet, but by implementing a fix
    // now we ensure code won't be written that makes assumptions about
    // nLockTime that preclude a fix later.
    txNew.nLockTime = chainActive.Height();

    // Secondly occasionally randomly pick a nLockTime even further back, so
    // that transactions that are delayed after signing for whatever reason,
    // e.g. high-latency mix networks and some CoinJoin implementations, have
    // better privacy.
    if (GetRandInt(10) == 0)
        txNew.nLockTime = std::max(0, (int)txNew.nLockTime - GetRandInt(100));

    assert(txNew.nLockTime <= (unsigned int)chainActive.Height());
    assert(txNew.nLockTime < LOCKTIME_THRESHOLD);
    FeeCalculation feeCalc;
    CAmount nFeeNeeded;
    unsigned int nBytes;
    bool returnReservedKeyForPQChange = false;
    // Pins and returned signer RVN this wallet adds: change for display.
    std::vector<size_t> vInternalPQOuts;
    {
        std::set<CInputCoin> setCoins;

        std::set<CInputCoin> setAssets;
        LOCK2(cs_main, cs_wallet);
        {
            const int pqAssetActivationHeight =
                GetPQAssetActivationHeightForPrev(chainActive.Tip(), GetParams().GetConsensus());
            const bool pqAssetsActive = pqAssetActivationHeight >= 0 &&
                chainActive.Height() + 1 >= pqAssetActivationHeight;
            const auto tagPQAssetOutput = [&](CScript& script,
                                             const boost::optional<uint256>& program, int nVersion) {
                if (!pqAssetsActive)
                    return true;
                CScript tagged;
                if (!program || !BuildPQOnlyAssetScript(script, *program, tagged, nVersion)) {
                    strFailReason = _("Active PQ asset output requires a canonical PQ-only asset destination");
                    return false;
                }
                script = std::move(tagged);
                return true;
            };

            /** RVN START */
            std::vector<COutput> vAvailableCoins;
            std::map<std::string, std::vector<COutput> > mapAssetCoins;
            if (fTransferAsset || fReissueAsset || assetType == AssetType::SUB || assetType == AssetType::UNIQUE || assetType == AssetType::MSGCHANNEL || assetType == AssetType::SUB_QUALIFIER || assetType == AssetType::RESTRICTED)
                AvailableCoinsWithAssets(vAvailableCoins, mapAssetCoins, true, &coin_control);
            else
                AvailableCoins(vAvailableCoins, true, &coin_control);
            /** RVN END */
            // Create change script that will be used if we need change
            // TODO: pass in scriptChange instead of reservekey so
            // change transaction isn't always pay-to-raven-address
            CScript scriptChange;
            CScript assetScriptChange;

            // coin control: send change to custom address
            if (!boost::get<CNoDestination>(&coin_control.destChange)) {
                scriptChange = GetScriptForDestination(coin_control.destChange);
            } else {

                // no coin control: send change to newly generated address
                CKeyID keyID;
                if (!CreateNewChangeAddress(reservekey, keyID, strFailReason))
                    return false;

                scriptChange = GetScriptForDestination(keyID);
            }

            /** RVN START */
            const bool needsAssetChangeScript =
                fTransferAsset || fReissueAsset || assetType == AssetType::SUB ||
                assetType == AssetType::UNIQUE || assetType == AssetType::MSGCHANNEL ||
                assetType == AssetType::SUB_QUALIFIER || assetType == AssetType::RESTRICTED;

            if (!boost::get<CNoDestination>(&coin_control.assetDestChange)) {
                if (needsAssetChangeScript && !IsSupportedAssetDestination(coin_control.assetDestChange)) {
                    strFailReason = _("Asset change requires a legacy P2PKH address; RIP-25 witness-v2 protects native RVN only");
                    return false;
                }
                assetScriptChange = GetScriptForDestination(coin_control.assetDestChange);
            } else if (needsAssetChangeScript) {
                CTxDestination nativeChangeDestination;
                if (ExtractDestination(scriptChange, nativeChangeDestination) &&
                    IsSupportedAssetDestination(nativeChangeDestination)) {
                    assetScriptChange = scriptChange;
                } else {
                    CKeyID assetChangeKeyID;
                    if (!CreateNewChangeAddress(reservekey, assetChangeKeyID, strFailReason))
                        return false;
                    assetScriptChange = GetScriptForDestination(assetChangeKeyID);
                }
            } else {
                assetScriptChange = scriptChange;
            }
            /** RVN END */

            const CScript defaultScriptChange = scriptChange;
            CTxOut change_prototype_txout(0, scriptChange);
            size_t change_prototype_size = GetSerializeSize(change_prototype_txout, SER_DISK, 0);

            CFeeRate discard_rate = GetDiscardRate(::feeEstimator);
            nFeeRet = 0;
            bool pick_new_inputs = true;
            CAmount nValueIn = 0;
            std::map<std::string, CAmount> mapAssetsIn;
            // (witness version, program) of each post-quantum address the asset inputs need a signer from
            std::set<std::pair<int, uint256>> requiredAnchorPrograms;
            const bool fPinsEnforced = pqAssetsActive && ArePQPinsEnforced();
            const CAmount nPinAmount = GetPQPinAmount();
            // Native inputs added to sign for post-quantum asset inputs.
            std::set<CInputCoin> setPQSignerCoins;
            // Ordinary signer RVN returned to its address in full.
            std::vector<CTxOut> vSignerReturns;
            // Asset names spent only because a pin's whole batch had to move.
            std::set<std::string> setBatchOnlyAssets;
            // RVN reserved in the selection target for pins.
            CAmount nPinReserve = 0;

            const uint32_t nSequence = CTxIn::SEQUENCE_FINAL - 1;

            // Start with no fee and loop until there is enough fee
            while (true)
            {
                scriptChange = defaultScriptChange;
                nChangePosInOut = nChangePosRequest;
                txNew.vin.clear();
                txNew.vout.clear();
                wtxNew.fFromMe = true;
                bool fFirst = true;

                CAmount nValueToSelect = nValue + nPinReserve;

                if (nSubtractFeeFromAmount == 0)
                    nValueToSelect += nFeeRet;

                // vouts to the payees
                for (const auto& recipient : vecSend)
                {
                    CTxOut txout(recipient.nAmount, recipient.scriptPubKey);

                    if (pqAssetsActive && recipient.scriptPubKey.IsAssetScript()) {
                        uint256 program;
                        if (!GetPQAssetProgram(recipient.scriptPubKey, program)) {
                            strFailReason = _("Active PQ asset recipient is missing a canonical program");
                            return false;
                        }
                    }

                    /** RVN START */
                    // Check to see if you need to make an asset data outpoint OP_RVN_ASSET data
                    if (recipient.scriptPubKey.IsNullAssetTxDataScript(true)) {
                        assert(txout.nValue == 0);
                        txNew.vout.push_back(txout);
                        continue;
                    }
                    /** RVN END */

                    if (recipient.fSubtractFeeFromAmount)
                    {
                        assert(nSubtractFeeFromAmount != 0);
                        txout.nValue -= nFeeRet / nSubtractFeeFromAmount; // Subtract fee equally from each selected recipient

                        if (fFirst) // first receiver pays the remainder not divisible by output count
                        {
                            fFirst = false;
                            txout.nValue -= nFeeRet % nSubtractFeeFromAmount;
                        }
                    }

                    if (IsDust(txout, ::dustRelayFee) && !IsScriptTransferAsset(recipient.scriptPubKey) &&
                        !(txout.nValue > 0 && IsPQPinRecipient(vecSend, recipient.scriptPubKey))) /** RVN START */ /** RVN END */
                    {
                        if (recipient.fSubtractFeeFromAmount && nFeeRet > 0)
                        {
                            if (txout.nValue < 0)
                                strFailReason = _("The transaction amount is too small to pay the fee");
                            else
                                strFailReason = _("The transaction amount is too small to send after the fee has been deducted");
                        }
                        else {
                            strFailReason = _("Transaction amount too small");
                        }
                        return false;
                    }

                    txNew.vout.push_back(txout);
                }

                // Choose coins to use
                if (pick_new_inputs) {
                    nValueIn = 0;
                    setCoins.clear();
                    setPQSignerCoins.clear();
                    vSignerReturns.clear();
                    setBatchOnlyAssets.clear();
                    requiredAnchorPrograms.clear();
                    CAmount nSignerIn = 0;

                    /** RVN START */
                    if (AreAssetsDeployed()) {
                        setAssets.clear();
                        mapAssetsIn.clear();
                        if (!SelectAssets(mapAssetCoins, mapAssetValue, setAssets, mapAssetsIn)) {
                            strFailReason = _("Insufficient asset funds");
                            return false;
                        }

                        if (pqAssetsActive) {
                            for (const CInputCoin& asset : setAssets) {
                                const auto walletTx = mapWallet.find(asset.outpoint.hash);
                                if (walletTx == mapWallet.end()) {
                                    strFailReason = _("Selected asset input is missing from the wallet");
                                    return false;
                                }
                                const CBlockIndex* originBlock = nullptr;
                                const int depth = walletTx->second.GetDepthInMainChain(originBlock);
                                if (depth > 0 && originBlock &&
                                    originBlock->nHeight < pqAssetActivationHeight)
                                    continue;
                                uint256 program;
                                int nHolderVersion = 0;
                                if (!GetPQAssetProgramVersion(asset.txout.scriptPubKey, program, nHolderVersion)) {
                                    strFailReason = _("Active PQ asset input has no canonical program");
                                    return false;
                                }
                                if (nHolderVersion == 4) {
                                    strFailReason = _("Assets held by a P2AH move through spendassetauth");
                                    return false;
                                }
                                requiredAnchorPrograms.insert(std::make_pair(nHolderVersion == 3 ? 3 : 2, program));
                            }

                            // Each post-quantum address the asset inputs come from signs
                            // with one native input from that address:
                            //  1. ordinary RVN there, returned to the address in full so it
                            //     keeps a signer (dust-sized RVN is spent instead);
                            //  2. a pin whose remaining batch is already among the inputs:
                            //     it is freed and its RVN goes to change;
                            //  3. a pin together with all its remaining batch assets; the
                            //     assets not requested go back to the address.
                            for (const auto& required : requiredAnchorPrograms) {
                                const unsigned char nSignerVersion = static_cast<unsigned char>(required.first);
                                const uint256& program = required.second;
                                const auto atProgram = [&](const CScript& script) {
                                    unsigned char version = 0;
                                    uint256 native;
                                    return GetPQNativeProgram(script, version, native) &&
                                        version == nSignerVersion && native == program;
                                };

                                // Coin control may already name an input from the address.
                                bool fCovered = false;
                                if (coin_control.HasSelected()) {
                                    std::vector<COutPoint> vSelected;
                                    coin_control.ListSelected(vSelected);
                                    for (const COutPoint& outpoint : vSelected) {
                                        const auto it = mapWallet.find(outpoint.hash);
                                        if (it != mapWallet.end() && outpoint.n < it->second.tx->vout.size() &&
                                            atProgram(it->second.tx->vout[outpoint.n].scriptPubKey)) {
                                            fCovered = true;
                                            break;
                                        }
                                    }
                                }
                                if (fCovered)
                                    continue;

                                const COutput* signer = nullptr;
                                bool fReturnSigner = false;
                                std::vector<COutPoint> vBatchToMove;
                                std::set<COutPoint> assetInputs;
                                std::set<COutPoint> excluded;
                                for (const CInputCoin& asset : setAssets)
                                    assetInputs.insert(asset.outpoint);
                                for (const CInputCoin& coin : setPQSignerCoins)
                                    excluded.insert(coin.outpoint);
                                if (!ChoosePQSigner(vAvailableCoins, nSignerVersion, program, assetInputs, excluded,
                                                    &coin_control, signer, fReturnSigner, vBatchToMove)) {
                                    strFailReason = _("Protected asset input requires a funded matching PQ anchor");
                                    return false;
                                }
                                const CInputCoin signerCoin(signer->tx, signer->i);
                                setPQSignerCoins.insert(signerCoin);
                                nSignerIn += signerCoin.txout.nValue;
                                if (fReturnSigner)
                                    vSignerReturns.push_back(signerCoin.txout);
                                {
                                    // The whole remaining batch leaves with its pin.
                                    for (const COutPoint& asset : vBatchToMove) {
                                        const CInputCoin assetCoin(&mapWallet.at(asset.hash), asset.n);
                                        if (setAssets.count(assetCoin))
                                            continue;
                                        std::string strName;
                                        CAmount nAmount = 0;
                                        if (!GetAssetInfoFromScript(assetCoin.txout.scriptPubKey, strName, nAmount)) {
                                            strFailReason = _("Cannot read an asset of the pin's batch");
                                            return false;
                                        }
                                        setAssets.insert(assetCoin);
                                        mapAssetsIn[strName] += nAmount;
                                        if (!mapAssetValue.count(strName))
                                            setBatchOnlyAssets.insert(strName);
                                    }
                                }
                            }
                        }
                    }
                    /** RVN END */

                    // Signer inputs are not used to fund the payment.
                    std::vector<COutput> vSelectable;
                    vSelectable.reserve(vAvailableCoins.size());
                    for (const COutput& output : vAvailableCoins) {
                        if (!setPQSignerCoins.count(CInputCoin(output.tx, output.i)))
                            vSelectable.push_back(output);
                    }
                    if (!SelectCoins(vSelectable, nValueToSelect, setCoins, nValueIn, &coin_control))
                    {
                        strFailReason = _("Insufficient funds");
                        return false;
                    }
                    setCoins.insert(setPQSignerCoins.begin(), setPQSignerCoins.end());
                    nValueIn += nSignerIn;
                }

                change_prototype_txout.scriptPubKey = scriptChange;
                change_prototype_size = GetSerializeSize(change_prototype_txout, SER_DISK, 0);

                CAmount nChange = nValueIn - nValueToSelect + nPinReserve;
                for (const CTxOut& signerReturn : vSignerReturns)
                    nChange -= signerReturn.nValue;

                /** RVN START */
                if (AreAssetsDeployed()) {
                    // Add the change for the assets
                    // Every asset input name, including batch assets that only move
                    // because their pin signs: whatever is not paid out returns.
                    std::map<std::string, CAmount> mapAssetChange;
                    for (const auto& assetIn : mapAssetsIn) {
                        const auto requested = mapAssetValue.find(assetIn.first);
                        mapAssetChange.insert(std::make_pair(assetIn.first,
                            assetIn.second - (requested == mapAssetValue.end() ? 0 : requested->second)));
                    }

                    for (auto assetChange : mapAssetChange) {
                        if (assetChange.second > 0) {
                            if (pqAssetsActive) {
                                CTxDestination changeDestination;
                                uint256 changeProgram;
                                int nChangeVersion = 2;
                                bool foundChange = false;
                                // Batch assets nobody asked to move go back where they were.
                                if (!boost::get<CNoDestination>(&coin_control.assetDestChange) &&
                                    !setBatchOnlyAssets.count(assetChange.first)) {
                                    if (!IsSupportedAssetDestination(coin_control.assetDestChange) ||
                                        !coin_control.pqAssetChangeProgram) {
                                        strFailReason = _("Active PQ asset change requires a canonical PQ-only destination");
                                        return false;
                                    }
                                    changeDestination = coin_control.assetDestChange;
                                    changeProgram = *coin_control.pqAssetChangeProgram;
                                    nChangeVersion = coin_control.pqAssetChangeVersion;
                                    foundChange = true;
                                } else {
                                    for (const CInputCoin& asset : setAssets) {
                                        CAssetOutputEntry source;
                                        uint256 program;
                                        int nSourceVersion = 0;
                                        if (!GetAssetData(asset.txout.scriptPubKey, source) ||
                                            source.assetName != assetChange.first ||
                                            !GetPQAssetProgramVersion(asset.txout.scriptPubKey, program, nSourceVersion) ||
                                            !HasRequiredPQAssetKey(*this, asset.txout, 0, nullptr, pqAssetActivationHeight))
                                            continue;
                                        const auto walletTx = mapWallet.find(asset.outpoint.hash);
                                        if (walletTx == mapWallet.end())
                                            continue;
                                        const CBlockIndex* originBlock = nullptr;
                                        const int depth = walletTx->second.GetDepthInMainChain(originBlock);
                                        if (depth > 0 && originBlock &&
                                            originBlock->nHeight < pqAssetActivationHeight)
                                            continue;
                                        if (IsAssetNameAnRestricted(assetChange.first)) {
                                            CNullAssetTxVerifierString verifier;
                                            if (!passets->GetAssetVerifierStringIfExists(assetChange.first, verifier)) {
                                                strFailReason = _("Verifier string for restricted asset change not found");
                                                return false;
                                            }
                                            std::string verifierError;
                                            if (!ContextualCheckVerifierString(
                                                    passets, verifier.verifier_string,
                                                    EncodeDestination(source.destination), verifierError))
                                                continue;
                                        }
                                        changeDestination = source.destination;
                                        changeProgram = program;
                                        nChangeVersion = nSourceVersion == 3 ? 3 : 2;
                                        foundChange = true;
                                        break;
                                    }
                                }
                                if (!foundChange) {
                                    strFailReason = _("Active PQ asset change requires a protected source or explicit PQ change destination");
                                    return false;
                                }
                                if (IsAssetNameAnRestricted(assetChange.first)) {
                                    CNullAssetTxVerifierString verifier;
                                    if (!passets->GetAssetVerifierStringIfExists(assetChange.first, verifier) ||
                                        !ContextualCheckVerifierString(
                                            passets, verifier.verifier_string,
                                            EncodeDestination(changeDestination), strFailReason))
                                        return false;
                                }
                                CScript scriptAssetChange = GetScriptForDestination(changeDestination);
                                CAssetTransfer assetTransfer(assetChange.first, assetChange.second);
                                assetTransfer.ConstructTransaction(scriptAssetChange);
                                CScript tagged;
                                if (!BuildPQOnlyAssetScript(scriptAssetChange, changeProgram, tagged, nChangeVersion)) {
                                    strFailReason = _("Could not construct canonical PQ asset change");
                                    return false;
                                }
                                txNew.vout.emplace_back(0, tagged);
                                continue;
                            }
                            if (IsAssetNameAnRestricted(assetChange.first))
                            {
                                // Get the verifier string for the restricted asset
                                CNullAssetTxVerifierString verifier;
                                if (!passets->GetAssetVerifierStringIfExists(assetChange.first, verifier)) {
                                    strFailReason = _("Verifier String for asset trasnfer, not found");
                                    return false;
                                }

                                // Get the change address
                                CTxDestination dest;
                                if (!ExtractDestination(assetScriptChange, dest)) {
                                    strFailReason = _("Failed to extract destination from change script");
                                    return false;
                                }

                                std::string change_address = EncodeDestination(dest);
                                bool fFoundValueChangeAddress = false;
                                // Check the verifier string against the change address, if it fails, we will try to send the change back to the same input that created this transaction
                                if (!ContextualCheckVerifierString(passets, verifier.verifier_string, change_address, strFailReason)) {
                                    // Loop through all assets that are inputs into the transaction
                                    for (auto asset: setAssets) {
                                        if (asset.txout.scriptPubKey.IsAssetScript()) {
                                            CAssetOutputEntry outputData;
                                            if (!GetAssetData(asset.txout.scriptPubKey, outputData)) {
                                                strFailReason = _("Failed to get asset data from script");
                                                return false;
                                            }

                                            // If the asset names don't match, continue through the set of assets
                                            if (outputData.assetName != assetChange.first)
                                                continue;

                                            std::string check_address = EncodeDestination(outputData.destination);

                                            if (ContextualCheckVerifierString(passets, verifier.verifier_string, check_address, strFailReason)) {
                                                fFoundValueChangeAddress = true;

                                                CScript scriptAssetChange = GetScriptForDestination(outputData.destination);
                                                CAssetTransfer assetTransfer(assetChange.first, assetChange.second);

                                                assetTransfer.ConstructTransaction(scriptAssetChange);
                                                if (!tagPQAssetOutput(scriptAssetChange, coin_control.pqAssetChangeProgram, 2))
                                                    return false;
                                                CTxOut newAssetTxOut(0, scriptAssetChange);

                                                txNew.vout.emplace_back(newAssetTxOut);
                                                break;
                                            }
                                        }
                                    }
                                } else  {
                                    fFoundValueChangeAddress = true;
                                    CScript scriptAssetChange = assetScriptChange;
                                    CAssetTransfer assetTransfer(assetChange.first, assetChange.second);

                                    assetTransfer.ConstructTransaction(scriptAssetChange);
                                    if (!tagPQAssetOutput(scriptAssetChange, coin_control.pqAssetChangeProgram, 2))
                                        return false;
                                    CTxOut newAssetTxOut(0, scriptAssetChange);

                                    txNew.vout.emplace_back(newAssetTxOut);
                                }
                                if (!fFoundValueChangeAddress) {
                                    strFailReason = _("Failed to find restricted asset change address from inputs");
                                    return false;
                                }
                            } else {
                                CScript scriptAssetChange = assetScriptChange;
                                CAssetTransfer assetTransfer(assetChange.first, assetChange.second);

                                assetTransfer.ConstructTransaction(scriptAssetChange);
                                if (!tagPQAssetOutput(scriptAssetChange, coin_control.pqAssetChangeProgram, 2))
                                    return false;
                                CTxOut newAssetTxOut(0, scriptAssetChange);

                                txNew.vout.emplace_back(newAssetTxOut);
                            }
                        }
                    }
                }
                /** RVN END */

                // Post-quantum pins (RIP-25): every post-quantum address this
                // transaction pays an asset to needs RVN from it, and the first
                // such output is the pin. Pins come out of change; returned
                // signer RVN goes after them so it stays ordinary.
                vInternalPQOuts.clear();
                std::set<PQProgramKey> setPinnedPrograms;
                std::vector<CTxOut> vPins;
                if (fPinsEnforced) {
                    std::set<PQProgramKey> extraHolders;
                    if ((fNewAsset || fReissueAsset) && coin_control.pqAssetDestinationProgram &&
                        (coin_control.pqAssetDestinationVersion == 2 || coin_control.pqAssetDestinationVersion == 3))
                        extraHolders.insert(std::make_pair(static_cast<unsigned char>(coin_control.pqAssetDestinationVersion),
                                                           *coin_control.pqAssetDestinationProgram));
                    vPins = MissingPQPins(txNew.vout, extraHolders, nPinAmount);
                    CAmount nPinsNeeded = 0;
                    for (const CTxOut& pin : vPins)
                        nPinsNeeded += pin.nValue;
                    if (nPinsNeeded > nPinReserve) {
                        // Select again with the pins' RVN in the target.
                        nPinReserve = nPinsNeeded;
                        pick_new_inputs = true;
                        continue;
                    }
                    nChange -= nPinsNeeded;
                    for (const CTxOut& out : txNew.vout) {
                        unsigned char version = 0;
                        uint256 program;
                        if (GetPQAssetHolderProgram(out.scriptPubKey, version, program))
                            setPinnedPrograms.insert(std::make_pair(version, program));
                    }
                    setPinnedPrograms.insert(extraHolders.begin(), extraHolders.end());
                }
                {
                    // Pins, then returned signers, go in front of any issue, owner or
                    // reissue output a caller (fundrawtransaction) placed: those
                    // must stay last.
                    std::vector<CTxOut> vInternal = vPins;
                    vInternal.insert(vInternal.end(), vSignerReturns.begin(), vSignerReturns.end());
                    const auto insertAt = std::find_if(txNew.vout.begin(), txNew.vout.end(), [](const CTxOut& out) {
                        int nType = 0;
                        bool fIsOwner = false;
                        return out.scriptPubKey.IsAssetScript(nType, fIsOwner) && nType != TX_TRANSFER_ASSET;
                    });
                    const size_t nInsert = insertAt - txNew.vout.begin();
                    txNew.vout.insert(insertAt, vInternal.begin(), vInternal.end());
                    for (size_t i = 0; i < vInternal.size(); ++i)
                        vInternalPQOuts.push_back(nInsert + i);
                }

                if (nChange > 0)
                {
                    // Fill a vout to ourself
                    CTxOut newTxOut(nChange, scriptChange);

                    // Never create dust outputs; if we would, just
                    // add the dust to the fee.
                    if (IsDust(newTxOut, discard_rate))
                    {
                        nChangePosInOut = -1;
                        nFeeRet += nChange;
                    }
                    else
                    {
                        if (nChangePosInOut == -1)
                        {
                            // Insert change txn at random position:
                            nChangePosInOut = GetRandInt(txNew.vout.size()+1);
                        }
                        else if ((unsigned int)nChangePosInOut > txNew.vout.size())
                        {
                            strFailReason = _("Change index out of range");
                            return false;
                        }
                        // Change to a post-quantum address that receives an asset
                        // here must not come before that address's pin.
                        {
                            unsigned char version = 0;
                            uint256 program;
                            if (GetPQNativeProgram(scriptChange, version, program) &&
                                setPinnedPrograms.count(std::make_pair(version, program)))
                                nChangePosInOut = std::find_if(txNew.vout.begin(), txNew.vout.end(), [](const CTxOut& out) {
                                    int nType = 0;
                                    bool fIsOwner = false;
                                    return out.scriptPubKey.IsAssetScript(nType, fIsOwner) && nType != TX_TRANSFER_ASSET;
                                }) - txNew.vout.begin();
                        }

                        std::vector<CTxOut>::iterator position = txNew.vout.begin()+nChangePosInOut;
                        txNew.vout.insert(position, newTxOut);
                        for (size_t& nPos : vInternalPQOuts) {
                            if (static_cast<size_t>(nChangePosInOut) <= nPos)
                                ++nPos;
                        }
                    }
                } else {
                    nChangePosInOut = -1;
                }

                /** RVN START */
                if (AreAssetsDeployed()) {
                    if (fNewAsset) {
                        for (auto asset : assets) {
                            // Create the owner token output for non-unique assets
                            if (assetType != AssetType::UNIQUE && assetType != AssetType::MSGCHANNEL && assetType != AssetType::QUALIFIER && assetType != AssetType::SUB_QUALIFIER && assetType != AssetType::RESTRICTED) {
                                CScript ownerScript = GetScriptForDestination(destination);
                                asset.ConstructOwnerTransaction(ownerScript);
                                if (!tagPQAssetOutput(ownerScript, coin_control.pqAssetDestinationProgram, coin_control.pqAssetDestinationVersion))
                                    return false;
                                CTxOut ownerTxOut(0, ownerScript);
                                txNew.vout.push_back(ownerTxOut);
                            }

                            // Create the asset transaction and push it back so it is the last CTxOut in the transaction
                            CScript scriptPubKey = GetScriptForDestination(destination);
                            asset.ConstructTransaction(scriptPubKey);
                            if (!tagPQAssetOutput(scriptPubKey, coin_control.pqAssetDestinationProgram, coin_control.pqAssetDestinationVersion))
                                return false;
                            CTxOut newTxOut(0, scriptPubKey);
                            txNew.vout.push_back(newTxOut);
                        }
                    } else if (fReissueAsset) {
                        // Create the asset transaction and push it back so it is the last CTxOut in the transaction
                        CScript reissueScript = GetScriptForDestination(destination);

                        // Create the scriptPubKeys for the reissue data, and that owner asset
                        reissueAsset.ConstructTransaction(reissueScript);
                        if (!tagPQAssetOutput(reissueScript, coin_control.pqAssetDestinationProgram, coin_control.pqAssetDestinationVersion))
                            return false;

                        CTxOut reissueTxOut(0, reissueScript);
                        txNew.vout.push_back(reissueTxOut);
                    }
                }
                /** RVN END */

                // Fill vin
                //
                // Note how the sequence number is set to non-maxint so that
                // the nLockTime set above actually works.
                //
                // BIP125 defines opt-in RBF as any nSequence < maxint-1, so
                // we use the highest possible value in that range (maxint-2)
                // to avoid conflicting with other possible uses of nSequence,
                // and in the spirit of "smallest possible change from prior
                // behavior."
                for (const auto& coin : setCoins)
                    txNew.vin.push_back(CTxIn(coin.outpoint,CScript(),
                                              nSequence));

                /** RVN START */
                if (AreAssetsDeployed()) {
                    for (const auto &asset : setAssets)
                        txNew.vin.push_back(CTxIn(asset.outpoint, CScript(),
                                                  nSequence));
                }
                /** RVN END */

                // Add the new asset inputs into the tempSet so the dummysigntx will add the correct amount of sigsß
                std::set<CInputCoin> tempSet = setCoins;
                tempSet.insert(setAssets.begin(), setAssets.end());

                if (!CheckOutputsNotLost(txNew.vout, strFailReason))
                    return false;
                if (!AppendAuthChainCarrier(txNew.vout, strFailReason))
                    return false;

                // Fill in dummy signatures for fee calculation.
                DummySignTx(txNew, tempSet);

                nBytes = GetVirtualTransactionSize(txNew);

                // Remove scriptSigs to eliminate the fee calculation dummy signatures
                for (auto& vin : txNew.vin) {
                    vin.scriptSig = CScript();
                    vin.scriptWitness.SetNull();
                }

                nFeeNeeded = GetMinimumFee(nBytes, coin_control, ::mempool, ::feeEstimator, &feeCalc);

                // If we made it here and we aren't even able to meet the relay fee on the next pass, give up
                // because we must be at the maximum allowed fee.
                if (nFeeNeeded < ::minRelayTxFee.GetFee(nBytes))
                {
                    strFailReason = _("Transaction too large for fee policy");
                    return false;
                }

                if (nFeeRet >= nFeeNeeded) {
                    // Reduce fee to only the needed amount if possible. This
                    // prevents potential overpayment in fees if the coins
                    // selected to meet nFeeNeeded result in a transaction that
                    // requires less fee than the prior iteration.

                    // If we have no change and a big enough excess fee, then
                    // try to construct transaction again only without picking
                    // new inputs. We now know we only need the smaller fee
                    // (because of reduced tx size) and so we should add a
                    // change output. Only try this once.
                    if (nChangePosInOut == -1 && nSubtractFeeFromAmount == 0 && pick_new_inputs) {
                        unsigned int tx_size_with_change = nBytes + change_prototype_size + 2; // Add 2 as a buffer in case increasing # of outputs changes compact size
                        CAmount fee_needed_with_change = GetMinimumFee(tx_size_with_change, coin_control, ::mempool, ::feeEstimator, nullptr);
                        CAmount minimum_value_for_change = GetDustThreshold(change_prototype_txout, discard_rate);
                        if (nFeeRet >= fee_needed_with_change + minimum_value_for_change) {
                            pick_new_inputs = false;
                            nFeeRet = fee_needed_with_change;
                            continue;
                        }
                    }

                    // If we have change output already, just increase it
                    if (nFeeRet > nFeeNeeded && nChangePosInOut != -1 && nSubtractFeeFromAmount == 0) {
                        CAmount extraFeePaid = nFeeRet - nFeeNeeded;
                        std::vector<CTxOut>::iterator change_position = txNew.vout.begin()+nChangePosInOut;
                        change_position->nValue += extraFeePaid;
                        nFeeRet -= extraFeePaid;
                    }
                    break; // Done, enough fee included.
                }
                else if (!pick_new_inputs) {
                    // This shouldn't happen, we should have had enough excess
                    // fee to pay for the new output and still meet nFeeNeeded
                    // Or we should have just subtracted fee from recipients and
                    // nFeeNeeded should not have changed
                    strFailReason = _("Transaction fee and change calculation failed");
                    return false;
                }

                // Try to reduce change to include necessary fee
                if (nChangePosInOut != -1 && nSubtractFeeFromAmount == 0) {
                    CAmount additionalFeeNeeded = nFeeNeeded - nFeeRet;
                    std::vector<CTxOut>::iterator change_position = txNew.vout.begin()+nChangePosInOut;
                    // Only reduce change if remaining amount is still a large enough output.
                    if (change_position->nValue >= MIN_FINAL_CHANGE + additionalFeeNeeded) {
                        change_position->nValue -= additionalFeeNeeded;
                        nFeeRet += additionalFeeNeeded;
                        break; // Done, able to increase fee from change
                    }
                }

                // If subtracting fee from recipients, we now know what fee we
                // need to subtract, we have no reason to reselect inputs
                if (nSubtractFeeFromAmount > 0) {
                    pick_new_inputs = false;
                }

                // Include more fee and try again.
                nFeeRet = nFeeNeeded;
                continue;
            }
            returnReservedKeyForPQChange = false;
        }

        if (nChangePosInOut == -1 || returnReservedKeyForPQChange)
            reservekey.ReturnKey();

        // The fee calculation above relies on the deterministic set order.
        // Shuffle only after sizing so the transaction does not fingerprint the
        // wallet's coin ordering.
        std::vector<CInputCoin> selected_coins;
        selected_coins.reserve(setCoins.size() + setAssets.size());
        selected_coins.insert(selected_coins.end(), setCoins.begin(), setCoins.end());
        selected_coins.insert(selected_coins.end(), setAssets.begin(), setAssets.end());
        Shuffle(selected_coins.begin(), selected_coins.end(), FastRandomContext());

        // Same non-final sequence the fee loop used, so nLockTime stays enforced
        // and the transaction size matches the fee estimate.
        const uint32_t nSelectedSequence = CTxIn::SEQUENCE_FINAL - 1;
        txNew.vin.clear();
        for (const auto& coin : selected_coins)
            txNew.vin.push_back(CTxIn(coin.outpoint, CScript(), nSelectedSequence));

        if (sign)
        {
            CTransaction txNewConst(txNew);
            int nIn = 0;
            for (const auto& coin : selected_coins)
            {
                const CScript& scriptPubKey = coin.txout.scriptPubKey;
                SignatureData sigdata;

                if (!ProduceSignature(TransactionSignatureCreator(
                                          this, &txNewConst, nIn,
                                          coin.txout.nValue, SIGHASH_ALL,
                                          GetParams().GetConsensus().pqSignatureContext),
                                      scriptPubKey, sigdata))
                {
                    strFailReason = _("Signing transaction failed");
                    return false;
                } else {
                    UpdateTransaction(txNew, nIn, sigdata);
                }

                nIn++;
            }
        }

        // Record the pins and returned signer RVN this wallet added. Their
        // address is a published receive address, so address-book heuristics
        // cannot identify this change safely after a wallet reload.
        wtxNew.mapValue.erase(PQ_ASSET_ANCHOR_CHANGE_VOUT_KEY);
        {
            std::string strInternal;
            for (size_t nPos : vInternalPQOuts) {
                if (nPos >= txNew.vout.size() || txNew.vout[nPos].nValue <= 0 ||
                    !IsPQWitnessV2Program(txNew.vout[nPos].scriptPubKey))
                    continue;
                strInternal += (strInternal.empty() ? "" : ",") + std::to_string(nPos);
            }
            if (!strInternal.empty())
                wtxNew.mapValue[PQ_ASSET_ANCHOR_CHANGE_VOUT_KEY] = strInternal;
        }

        // Embed the constructed transaction data in wtxNew.
        wtxNew.SetTx(MakeTransactionRef(std::move(txNew)));

        // Limit size
        if (GetTransactionWeight(wtxNew) >= MAX_STANDARD_TX_WEIGHT)
        {
            strFailReason = _("Transaction too large");
            return false;
        }
    }

    if (gArgs.GetBoolArg("-walletrejectlongchains", DEFAULT_WALLET_REJECT_LONG_CHAINS)) {
        // Lastly, ensure this tx will pass the mempool's chain limits
        LockPoints lp;
        CTxMemPoolEntry entry(wtxNew.tx, 0, 0, 0, false, 0, lp);
        CTxMemPool::setEntries setAncestors;
        size_t nLimitAncestors = gArgs.GetArg("-limitancestorcount", DEFAULT_ANCESTOR_LIMIT);
        size_t nLimitAncestorSize = gArgs.GetArg("-limitancestorsize", DEFAULT_ANCESTOR_SIZE_LIMIT)*1000;
        size_t nLimitDescendants = gArgs.GetArg("-limitdescendantcount", DEFAULT_DESCENDANT_LIMIT);
        size_t nLimitDescendantSize = gArgs.GetArg("-limitdescendantsize", DEFAULT_DESCENDANT_SIZE_LIMIT)*1000;
        std::string errString;
        if (!mempool.CalculateMemPoolAncestors(entry, setAncestors, nLimitAncestors, nLimitAncestorSize, nLimitDescendants, nLimitDescendantSize, errString)) {
            strFailReason = _("Transaction has too long of a mempool chain");
            return false;
        }
    }

    LogPrintf("Fee Calculation: Fee:%d Bytes:%u Needed:%d Tgt:%d (requested %d) Reason:\"%s\" Decay %.5f: Estimation: (%g - %g) %.2f%% %.1f/(%.1f %d mem %.1f out) Fail: (%g - %g) %.2f%% %.1f/(%.1f %d mem %.1f out)\n",
              nFeeRet, nBytes, nFeeNeeded, feeCalc.returnedTarget, feeCalc.desiredTarget, StringForFeeReason(feeCalc.reason), feeCalc.est.decay,
              feeCalc.est.pass.start, feeCalc.est.pass.end,
              100 * feeCalc.est.pass.withinTarget / (feeCalc.est.pass.totalConfirmed + feeCalc.est.pass.inMempool + feeCalc.est.pass.leftMempool),
              feeCalc.est.pass.withinTarget, feeCalc.est.pass.totalConfirmed, feeCalc.est.pass.inMempool, feeCalc.est.pass.leftMempool,
              feeCalc.est.fail.start, feeCalc.est.fail.end,
              100 * feeCalc.est.fail.withinTarget / (feeCalc.est.fail.totalConfirmed + feeCalc.est.fail.inMempool + feeCalc.est.fail.leftMempool),
              feeCalc.est.fail.withinTarget, feeCalc.est.fail.totalConfirmed, feeCalc.est.fail.inMempool, feeCalc.est.fail.leftMempool);
    return true;
}

/**
 * Call after CreateTransaction unless you want to abort
 */
bool CWallet::CommitTransaction(CWalletTx& wtxNew, CReserveKey& reservekey, CConnman* connman, CValidationState& state)
{
    {
        LOCK2(cs_main, cs_wallet);
        if (fEncryptionRewritePending)
            return false;
        LogPrintf("CommitTransaction:\n%s", wtxNew.tx->ToString());
        {
            // Take key pair from key pool so it won't be used again
            reservekey.KeepKey();

            // Add tx to wallet, because if it has change it's also ours,
            // otherwise just for transaction history.
            AddToWallet(wtxNew);

            // Notify that old coins are spent
            for (const CTxIn& txin : wtxNew.tx->vin)
            {
                CWalletTx &coin = mapWallet[txin.prevout.hash];
                coin.BindWallet(this);
                NotifyTransactionChanged(this, coin.GetHash(), CT_UPDATED);
            }
        }

        if (fBroadcastTransactions)
        {
            // Broadcast
            if (!wtxNew.AcceptToMemoryPool(maxTxFee, state)) {
                LogPrintf("CommitTransaction(): Transaction cannot be broadcast immediately, %s\n", state.GetRejectReason());
                // TODO: if we expect the failure to be long term or permanent, instead delete wtx from the wallet and return failure.
                AbandonTransaction(wtxNew.tx->GetHash());
                return false;
            } else {
                wtxNew.RelayWalletTransaction(connman);
            }
        }
    }
    return true;
}

void CWallet::ListAccountCreditDebit(const std::string& strAccount, std::list<CAccountingEntry>& entries) {
    CWalletDB walletdb(*dbw);
    return walletdb.ListAccountCreditDebit(strAccount, entries);
}

bool CWallet::AddAccountingEntry(const CAccountingEntry& acentry)
{
    CWalletDB walletdb(*dbw);

    return AddAccountingEntry(acentry, &walletdb);
}

bool CWallet::AddAccountingEntry(const CAccountingEntry& acentry, CWalletDB *pwalletdb)
{
    if (!pwalletdb->WriteAccountingEntry(++nAccountingEntryNumber, acentry)) {
        return false;
    }

    laccentries.push_back(acentry);
    CAccountingEntry & entry = laccentries.back();
    wtxOrdered.insert(std::make_pair(entry.nOrderPos, TxPair(nullptr, &entry)));

    return true;
}

bool CWallet::IsFirstRun()
{
    LOCK(cs_wallet);
    LOCK(cs_KeyStore);
    return mapKeys.empty() && mapCryptedKeys.empty() &&
           mapPQKeys.empty() && mapCryptedPQKeys.empty() && mapPQPubKeys.empty() &&
           mapWatchKeys.empty() && setWatchOnly.empty() && mapScripts.empty() &&
           mapMasterKeys.empty() && !IsCrypted() && !IsHDEnabled() && nWordHash.IsNull() &&
           vchWords.empty() && vchPassphrase.empty() && g_vchSeed.empty() &&
           vchCryptedBip39Words.empty() && vchCryptedBip39Passphrase.empty() &&
           vchCryptedBip39VchSeed.empty();
}

DBErrors CWallet::LoadWallet(bool& fFirstRunRet)
{
    return LoadWallet(fFirstRunRet, true);
}

DBErrors CWallet::LoadWallet(bool& fFirstRunRet, bool notifyLoad)
{
    LOCK2(cs_main, cs_wallet);

    fFirstRunRet = false;
    DBErrors nLoadWalletRet = CWalletDB(*dbw,"cr+").LoadWallet(this);
    const bool rewriteHadNoncriticalErrors =
        nLoadWalletRet == DB_NEED_REWRITE_ENCRYPTION_NONCRITICAL;
    if (nLoadWalletRet == DB_NEED_REWRITE_ENCRYPTION ||
        rewriteHadNoncriticalErrors)
    {
        if (!CompleteEncryptionRewrite())
            return rewriteHadNoncriticalErrors
                ? DB_NEED_REWRITE_ENCRYPTION_NONCRITICAL
                : DB_NEED_REWRITE_ENCRYPTION;
        nLoadWalletRet = rewriteHadNoncriticalErrors
            ? DB_NONCRITICAL_ERROR
            : DB_LOAD_OK;
    }
    if (nLoadWalletRet == DB_NEED_REWRITE)
    {
        if (dbw->Rewrite("\x04pool"))
        {
            setInternalKeyPool.clear();
            setExternalKeyPool.clear();
            m_pool_key_to_index.clear();
            // Note: can't top-up keypool here, because wallet is locked.
            // User will be prompted to unlock wallet the next operation
            // that requires a new key.
        }
    }

    // Use the single authoritative predicate so HD, BIP39, and PQ-only
    // recovery state can never be mistaken for a newly created wallet.
    fFirstRunRet = IsFirstRun();

    if (nLoadWalletRet != DB_LOAD_OK)
        return nLoadWalletRet;

    if (!MigrateLegacyBip39SeedId(*this))
        return DB_LOAD_FAIL;

    if (notifyLoad)
        uiInterface.LoadWallet(this);

    return DB_LOAD_OK;
}

DBErrors CWallet::ZapSelectTx(std::vector<uint256>& vHashIn, std::vector<uint256>& vHashOut)
{
    AssertLockHeld(cs_wallet); // mapWallet
    DBErrors nZapSelectTxRet = CWalletDB(*dbw,"cr+").ZapSelectTx(vHashIn, vHashOut);
    for (uint256 hash : vHashOut)
        mapWallet.erase(hash);

    if (nZapSelectTxRet == DB_NEED_REWRITE)
    {
        if (dbw->Rewrite("\x04pool"))
        {
            setInternalKeyPool.clear();
            setExternalKeyPool.clear();
            m_pool_key_to_index.clear();
            // Note: can't top-up keypool here, because wallet is locked.
            // User will be prompted to unlock wallet the next operation
            // that requires a new key.
        }
    }

    if (nZapSelectTxRet != DB_LOAD_OK)
        return nZapSelectTxRet;

    MarkDirty();

    return DB_LOAD_OK;

}

DBErrors CWallet::ZapWalletTx(std::vector<CWalletTx>& vWtx)
{
    DBErrors nZapWalletTxRet = CWalletDB(*dbw,"cr+").ZapWalletTx(vWtx);
    if (nZapWalletTxRet == DB_NEED_REWRITE)
    {
        if (dbw->Rewrite("\x04pool"))
        {
            LOCK(cs_wallet);
            setInternalKeyPool.clear();
            setExternalKeyPool.clear();
            m_pool_key_to_index.clear();
            // Note: can't top-up keypool here, because wallet is locked.
            // User will be prompted to unlock wallet the next operation
            // that requires a new key.
        }
    }

    if (nZapWalletTxRet != DB_LOAD_OK)
        return nZapWalletTxRet;

    return DB_LOAD_OK;
}


bool CWallet::SetAddressBook(const CTxDestination& address, const std::string& strName, const std::string& strPurpose)
{
    bool fUpdated = false;
    {
        LOCK(cs_wallet); // mapAddressBook
        std::map<CTxDestination, CAddressBookData>::iterator mi = mapAddressBook.find(address);
        fUpdated = mi != mapAddressBook.end();
        mapAddressBook[address].name = strName;
        if (!strPurpose.empty()) /* update purpose only if requested */
            mapAddressBook[address].purpose = strPurpose;
    }
    NotifyAddressBookChanged(this, address, strName, ::IsMine(*this, address) != ISMINE_NO,
                             strPurpose, (fUpdated ? CT_UPDATED : CT_NEW) );
    if (!strPurpose.empty() && !CWalletDB(*dbw).WritePurpose(EncodeDestination(address), strPurpose))
        return false;
    return CWalletDB(*dbw).WriteName(EncodeDestination(address), strName);
}

bool CWallet::DelAddressBook(const CTxDestination& address)
{
    {
        LOCK(cs_wallet); // mapAddressBook

        // Delete destdata tuples associated with address
        std::string strAddress = EncodeDestination(address);
        for (const std::pair<std::string, std::string> &item : mapAddressBook[address].destdata)
        {
            CWalletDB(*dbw).EraseDestData(strAddress, item.first);
        }
        mapAddressBook.erase(address);
    }

    NotifyAddressBookChanged(this, address, "", ::IsMine(*this, address) != ISMINE_NO, "", CT_DELETED);

    CWalletDB(*dbw).ErasePurpose(EncodeDestination(address));
    return CWalletDB(*dbw).EraseName(EncodeDestination(address));
}

const std::string& CWallet::GetAccountName(const CScript& scriptPubKey) const
{
    CTxDestination address;
    if (ExtractDestination(scriptPubKey, address) && !scriptPubKey.IsUnspendable()) {
        auto mi = mapAddressBook.find(address);
        if (mi != mapAddressBook.end()) {
            return mi->second.name;
        }
    }
    // A scriptPubKey that doesn't have an entry in the address book is
    // associated with the default account ("").
    const static std::string DEFAULT_ACCOUNT_NAME;
    return DEFAULT_ACCOUNT_NAME;
}

/**
 * Mark old keypool keys as used,
 * and generate all new keys
 */
bool CWallet::NewKeyPoolInternal(bool allowEncryptionRewritePending)
{
    {
        LOCK(cs_wallet);
        if (fEncryptionRewritePending && !allowEncryptionRewritePending)
            return false;
        CWalletDB walletdb(*dbw);

        for (int64_t nIndex : setInternalKeyPool) {
            walletdb.ErasePool(nIndex);
        }
        setInternalKeyPool.clear();

        for (int64_t nIndex : setExternalKeyPool) {
            walletdb.ErasePool(nIndex);
        }
        setExternalKeyPool.clear();

        m_pool_key_to_index.clear();

        if (!TopUpKeyPoolInternal(0, allowEncryptionRewritePending)) {
            return false;
        }
        LogPrintf("CWallet::NewKeyPool rewrote keypool\n");
    }
    return true;
}

bool CWallet::NewKeyPool()
{
    return NewKeyPoolInternal(false);
}

size_t CWallet::KeypoolCountExternalKeys()
{
    AssertLockHeld(cs_wallet); // setExternalKeyPool
    return setExternalKeyPool.size();
}

void CWallet::LoadKeyPool(int64_t nIndex, const CKeyPool &keypool)
{
    AssertLockHeld(cs_wallet);
    if (keypool.fInternal) {
        setInternalKeyPool.insert(nIndex);
    } else {
        setExternalKeyPool.insert(nIndex);
    }
    m_max_keypool_index = std::max(m_max_keypool_index, nIndex);
    m_pool_key_to_index[keypool.vchPubKey.GetID()] = nIndex;

    // If no metadata exists yet, create a default with the pool key's
    // creation time. Note that this may be overwritten by actually
    // stored metadata for that key later, which is fine.
    CKeyID keyid = keypool.vchPubKey.GetID();
    if (mapKeyMetadata.count(keyid) == 0)
        mapKeyMetadata[keyid] = CKeyMetadata(keypool.nTime);
}

bool CWallet::TopUpKeyPoolInternal(
    unsigned int kpSize, bool allowEncryptionRewritePending,
    CWalletDB* pwalletdb)
{
    {
        LOCK(cs_wallet);

        if (fEncryptionRewritePending && !allowEncryptionRewritePending)
            return false;

        if (IsLocked())
            return false;

        // Refuse before touching the keypool index or HD counters. A recovered
        // BIP44 chain without its seed must never fall back to empty-seed BIP32.
        if (IsBip44Enabled() && !HasValidBip39Seed())
            throw std::runtime_error(std::string(__func__) + ": invalid BIP39 seed");

        // Top up key pool
        unsigned int nTargetSize;
        if (kpSize > 0)
            nTargetSize = kpSize;
        else
            nTargetSize = std::max(gArgs.GetArg("-keypool", DEFAULT_KEYPOOL_SIZE), (int64_t) 0);

        // count amount of available keys (internal, external)
        // make sure the keypool of external and internal keys fits the user selected target (-keypool)
        int64_t missingExternal = std::max(std::max((int64_t) nTargetSize, (int64_t) 1) - (int64_t)setExternalKeyPool.size(), (int64_t) 0);
        int64_t missingInternal = std::max(std::max((int64_t) nTargetSize, (int64_t) 1) - (int64_t)setInternalKeyPool.size(), (int64_t) 0);

        if (!IsHDEnabled() || !CanSupportFeature(FEATURE_HD_SPLIT))
        {
            // don't create extra internal keys
            missingInternal = 0;
        }
        bool internal = false;
        std::unique_ptr<CWalletDB> ownedWalletdb;
        if (!pwalletdb) {
            ownedWalletdb.reset(new CWalletDB(*dbw));
            pwalletdb = ownedWalletdb.get();
        }
        for (int64_t i = missingInternal + missingExternal; i--;)
        {
            if (i < missingInternal) {
                internal = true;
            }

            assert(m_max_keypool_index < std::numeric_limits<int64_t>::max()); // How in the hell did you use so many keys?
            int64_t index = ++m_max_keypool_index;

            CPubKey pubkey(GenerateNewKey(*pwalletdb, internal));
            if (!pwalletdb->WritePool(index, CKeyPool(pubkey, internal))) {
                throw std::runtime_error(std::string(__func__) + ": writing generated key failed");
            }

            if (internal) {
                setInternalKeyPool.insert(index);
            } else {
                setExternalKeyPool.insert(index);
            }
            m_pool_key_to_index[pubkey.GetID()] = index;
        }
        if (missingInternal + missingExternal > 0) {
            LogPrintf("keypool added %d keys (%d internal), size=%u (%u internal)\n", missingInternal + missingExternal, missingInternal, setInternalKeyPool.size() + setExternalKeyPool.size(), setInternalKeyPool.size());
        }
    }
    return true;
}

bool CWallet::TopUpKeyPool(unsigned int kpSize)
{
    return TopUpKeyPoolInternal(kpSize, false);
}

void CWallet::ReserveKeyFromKeyPool(int64_t& nIndex, CKeyPool& keypool, bool fRequestedInternal)
{
    nIndex = -1;
    keypool.vchPubKey = CPubKey();
    {
        LOCK(cs_wallet);

        if (fEncryptionRewritePending)
            return;

        if (!IsLocked())
            TopUpKeyPool();

        bool fReturningInternal = IsHDEnabled() && CanSupportFeature(FEATURE_HD_SPLIT) && fRequestedInternal;
        std::set<int64_t>& setKeyPool = fReturningInternal ? setInternalKeyPool : setExternalKeyPool;

        // Get the oldest key
        if(setKeyPool.empty())
            return;

        CWalletDB walletdb(*dbw);

        auto it = setKeyPool.begin();
        nIndex = *it;
        setKeyPool.erase(it);
        if (!walletdb.ReadPool(nIndex, keypool)) {
            throw std::runtime_error(std::string(__func__) + ": read failed");
        }
        if (!HaveKey(keypool.vchPubKey.GetID())) {
            throw std::runtime_error(std::string(__func__) + ": unknown key in key pool");
        }
        if (keypool.fInternal != fReturningInternal) {
            throw std::runtime_error(std::string(__func__) + ": keypool entry misclassified");
        }

        assert(keypool.vchPubKey.IsValid());
        m_pool_key_to_index.erase(keypool.vchPubKey.GetID());
        LogPrintf("keypool reserve %d\n", nIndex);
    }
}

void CWallet::KeepKey(int64_t nIndex)
{
    LOCK(cs_wallet);
    if (fEncryptionRewritePending)
        return;

    // Remove from key pool
    CWalletDB walletdb(*dbw);
    walletdb.ErasePool(nIndex);
    LogPrintf("keypool keep %d\n", nIndex);
}

void CWallet::ReturnKey(int64_t nIndex, bool fInternal, const CPubKey& pubkey)
{
    // Return to key pool
    {
        LOCK(cs_wallet);
        if (fEncryptionRewritePending)
            return;
        if (fInternal) {
            setInternalKeyPool.insert(nIndex);
        } else {
            setExternalKeyPool.insert(nIndex);
        }
        m_pool_key_to_index[pubkey.GetID()] = nIndex;
    }
    LogPrintf("keypool return %d\n", nIndex);
}

bool CWallet::GetKeyFromPool(CPubKey& result, bool internal)
{
    CKeyPool keypool;
    {
        LOCK(cs_wallet);
        if (fEncryptionRewritePending)
            return false;
        int64_t nIndex = 0;
        ReserveKeyFromKeyPool(nIndex, keypool, internal);
        if (nIndex == -1)
        {
            if (IsLocked()) return false;
            CWalletDB walletdb(*dbw);
            result = GenerateNewKey(walletdb, internal);
            return true;
        }
        KeepKey(nIndex);
        result = keypool.vchPubKey;
    }
    return true;
}

static int64_t GetOldestKeyTimeInPool(const std::set<int64_t>& setKeyPool, CWalletDB& walletdb) {
    if (setKeyPool.empty()) {
        return GetTime();
    }

    CKeyPool keypool;
    int64_t nIndex = *(setKeyPool.begin());
    if (!walletdb.ReadPool(nIndex, keypool)) {
        throw std::runtime_error(std::string(__func__) + ": read oldest key in keypool failed");
    }
    assert(keypool.vchPubKey.IsValid());
    return keypool.nTime;
}

int64_t CWallet::GetOldestKeyPoolTime()
{
    LOCK(cs_wallet);

    CWalletDB walletdb(*dbw);

    // load oldest key from keypool, get time and return
    int64_t oldestKey = GetOldestKeyTimeInPool(setExternalKeyPool, walletdb);
    if (IsHDEnabled() && CanSupportFeature(FEATURE_HD_SPLIT)) {
        oldestKey = std::max(GetOldestKeyTimeInPool(setInternalKeyPool, walletdb), oldestKey);
    }

    return oldestKey;
}

std::map<CTxDestination, CAmount> CWallet::GetAddressBalances()
{
    std::map<CTxDestination, CAmount> balances;

    {
        LOCK(cs_wallet);
        for (const auto& walletEntry : mapWallet)
        {
            const CWalletTx *pcoin = &walletEntry.second;

            if (!pcoin->IsTrusted())
                continue;

            if (pcoin->IsCoinBase() && pcoin->GetBlocksToMaturity() > 0)
                continue;

            const CBlockIndex* originBlock = nullptr;
            int nDepth = pcoin->GetDepthInMainChain(originBlock);
            if (nDepth < (pcoin->IsFromMe(ISMINE_ALL) ? 0 : 1))
                continue;

            for (unsigned int i = 0; i < pcoin->tx->vout.size(); i++)
            {
                CTxDestination addr;
                uint256 assetProgram;
                if (IsPQOnlyAssetScript(pcoin->tx->vout[i].scriptPubKey, assetProgram) ||
                    !IsMine(pcoin->tx->vout[i], originBlock))
                    continue;
                if(!ExtractDestination(pcoin->tx->vout[i].scriptPubKey, addr))
                    continue;

                CAmount n = IsSpent(walletEntry.first, i) ? 0 : pcoin->tx->vout[i].nValue;

                if (!balances.count(addr))
                    balances[addr] = 0;
                balances[addr] += n;
            }
        }
    }

    return balances;
}

std::set< std::set<CTxDestination> > CWallet::GetAddressGroupings()
{
    AssertLockHeld(cs_wallet); // mapWallet
    std::set< std::set<CTxDestination> > groupings;
    std::set<CTxDestination> grouping;

    for (const auto& walletEntry : mapWallet)
    {
        const CWalletTx *pcoin = &walletEntry.second;
        const CBlockIndex* originBlock = nullptr;
        pcoin->GetDepthInMainChain(originBlock);

        if (pcoin->tx->vin.size() > 0)
        {
            bool any_mine = false;
            // group all input addresses with each other
            for (CTxIn txin : pcoin->tx->vin)
            {
                CTxDestination address;
                if(!IsMine(txin)) /* If this input isn't mine, ignore it */
                    continue;
                const CScript& prevScript = mapWallet[txin.prevout.hash].tx->vout[txin.prevout.n].scriptPubKey;
                uint256 assetProgram;
                if (IsPQOnlyAssetScript(prevScript, assetProgram) ||
                    !ExtractDestination(prevScript, address))
                    continue;
                grouping.insert(address);
                any_mine = true;
            }

            // group change with input addresses
            if (any_mine)
            {
               for (unsigned int i = 0; i < pcoin->tx->vout.size(); ++i)
                   if (IsChange(*pcoin, i, originBlock))
                   {
                       CTxDestination txoutAddr;
                       const CTxOut& txout = pcoin->tx->vout[i];
                       uint256 assetProgram;
                       if (IsPQOnlyAssetScript(txout.scriptPubKey, assetProgram) ||
                           !ExtractDestination(txout.scriptPubKey, txoutAddr))
                           continue;
                       grouping.insert(txoutAddr);
                   }
            }
            if (grouping.size() > 0)
            {
                groupings.insert(grouping);
                grouping.clear();
            }
        }

        // group lone addrs by themselves
        for (const auto& txout : pcoin->tx->vout)
            if (IsMine(txout, originBlock))
            {
                CTxDestination address;
                uint256 assetProgram;
                if (IsPQOnlyAssetScript(txout.scriptPubKey, assetProgram) ||
                    !ExtractDestination(txout.scriptPubKey, address))
                    continue;
                grouping.insert(address);
                groupings.insert(grouping);
                grouping.clear();
            }
    }

    std::set< std::set<CTxDestination>* > uniqueGroupings; // a set of pointers to groups of addresses
    std::map< CTxDestination, std::set<CTxDestination>* > setmap;  // map addresses to the unique group containing it
    for (std::set<CTxDestination> _grouping : groupings)
    {
        // make a set of all the groups hit by this new group
        std::set< std::set<CTxDestination>* > hits;
        std::map< CTxDestination, std::set<CTxDestination>* >::iterator it;
        for (CTxDestination address : _grouping)
            if ((it = setmap.find(address)) != setmap.end())
                hits.insert((*it).second);

        // merge all hit groups into a new single group and delete old groups
        std::set<CTxDestination>* merged = new std::set<CTxDestination>(_grouping);
        for (std::set<CTxDestination>* hit : hits)
        {
            merged->insert(hit->begin(), hit->end());
            uniqueGroupings.erase(hit);
            delete hit;
        }
        uniqueGroupings.insert(merged);

        // update setmap
        for (CTxDestination element : *merged)
            setmap[element] = merged;
    }

    std::set< std::set<CTxDestination> > ret;
    for (std::set<CTxDestination>* uniqueGrouping : uniqueGroupings)
    {
        ret.insert(*uniqueGrouping);
        delete uniqueGrouping;
    }

    return ret;
}

std::set<CTxDestination> CWallet::GetAccountAddresses(const std::string& strAccount) const
{
    LOCK(cs_wallet);
    std::set<CTxDestination> result;
    for (const std::pair<CTxDestination, CAddressBookData>& item : mapAddressBook)
    {
        const CTxDestination& address = item.first;
        const std::string& strName = item.second.name;
        if (strName == strAccount && !IsPQOnlyAssetID(address))
            result.insert(address);
    }
    return result;
}

bool CReserveKey::GetReservedKey(CPubKey& pubkey, bool internal)
{
    if (nIndex == -1)
    {
        CKeyPool keypool;
        pwallet->ReserveKeyFromKeyPool(nIndex, keypool, internal);
        if (nIndex != -1)
            vchPubKey = keypool.vchPubKey;
        else {
            return false;
        }
        fInternal = keypool.fInternal;
    }
    assert(vchPubKey.IsValid());
    pubkey = vchPubKey;
    return true;
}

void CReserveKey::KeepKey()
{
    if (nIndex != -1)
        pwallet->KeepKey(nIndex);
    nIndex = -1;
    vchPubKey = CPubKey();
}

void CReserveKey::ReturnKey()
{
    if (nIndex != -1) {
        pwallet->ReturnKey(nIndex, fInternal, vchPubKey);
    }
    nIndex = -1;
    vchPubKey = CPubKey();
}

void CWallet::MarkReserveKeysAsUsed(int64_t keypool_id)
{
    AssertLockHeld(cs_wallet);
    bool internal = setInternalKeyPool.count(keypool_id);
    if (!internal) assert(setExternalKeyPool.count(keypool_id));
    std::set<int64_t> *setKeyPool = internal ? &setInternalKeyPool : &setExternalKeyPool;
    auto it = setKeyPool->begin();

    CWalletDB walletdb(*dbw);
    while (it != std::end(*setKeyPool)) {
        const int64_t& index = *(it);
        if (index > keypool_id) break; // set*KeyPool is ordered

        CKeyPool keypool;
        if (walletdb.ReadPool(index, keypool)) { //TODO: This should be unnecessary
            m_pool_key_to_index.erase(keypool.vchPubKey.GetID());
        }
        walletdb.ErasePool(index);
        LogPrintf("keypool index %d removed\n", index);
        it = setKeyPool->erase(it);
    }
}

void CWallet::GetScriptForMining(std::shared_ptr<CReserveScript> &script)
{
    std::shared_ptr<CReserveKey> rKey = std::make_shared<CReserveKey>(this);
    CPubKey pubkey;
    if (!rKey->GetReservedKey(pubkey))
    {
        return;
    }

    script = rKey;
    script->reserveScript = CScript() << ToByteVector(pubkey) << OP_CHECKSIG;
}

void CWallet::LockCoin(const COutPoint& output)
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    setLockedCoins.insert(output);
}

void CWallet::UnlockCoin(const COutPoint& output)
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    setLockedCoins.erase(output);
}

void CWallet::UnlockAllCoins()
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    setLockedCoins.clear();
}

bool CWallet::IsLockedCoin(uint256 hash, unsigned int n) const
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    COutPoint outpt(hash, n);

    return (setLockedCoins.count(outpt) > 0);
}

void CWallet::ListLockedCoins(std::vector<COutPoint>& vOutpts) const
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    for (std::set<COutPoint>::iterator it = setLockedCoins.begin();
         it != setLockedCoins.end(); it++) {
        COutPoint outpt = (*it);
        vOutpts.push_back(outpt);
    }
}

/** @} */ // end of Actions

void CWallet::GetKeyBirthTimes(std::map<CTxDestination, int64_t> &mapKeyBirth) const {
    AssertLockHeld(cs_wallet); // mapKeyMetadata
    mapKeyBirth.clear();

    // get birth times for keys with metadata
    for (const auto& entry : mapKeyMetadata) {
        if (entry.second.nCreateTime) {
            mapKeyBirth[entry.first] = entry.second.nCreateTime;
        }
    }

    // map in which we'll infer heights of other keys
    CBlockIndex *pindexMax = chainActive[std::max(0, chainActive.Height() - 144)]; // the tip can be reorganized; use a 144-block safety margin
    std::map<CKeyID, CBlockIndex*> mapKeyFirstBlock;
    for (const CKeyID &keyid : GetKeys()) {
        if (mapKeyBirth.count(keyid) == 0)
            mapKeyFirstBlock[keyid] = pindexMax;
    }

    // if there are no such keys, we're done
    if (mapKeyFirstBlock.empty())
        return;

    // find first block that affects those keys, if there are any left
    std::vector<CKeyID> vAffected;
    for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); it++) {
        // iterate over all wallet transactions...
        const CWalletTx &wtx = (*it).second;
        BlockMap::const_iterator blit = mapBlockIndex.find(wtx.hashBlock);
        if (blit != mapBlockIndex.end() && chainActive.Contains(blit->second)) {
            // ... which are already in a block
            int nHeight = blit->second->nHeight;
            for (const CTxOut &txout : wtx.tx->vout) {
                // iterate over all their outputs
                CAffectedKeysVisitor(*this, vAffected).Process(txout.scriptPubKey);
                for (const CKeyID &keyid : vAffected) {
                    // ... and all their affected keys
                    std::map<CKeyID, CBlockIndex*>::iterator rit = mapKeyFirstBlock.find(keyid);
                    if (rit != mapKeyFirstBlock.end() && nHeight < rit->second->nHeight)
                        rit->second = blit->second;
                }
                vAffected.clear();
            }
        }
    }

    // Extract block timestamps for those keys
    for (std::map<CKeyID, CBlockIndex*>::const_iterator it = mapKeyFirstBlock.begin(); it != mapKeyFirstBlock.end(); it++)
        mapKeyBirth[it->first] = it->second->GetBlockTime() - TIMESTAMP_WINDOW; // block times can be 2h off
}

/**
 * Compute smart timestamp for a transaction being added to the wallet.
 *
 * Logic:
 * - If sending a transaction, assign its timestamp to the current time.
 * - If receiving a transaction outside a block, assign its timestamp to the
 *   current time.
 * - If receiving a block with a future timestamp, assign all its (not already
 *   known) transactions' timestamps to the current time.
 * - If receiving a block with a past timestamp, before the most recent known
 *   transaction (that we care about), assign all its (not already known)
 *   transactions' timestamps to the same timestamp as that most-recent-known
 *   transaction.
 * - If receiving a block with a past timestamp, but after the most recent known
 *   transaction, assign all its (not already known) transactions' timestamps to
 *   the block time.
 *
 * For more information see CWalletTx::nTimeSmart,
 * https://bitcointalk.org/?topic=54527, or
 * https://github.com/bitcoin/bitcoin/pull/1393.
 */
unsigned int CWallet::ComputeTimeSmart(const CWalletTx& wtx) const
{
    unsigned int nTimeSmart = wtx.nTimeReceived;
    if (!wtx.hashUnset()) {
        if (mapBlockIndex.count(wtx.hashBlock)) {
            int64_t latestNow = wtx.nTimeReceived;
            int64_t latestEntry = 0;

            // Tolerate times up to the last timestamp in the wallet not more than 5 minutes into the future
            int64_t latestTolerated = latestNow + 300;
            const TxItems& txOrdered = wtxOrdered;
            for (auto it = txOrdered.rbegin(); it != txOrdered.rend(); ++it) {
                CWalletTx* const pwtx = it->second.first;
                if (pwtx == &wtx) {
                    continue;
                }
                CAccountingEntry* const pacentry = it->second.second;
                int64_t nSmartTime;
                if (pwtx) {
                    nSmartTime = pwtx->nTimeSmart;
                    if (!nSmartTime) {
                        nSmartTime = pwtx->nTimeReceived;
                    }
                } else {
                    nSmartTime = pacentry->nTime;
                }
                if (nSmartTime <= latestTolerated) {
                    latestEntry = nSmartTime;
                    if (nSmartTime > latestNow) {
                        latestNow = nSmartTime;
                    }
                    break;
                }
            }

            int64_t blocktime = mapBlockIndex[wtx.hashBlock]->GetBlockTime();
            nTimeSmart = std::max(latestEntry, std::min(blocktime, latestNow));
        } else {
            LogPrintf("%s: found %s in block %s not in index\n", __func__, wtx.GetHash().ToString(), wtx.hashBlock.ToString());
        }
    }
    return nTimeSmart;
}

bool CWallet::AddDestData(const CTxDestination &dest, const std::string &key, const std::string &value)
{
    if (boost::get<CNoDestination>(&dest))
        return false;

    mapAddressBook[dest].destdata.insert(std::make_pair(key, value));
    return CWalletDB(*dbw).WriteDestData(EncodeDestination(dest), key, value);
}

bool CWallet::EraseDestData(const CTxDestination &dest, const std::string &key)
{
    if (!mapAddressBook[dest].destdata.erase(key))
        return false;
    return CWalletDB(*dbw).EraseDestData(EncodeDestination(dest), key);
}

bool CWallet::LoadDestData(const CTxDestination &dest, const std::string &key, const std::string &value)
{
    CAddressBookData& data = mapAddressBook[dest];
    data.destdata.insert(std::make_pair(key, value));
    if (key == "pqasset:destination:v2") {
        const CKeyID* assetID = boost::get<CKeyID>(&dest);
        CKeyID decodedID;
        uint256 program;
        if (assetID && DecodePQOnlyAssetDestination(value, decodedID, program) &&
            decodedID == *assetID && EncodePQAssetDestination(decodedID, program) == value)
            data.purpose = "pqasset";
    }
    return true;
}

bool CWallet::GetDestData(const CTxDestination &dest, const std::string &key, std::string *value) const
{
    std::map<CTxDestination, CAddressBookData>::const_iterator i = mapAddressBook.find(dest);
    if(i != mapAddressBook.end())
    {
        CAddressBookData::StringMap::const_iterator j = i->second.destdata.find(key);
        if(j != i->second.destdata.end())
        {
            if(value)
                *value = j->second;
            return true;
        }
    }
    return false;
}

std::vector<std::string> CWallet::GetDestValues(const std::string& prefix) const
{
    LOCK(cs_wallet);
    std::vector<std::string> values;
    for (const auto& address : mapAddressBook) {
        for (const auto& data : address.second.destdata) {
            if (!data.first.compare(0, prefix.size(), prefix)) {
                values.emplace_back(data.second);
            }
        }
    }
    return values;
}

namespace {
const char* const PQ_ASSET_DESTDATA_KEY = "pqasset:destination:v1";
const char* const PQ_ONLY_ASSET_DESTDATA_KEY = "pqasset:destination:v2";
}

bool CWallet::IsPQOnlyAssetID(const CTxDestination& dest) const
{
    LOCK(cs_wallet);
    const CKeyID* assetID = boost::get<CKeyID>(&dest);
    if (!assetID)
        return false;
    const auto address = mapAddressBook.find(dest);
    if (address == mapAddressBook.end())
        return false;
    const auto pair = address->second.destdata.find(PQ_ONLY_ASSET_DESTDATA_KEY);
    if (pair == address->second.destdata.end())
        return false;
    CKeyID decodedID;
    uint256 program;
    return DecodePQOnlyAssetDestination(pair->second, decodedID, program) &&
           decodedID == *assetID &&
           EncodePQAssetDestination(decodedID, program) == pair->second;
}

bool CWallet::IsOwnAssetID(const CTxDestination& dest) const
{
    const CKeyID* assetID = boost::get<CKeyID>(&dest);
    if (!assetID)
        return false;
    if (IsPQOnlyAssetID(dest))
        return true;
    const auto matches = [&assetID](const uint256& program) {
        return CKeyID(Hash160(program.begin(), program.end())) == *assetID;
    };
    LOCK(cs_KeyStore);
    return std::any_of(mapPQKeys.begin(), mapPQKeys.end(), [&](const PQKeyMap::value_type& e) { return matches(e.first); }) ||
           std::any_of(mapCryptedPQKeys.begin(), mapCryptedPQKeys.end(), [&](const CryptedPQKeyMap::value_type& e) { return matches(e.first); }) ||
           std::any_of(mapWitnessV3Scripts.begin(), mapWitnessV3Scripts.end(), [&](const WitnessV3ScriptMap::value_type& e) { return matches(e.first); }) ||
           std::any_of(mapAssetAuthPreimages.begin(), mapAssetAuthPreimages.end(), [&](const AssetAuthPreimageMap::value_type& e) { return matches(e.first); });
}

static bool PreimageNamesToken(const CAssetAuthPreimage& preimage, const std::string& name)
{
    return std::find(preimage.vOwnerAssetNames.begin(), preimage.vOwnerAssetNames.end(), name) !=
           preimage.vOwnerAssetNames.end();
}

static bool ReadWalletPreimage(const CWallet& wallet, const uint256& program, CAssetAuthPreimage& preimage)
{
    std::vector<unsigned char> raw;
    std::string strError;
    return wallet.GetAssetAuthPreimage(program, raw) && AssetAuthPreimageStrictFromRaw(raw, preimage, strError);
}

bool CWallet::CheckOutputsNotLost(const std::vector<CTxOut>& vout, std::string& strFailReason) const
{
    struct Deposit {
        std::string name;
        uint256 program;
        bool known;
        CAssetAuthPreimage preimage;
        CTxOut out;
    };
    std::vector<Deposit> deposits;

    for (const CTxOut& txout : vout) {
        if (txout.scriptPubKey.IsPayToPublicKeyHash()) {
            CTxDestination dest;
            if (ExtractDestination(txout.scriptPubKey, dest) && IsOwnAssetID(dest)) {
                strFailReason = strprintf(_("%s is an asset ID of this wallet, not a payment address: it has no private key and RVN sent to it would be lost. Use the PQ address after the | in its asset destination"),
                                          EncodeDestination(dest));
                return false;
            }
            continue;
        }
        if (!txout.scriptPubKey.IsP2AHHeldAssetScript())
            continue;
        std::string name;
        CAmount amount;
        uint256 program;
        int nVersion = 0;
        if (!GetAssetInfoFromScript(txout.scriptPubKey, name, amount) || !IsAssetNameAnOwner(name) ||
            !GetPQAssetProgramVersion(txout.scriptPubKey, program, nVersion) || nVersion != 4)
            continue;
        Deposit deposit;
        deposit.name = name;
        deposit.program = program;
        deposit.out = txout;
        deposit.known = ReadWalletPreimage(*this, program, deposit.preimage);
        // Naming this token as a mover locks the route, whether or not the
        // other names could have met nRequired on their own.
        if (deposit.known && PreimageNamesToken(deposit.preimage, name)) {
            strFailReason = strprintf(_("Sending owner token %s to the P2AH %s would lock it permanently: spending from that P2AH requires moving this same token"),
                                      name, EncodeDestination(CAssetAuthID(program)));
            return false;
        }
        deposits.push_back(deposit);
    }

    LOCK(cs_main);
    if (!pauthchaincache || !panchorbindcache || !AreAssetAuthDeployed() || !chainActive.Tip())
        return true;
    const int activation = GetPQAssetActivationHeightForPrev(chainActive.Tip(), GetParams().GetConsensus());
    const int nextHeight = chainActive.Height() + 1;
    if (activation < 0 || nextHeight < activation)
        return true;

    std::vector<CTxOut> chainOuts;
    std::vector<CAssetAuthPreimage> reveal;
    std::set<uint256> seen;
    for (Deposit& deposit : deposits) {
        CAssetAuthPreimage stored;
        const bool indexed = pauthchaincache->GetPreimage(deposit.program, stored);
        if (!deposit.known && indexed) {
            deposit.known = true;
            deposit.preimage = stored;
        }
        if (deposit.known && PreimageNamesToken(deposit.preimage, deposit.name)) {
            strFailReason = strprintf(_("Sending owner token %s to the P2AH %s would lock it permanently: spending from that P2AH requires moving this same token"),
                                      deposit.name, EncodeDestination(CAssetAuthID(deposit.program)));
            return false;
        }
        if (!deposit.known) {
            strFailReason = strprintf(_("Sending owner token %s to the P2AH %s would lock it permanently: its authorization chain is not known"),
                                      deposit.name, EncodeDestination(CAssetAuthID(deposit.program)));
            return false;
        }
        chainOuts.push_back(deposit.out);
        if (!indexed && seen.insert(deposit.program).second)
            reveal.push_back(deposit.preimage);
    }
    if (chainOuts.empty())
        return true;
    if (!reveal.empty())
        chainOuts.emplace_back(0, AuthChainCarrierScript(reveal));

    CMutableTransaction probe;
    probe.vout = std::move(chainOuts);
    CValidationState state;
    const std::vector<Coin> noInputs;
    if (!CheckAuthChain(CTransaction(probe), noInputs, *pauthchaincache, *panchorbindcache,
                        activation, nextHeight, true, state)) {
        strFailReason = _("Sending an owner token to a P2AH whose authorization chain does not trace back to a PQ-anchored asset would lock it permanently");
        return false;
    }
    return true;
}

bool CWallet::AppendAuthChainCarrier(std::vector<CTxOut>& vout, std::string& strFailReason) const
{
    LOCK(cs_main);
    if (!pauthchaincache || !AreAssetAuthDeployed() || !chainActive.Tip())
        return true;
    const int activation = GetPQAssetActivationHeightForPrev(chainActive.Tip(), GetParams().GetConsensus());
    if (activation < 0 || chainActive.Height() + 1 < activation)
        return true;

    std::vector<CAssetAuthPreimage> needed;
    std::set<uint256> seen;
    for (const CTxOut& txout : vout) {
        if (!txout.scriptPubKey.IsP2AHHeldAssetScript())
            continue;
        std::string name;
        CAmount amount = 0;
        uint256 program;
        int nVersion = 0;
        if (!GetAssetInfoFromScript(txout.scriptPubKey, name, amount) || !IsAssetNameAnOwner(name) ||
            !GetPQAssetProgramVersion(txout.scriptPubKey, program, nVersion) || nVersion != 4 ||
            !seen.insert(program).second)
            continue;
        CAssetAuthPreimage stored;
        if (pauthchaincache->GetPreimage(program, stored))
            continue;
        CAssetAuthPreimage preimage;
        if (!ReadWalletPreimage(*this, program, preimage))
            continue;
        needed.push_back(preimage);
    }
    if (needed.empty())
        return true;

    for (CTxOut& txout : vout) {
        if (txout.scriptPubKey.empty() || txout.scriptPubKey[0] != OP_RETURN)
            continue;
        std::vector<CAssetAuthPreimage> have;
        if (!ParseAuthChainCarrier(txout.scriptPubKey, have)) {
            strFailReason = _("A P2AH deposit needs its authorization preimage in the transaction's one OP_RETURN");
            return false;
        }
        have.insert(have.end(), needed.begin(), needed.end());
        txout.scriptPubKey = AuthChainCarrierScript(have);
        txout.nValue = 0;
        return true;
    }
    // Issue, owner and reissue outputs must stay last (IsNewAsset reads them
    // from the end), so the carrier goes in front of the first of them.
    std::vector<CTxOut>::iterator pos = std::find_if(vout.begin(), vout.end(), [](const CTxOut& out) {
        int nType = 0;
        bool fIsOwner = false;
        return out.scriptPubKey.IsAssetScript(nType, fIsOwner) && nType != TX_TRANSFER_ASSET;
    });
    vout.insert(pos, CTxOut(0, AuthChainCarrierScript(needed)));
    return true;
}

bool CWallet::StoreOwnedPQAssetDestination(const CKeyID& classicalKey, const uint256& pqProgram)
{
    LOCK(cs_wallet);
    const bool pqOnly = classicalKey == CKeyID(Hash160(pqProgram.begin(), pqProgram.end()));
    if (!HavePQKey(pqProgram) || (!pqOnly && !HaveKey(classicalKey)))
        return false;
    const char* const destdataKey = pqOnly ? PQ_ONLY_ASSET_DESTDATA_KEY : PQ_ASSET_DESTDATA_KEY;

    const std::string descriptor = EncodePQAssetDestination(classicalKey, pqProgram);
    CKeyID decodedClassical;
    uint256 decodedProgram;
    if (descriptor.empty() ||
        !DecodePQAssetDestination(descriptor, decodedClassical, decodedProgram) ||
        decodedClassical != classicalKey || decodedProgram != pqProgram)
        return false;

    const auto existingAddress = mapAddressBook.find(classicalKey);
    if (existingAddress != mapAddressBook.end()) {
        const auto existingPair = existingAddress->second.destdata.find(destdataKey);
        if (existingPair != existingAddress->second.destdata.end())
            return existingPair->second == descriptor;
    }

    // A PQ key must not be silently reused by another asset identity.
    for (const auto& address : mapAddressBook) {
        for (const char* key : {PQ_ASSET_DESTDATA_KEY, PQ_ONLY_ASSET_DESTDATA_KEY}) {
            const auto existingPair = address.second.destdata.find(key);
            if (existingPair == address.second.destdata.end())
                continue;
            CKeyID pairedClassical;
            uint256 pairedProgram;
            if (DecodePQAssetDestination(existingPair->second, pairedClassical, pairedProgram) &&
                pairedProgram == pqProgram)
                return false;
        }
    }

    if (!CWalletDB(*dbw).WriteDestData(
            EncodeDestination(classicalKey), destdataKey, descriptor))
        return false;
    mapAddressBook[classicalKey].destdata.emplace(destdataKey, descriptor);
    return true;
}

std::vector<std::string> CWallet::GetOwnedPQAssetDestinations() const
{
    LOCK(cs_wallet);
    std::vector<std::string> descriptors;
    std::set<uint256> usedPrograms;
    for (const auto& address : mapAddressBook) {
        const CKeyID* associatedClassical = boost::get<CKeyID>(&address.first);
        if (!associatedClassical)
            continue;
        for (const char* key : {PQ_ASSET_DESTDATA_KEY, PQ_ONLY_ASSET_DESTDATA_KEY}) {
            const auto pair = address.second.destdata.find(key);
            if (pair == address.second.destdata.end())
                continue;
            CKeyID decodedClassical;
            uint256 decodedProgram;
            if (!DecodePQAssetDestination(pair->second, decodedClassical, decodedProgram) ||
                decodedClassical != *associatedClassical ||
                EncodePQAssetDestination(decodedClassical, decodedProgram) != pair->second ||
                !HavePQKey(decodedProgram) ||
                (key == PQ_ASSET_DESTDATA_KEY && !HaveKey(decodedClassical)) ||
                (key == PQ_ONLY_ASSET_DESTDATA_KEY &&
                 decodedClassical != CKeyID(Hash160(decodedProgram.begin(), decodedProgram.end()))) ||
                !usedPrograms.insert(decodedProgram).second)
                continue;
            descriptors.push_back(pair->second);
        }
    }
    return descriptors;
}

CWallet* CWallet:: CreateWalletFromFile(const std::string walletFile)
{
    // needed to restore wallet transaction meta data after -zapwallettxes
    std::vector<CWalletTx> vWtx;

    if (gArgs.GetBoolArg("-zapwallettxes", false)) {
        uiInterface.InitMessage(_("Zapping all transactions from wallet..."));

        std::unique_ptr<CWalletDBWrapper> dbw(new CWalletDBWrapper(&bitdb, walletFile));
        std::unique_ptr<CWallet> tempWallet(new CWallet(std::move(dbw)));
        DBErrors nZapWalletRet = tempWallet->ZapWalletTx(vWtx);
        if (nZapWalletRet != DB_LOAD_OK) {
            InitError(strprintf(_("Error loading %s: Wallet corrupted"), walletFile));
            return nullptr;
        }
    }

    uiInterface.InitMessage(_("Loading wallet..."));

    int64_t nStart = GetTimeMillis();
    bool fFirstRun = true;
    bool fMnemonicImport = false;
    std::unique_ptr<CWalletDBWrapper> dbw(new CWalletDBWrapper(&bitdb, walletFile));
    std::unique_ptr<CWallet> walletInstance(new CWallet(std::move(dbw)));
    DBErrors nLoadWalletRet = walletInstance->LoadWallet(fFirstRun, false);
    if (nLoadWalletRet != DB_LOAD_OK)
    {
        if (nLoadWalletRet == DB_CORRUPT) {
            InitError(strprintf(_("Error loading %s: Wallet corrupted"), walletFile));
            return nullptr;
        }
        else if (nLoadWalletRet == DB_NONCRITICAL_ERROR)
        {
            InitWarning(strprintf(_("Error reading %s! All keys read correctly, but transaction data"
                                         " or address book entries might be missing or incorrect."),
                walletFile));
        }
        else if (nLoadWalletRet == DB_TOO_NEW) {
            InitError(strprintf(_("Error loading %s: Wallet requires newer version of %s"), walletFile, _(PACKAGE_NAME)));
            return nullptr;
        }
        else if (nLoadWalletRet == DB_NEED_REWRITE)
        {
            InitError(strprintf(_("Wallet needed to be rewritten: restart %s to complete"), _(PACKAGE_NAME)));
            return nullptr;
        }
        else if (nLoadWalletRet == DB_NEED_REWRITE_ENCRYPTION ||
                 nLoadWalletRet == DB_NEED_REWRITE_ENCRYPTION_NONCRITICAL)
        {
            InitError(strprintf(_("Wallet encryption recovery could not complete: restart %s after resolving the database error"), _(PACKAGE_NAME)));
            return nullptr;
        }
        else {
            InitError(strprintf(_("Error loading %s"), walletFile));
            return nullptr;
        }
    }

    if (gArgs.GetBoolArg("-upgradewallet", fFirstRun))
    {
        int nMaxVersion = gArgs.GetArg("-upgradewallet", 0);
        if (nMaxVersion == 0) // the -upgradewallet without argument case
        {
            LogPrintf("Performing wallet upgrade to %i\n", FEATURE_LATEST);
            nMaxVersion = CLIENT_VERSION;
            walletInstance->SetMinVersion(FEATURE_LATEST); // permanently upgrade the wallet immediately
        }
        else
            LogPrintf("Allowing wallet upgrade up to %i\n", nMaxVersion);
        if (nMaxVersion < walletInstance->GetVersion())
        {
            InitError(_("Cannot downgrade wallet"));
            return nullptr;
        }
        walletInstance->SetMaxVersion(nMaxVersion);
    }


    if (fFirstRun)
    {
        class ScopedMnemonicIngressCleanup
        {
        public:
            ~ScopedMnemonicIngressCleanup()
            {
                gArgs.ClearArg("-mnemonic");
                gArgs.ClearArg("-mnemonicpassphrase");
                ClearPendingMnemonicInput();
            }
        } mnemonicIngressCleanup;

        // ensure this wallet.dat can only be opened by clients supporting HD with chain split and expects no default key
        if (!gArgs.GetBoolArg("-usehd", true)) {
            InitError(strprintf(_("Error creating %s: You can't create non-HD wallets with this version."), walletFile));
            return nullptr;
        }

        if (!walletInstance->SetMinVersion(FEATURE_NO_DEFAULT_KEY)) {
            InitError(_("Unable to persist the wallet feature version"));
            return nullptr;
        }

        walletInstance->UseBip44(gArgs.GetBoolArg("-bip44", true));
        LogPrintf("parameter interaction: -bip44 wallet enabled: %s\n", gArgs.GetBoolArg("-bip44", true));

        if (!walletInstance->hdChain.IsBip44()) {
            CPubKey seed = walletInstance->GenerateNewSeed();
            if (!walletInstance->SetHDSeed(seed))
                throw std::runtime_error(std::string(__func__) + ": Storing HD seed failed");
            if (!walletInstance->TopUpKeyPool()) {
                InitError(_("Unable to generate initial keys") += "\n");
                return nullptr;
            }
        } else {
            // Do not hold a database transaction while waiting for the UI.
            if (!gArgs.IsArgSetAndNonEmpty("-mnemonic") &&
                !gArgs.IsArgSetAndNonEmpty("-mnemonicpassphrase") &&
                !HasPendingMnemonicInput()) {
                const bool promptHasHandler =
                    uiInterface.ShowMnemonic.num_slots() != 0;
                uiInterface.ShowMnemonic(CClientUIInterface::MODAL);
                if (promptHasHandler && !HasPendingMnemonicInput()) {
                    InitError(_("Wallet setup was cancelled"));
                    return nullptr;
                }
            }

            // Restored words may own coins from any earlier block, so the
            // first rescan must not start at the new key creation time.
            fMnemonicImport = gArgs.IsArgSetAndNonEmpty("-mnemonic") ||
                IsPendingMnemonicInputImport();

            // The HD chain, complete BIP39 domain, and initial keypool must
            // either become durable together or remain a true first-run wallet.
            CWalletDB walletdb(walletInstance->GetDBHandle());
            class WalletCreationTransaction
            {
            private:
                CWalletDB& walletdb;
                bool active;

            public:
                explicit WalletCreationTransaction(CWalletDB& walletdbIn)
                    : walletdb(walletdbIn), active(walletdb.TxnBegin(DB_TXN_SYNC))
                {
                }

                ~WalletCreationTransaction()
                {
                    if (active)
                        walletdb.TxnAbort();
                }

                bool IsActive() const
                {
                    return active;
                }

                bool Commit()
                {
                    if (!active)
                        return false;
                    active = false;
                    return walletdb.TxnCommit(DB_TXN_SYNC);
                }
            } transaction(walletdb);

            if (!transaction.IsActive()) {
                InitError(_("Unable to begin the initial wallet transaction"));
                return nullptr;
            }

            walletInstance->GenerateNewSeed(&walletdb);

            SecureVector vchWords(
                walletInstance->hdChain.vchMnemonic.begin(),
                walletInstance->hdChain.vchMnemonic.end());
            const uint256 hash = Hash(vchWords.begin(), vchWords.end());
            if (!walletdb.WriteBip39Words(hash, vchWords, false) ||
                !walletInstance->LoadWords(hash, std::move(vchWords))) {
                InitError(_("Error storing bip 39 words"));
                return nullptr;
            }

            SecureVector vchSeed(
                walletInstance->hdChain.vchSeed.begin(),
                walletInstance->hdChain.vchSeed.end());
            if (!walletdb.WriteBip39VchSeed(vchSeed, false) ||
                !walletInstance->LoadVchSeed(std::move(vchSeed))) {
                InitError(_("Error storing bip 39 vchseed"));
                return nullptr;
            }

            if (!walletInstance->TopUpKeyPoolInternal(0, false, &walletdb)) {
                InitError(_("Unable to generate initial keys") += "\n");
                return nullptr;
            }

            // Keep one persisted recovery record after key generation so a
            // failure here exercises rollback of the complete initial pool.
            if (!walletInstance->hdChain.vchMnemonicPassphrase.empty()) {
                SecureVector vchPassphrase(
                    walletInstance->hdChain.vchMnemonicPassphrase.begin(),
                    walletInstance->hdChain.vchMnemonicPassphrase.end());
                if (!walletdb.WriteBip39Passphrase(vchPassphrase, false) ||
                    !walletInstance->LoadPassphrase(std::move(vchPassphrase))) {
                    InitError(_("Error storing bip 39 passphrase"));
                    return nullptr;
                }
            }

            if (!transaction.Commit()) {
                InitError(_("Unable to commit the initial wallet transaction"));
                return nullptr;
            }

            walletInstance->hdChain.ClearSensitiveData();
        }

    }
    else if (gArgs.IsArgSet("-usehd")) {
        bool useHD = gArgs.GetBoolArg("-usehd", true);
        if (walletInstance->IsHDEnabled() && !useHD) {
            InitError(strprintf(_("Error loading %s: You can't disable HD on an already existing HD wallet"), walletFile));
            return nullptr;
        }
        if (!walletInstance->IsHDEnabled() && useHD) {
            InitError(strprintf(_("Error loading %s: You can't enable HD on an already existing non-HD wallet"), walletFile));
            return nullptr;
        }
    }

    LogPrintf(" wallet      %15dms\n", GetTimeMillis() - nStart);

    // Try to top up keypool. No-op if the wallet is locked.
    walletInstance->TopUpKeyPool();

    CBlockIndex *pindexRescan = chainActive.Genesis();
    if (!gArgs.GetBoolArg("-rescan", false))
    {
        CWalletDB walletdb(*walletInstance->dbw);
        CBlockLocator locator;
        if (walletdb.ReadBestBlock(locator))
            pindexRescan = FindForkInGlobalIndex(chainActive, locator);
    }
    bool updateBestChain = fFirstRun;
    if (chainActive.Tip() && chainActive.Tip() != pindexRescan)
    {
        //We can't rescan beyond non-pruned blocks, stop and throw an error
        //this might happen if a user uses an old wallet within a pruned node
        // or if he ran -disablewallet for a longer time, then decided to re-enable
        if (fPruneMode)
        {
            CBlockIndex *block = chainActive.Tip();
            while (block && block->pprev && (block->pprev->nStatus & BLOCK_HAVE_DATA) && block->pprev->nTx > 0 && pindexRescan != block)
                block = block->pprev;

            if (pindexRescan != block) {
                InitError(_("Prune: last wallet synchronisation goes beyond pruned data. You need to -reindex (download the whole blockchain again in case of pruned node)"));
                return nullptr;
            }
        }

        uiInterface.InitMessage(_("Rescanning..."));
        LogPrintf("Rescanning last %i blocks (from block %i)...\n", chainActive.Height() - pindexRescan->nHeight, pindexRescan->nHeight);

        // No need to read and scan block if block was created before
        // our wallet birthday (as adjusted for block time variability)
        while (!fMnemonicImport && pindexRescan && walletInstance->nTimeFirstKey && (pindexRescan->GetBlockTime() < (walletInstance->nTimeFirstKey - TIMESTAMP_WINDOW))) {
            pindexRescan = chainActive.Next(pindexRescan);
        }

        nStart = GetTimeMillis();
        CBlockIndex* failedBlock =
            walletInstance->ScanForWalletTransactions(pindexRescan, nullptr, true);
        if (failedBlock) {
            InitError(strprintf(
                _("Error rescanning wallet: block %d could not be read. Restore the missing block data or restart with -reindex."),
                failedBlock->nHeight));
            return nullptr;
        }
        LogPrintf(" rescan      %15dms\n", GetTimeMillis() - nStart);
        updateBestChain = true;
        walletInstance->dbw->IncrementUpdateCounter();

        // Restore wallet transaction metadata after -zapwallettxes=1
        if (gArgs.GetBoolArg("-zapwallettxes", false) && gArgs.GetArg("-zapwallettxes", "1") != "2")
        {
            CWalletDB walletdb(*walletInstance->dbw);

            for (const CWalletTx& wtxOld : vWtx)
            {
                uint256 hash = wtxOld.GetHash();
                std::map<uint256, CWalletTx>::iterator mi = walletInstance->mapWallet.find(hash);
                if (mi != walletInstance->mapWallet.end())
                {
                    const CWalletTx* copyFrom = &wtxOld;
                    CWalletTx* copyTo = &mi->second;
                    copyTo->mapValue = copyFrom->mapValue;
                    copyTo->vOrderForm = copyFrom->vOrderForm;
                    copyTo->nTimeReceived = copyFrom->nTimeReceived;
                    copyTo->nTimeSmart = copyFrom->nTimeSmart;
                    copyTo->fFromMe = copyFrom->fFromMe;
                    copyTo->strFromAccount = copyFrom->strFromAccount;
                    copyTo->nOrderPos = copyFrom->nOrderPos;
                    walletdb.WriteTx(*copyTo);
                }
            }
        }
    }
    if (updateBestChain)
        walletInstance->SetBestChain(chainActive.GetLocator());
    walletInstance->SetBroadcastTransactions(gArgs.GetBoolArg("-walletbroadcast", DEFAULT_WALLETBROADCAST));

    {
        LOCK(walletInstance->cs_wallet);
        LogPrintf("setKeyPool.size() = %u\n",      walletInstance->GetKeyPoolSize());
        LogPrintf("mapWallet.size() = %u\n",       walletInstance->mapWallet.size());
        LogPrintf("mapAddressBook.size() = %u\n",  walletInstance->mapAddressBook.size());
    }

    CWallet* publishedWallet = walletInstance.get();
    try {
        RegisterValidationInterface(publishedWallet);
    } catch (...) {
        UnregisterValidationInterface(publishedWallet);
        throw;
    }
    try {
        uiInterface.LoadWallet(publishedWallet);
    } catch (const std::exception& e) {
        LogPrintf("Wallet load observer failed: %s\n", e.what());
    } catch (...) {
        LogPrintf("Wallet load observer failed with an unknown exception\n");
    }

    return walletInstance.release();
}

std::atomic<bool> CWallet::fFlushScheduled(false);

void CWallet::postInitProcess(CScheduler& scheduler)
{
    // Add wallet transactions that aren't already in a block to mempool
    // Do this here as mempool requires genesis block to be loaded
    ReacceptWalletTransactions();

    // Run a thread to flush wallet periodically
    if (!CWallet::fFlushScheduled.exchange(true)) {
        scheduler.scheduleEvery(MaybeCompactWalletDB, 500);
    }
}

bool CWallet::BackupWallet(const std::string& strDest)
{
    LOCK(cs_wallet);
    if (fEncryptionRewritePending)
        return false;

    {
        CWalletDB walletdb(*dbw, "r");
        bool markerPending = false;
        int previousMinVersion = 0;
        if (!walletdb.ReadEncryptionRewritePending(
                markerPending, previousMinVersion) || markerPending)
            return false;
    }

    if (IsCrypted()) {
        {
            LOCK(cs_KeyStore);
            if (!mapPQKeys.empty())
                return false;
        }

        bool hasPlaintextPQKeys = false;
        bool hasPlaintextKeys = false;
        bool hasPlaintextBip39 = false;
        {
            CWalletDB walletdb(*dbw, "r");
            if (!walletdb.HasPlaintextKeys(hasPlaintextKeys) || hasPlaintextKeys ||
                !walletdb.HasPlaintextPQKeys(hasPlaintextPQKeys) || hasPlaintextPQKeys ||
                !walletdb.HasPlaintextBip39(hasPlaintextBip39) || hasPlaintextBip39)
                return false;
        }

        // Compact before every encrypted backup so deleted plaintext cannot be
        // copied from Berkeley DB slack space.
        if (!dbw->Rewrite())
            return false;
    }
    return dbw->Backup(strDest);
}

void CWallet::UpdateMyRestrictedAssets(std::string& address, std::string& asset_name, int type, uint32_t date)
{
    LOCK(cs_wallet);
    NotifyMyRestrictedAssetsChanged(this, address, asset_name, type, date);
}

CKeyPool::CKeyPool()
{
    nTime = GetTime();
    fInternal = false;
}

CKeyPool::CKeyPool(const CPubKey& vchPubKeyIn, bool internalIn)
{
    nTime = GetTime();
    vchPubKey = vchPubKeyIn;
    fInternal = internalIn;
}

CWalletKey::CWalletKey(int64_t nExpires)
{
    nTimeCreated = (nExpires ? GetTime() : 0);
    nTimeExpires = nExpires;
}

void CMerkleTx::SetMerkleBranch(const CBlockIndex* pindex, int posInBlock)
{
    // Update the tx's hashBlock
    hashBlock = pindex->GetBlockHash();

    // set the position of the transaction in the block
    nIndex = posInBlock;
}

int CMerkleTx::GetDepthInMainChain(const CBlockIndex* &pindexRet) const
{
    if (hashUnset())
        return 0;

    AssertLockHeld(cs_main);

    // Find the block it claims to be in
    BlockMap::iterator mi = mapBlockIndex.find(hashBlock);
    if (mi == mapBlockIndex.end())
        return 0;
    CBlockIndex* pindex = (*mi).second;
    if (!pindex || !chainActive.Contains(pindex))
        return 0;

    pindexRet = pindex;
    return ((nIndex == -1) ? (-1) : 1) * (chainActive.Height() - pindex->nHeight + 1);
}

int CMerkleTx::GetBlocksToMaturity() const
{
    if (!IsCoinBase())
        return 0;
    return std::max(0, (COINBASE_MATURITY+1) - GetDepthInMainChain());
}


bool CMerkleTx::AcceptToMemoryPool(const CAmount& nAbsurdFee, CValidationState& state)
{
    return ::AcceptToMemoryPool(mempool, state, tx, nullptr /* pfMissingInputs */,
                                nullptr /* plTxnReplaced */, false /* bypass_limits */, nAbsurdFee);
}
