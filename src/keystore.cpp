// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2020 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "keystore.h"
#include "crypto/sha256.h"

#include <assets/assets.h>

#include "key.h"
#include "pubkey.h"
#include "util.h"
#include "wallet/bip39.h"

bool CKeyStore::AddKey(const CKey &key) {
    return AddKeyPubKey(key, key.GetPubKey());
}

bool CBasicKeyStore::GetPubKey(const CKeyID &address, CPubKey &vchPubKeyOut) const
{
    CKey key;
    if (!GetKey(address, key)) {
        LOCK(cs_KeyStore);
        WatchKeyMap::const_iterator it = mapWatchKeys.find(address);
        if (it != mapWatchKeys.end()) {
            vchPubKeyOut = it->second;
            return true;
        }
        return false;
    }
    vchPubKeyOut = key.GetPubKey();
    return true;
}

bool CBasicKeyStore::AddKeyPubKey(const CKey& key, const CPubKey &pubkey)
{
    LOCK(cs_KeyStore);
    mapKeys[pubkey.GetID()] = key;
    return true;
}

bool CBasicKeyStore::AddCScript(const CScript& redeemScript)
{
    if (redeemScript.size() > MAX_SCRIPT_ELEMENT_SIZE)
        return error("CBasicKeyStore::AddCScript(): redeemScripts > %i bytes are invalid", MAX_SCRIPT_ELEMENT_SIZE);

    LOCK(cs_KeyStore);
    mapScripts[CScriptID(redeemScript)] = redeemScript;
    return true;
}

bool CBasicKeyStore::HaveCScript(const CScriptID& hash) const
{
    LOCK(cs_KeyStore);
    return mapScripts.count(hash) > 0;
}

bool CBasicKeyStore::GetCScript(const CScriptID &hash, CScript& redeemScriptOut) const
{
    LOCK(cs_KeyStore);
    ScriptMap::const_iterator mi = mapScripts.find(hash);
    if (mi != mapScripts.end())
    {
        redeemScriptOut = (*mi).second;
        return true;
    }
    return false;
}

bool CBasicKeyStore::AddAssetAuthPreimage(const std::vector<unsigned char>& vchPreimage)
{
    if (vchPreimage.size() > MAX_SCRIPT_ELEMENT_SIZE)
        return error("CBasicKeyStore::AddAssetAuthPreimage(): preimages > %i bytes are invalid", MAX_SCRIPT_ELEMENT_SIZE);

    // F-07: every ingress into the keystore — including the wallet DB load
    // path — enforces the same strict framing/semantic/canonical contract as
    // the consensus parser. Malformed or non-canonical records already present
    // in a legacy wallet DB are therefore skipped at load time instead of
    // being silently accepted.
    CAssetAuthPreimage strictCheck;
    std::string strStrictError;
    if (!AssetAuthPreimageStrictFromRaw(vchPreimage, strictCheck, strStrictError))
        return error("CBasicKeyStore::AddAssetAuthPreimage(): %s", strStrictError.c_str());

    LOCK(cs_KeyStore);
    uint256 hash;
    CSHA256().Write(vchPreimage.data(), vchPreimage.size()).Finalize(hash.begin());
    mapAssetAuthPreimages[hash] = vchPreimage;
    return true;
}

bool CBasicKeyStore::AddWitnessV3Script(const CScript& witnessScript)
{
    if (witnessScript.empty() || witnessScript.size() > (size_t)MAX_PQ_WITNESS_SCRIPT_SIZE)
        return error("CBasicKeyStore::AddWitnessV3Script(): witness scripts must be 1 to %i bytes", MAX_PQ_WITNESS_SCRIPT_SIZE);
    uint256 hash;
    CSHA256().Write(witnessScript.data(), witnessScript.size()).Finalize(hash.begin());
    LOCK(cs_KeyStore);
    mapWitnessV3Scripts[hash] = witnessScript;
    return true;
}

bool CBasicKeyStore::HaveWitnessV3Script(const uint256& scriptHash) const
{
    LOCK(cs_KeyStore);
    return mapWitnessV3Scripts.count(scriptHash) > 0;
}

bool CBasicKeyStore::GetWitnessV3Script(const uint256& scriptHash, CScript& witnessScriptOut) const
{
    LOCK(cs_KeyStore);
    auto it = mapWitnessV3Scripts.find(scriptHash);
    if (it == mapWitnessV3Scripts.end())
        return false;
    witnessScriptOut = it->second;
    return true;
}

bool CBasicKeyStore::HaveAssetAuthPreimage(const uint256& hash) const
{
    LOCK(cs_KeyStore);
    return mapAssetAuthPreimages.count(hash) > 0;
}

bool CBasicKeyStore::GetAssetAuthPreimage(const uint256& hash, std::vector<unsigned char>& vchPreimageOut) const
{
    LOCK(cs_KeyStore);
    AssetAuthPreimageMap::const_iterator mi = mapAssetAuthPreimages.find(hash);
    if (mi != mapAssetAuthPreimages.end())
    {
        vchPreimageOut = (*mi).second;
        return true;
    }
    return false;
}

static bool ExtractPubKey(const CScript &dest, CPubKey& pubKeyOut)
{
    //TODO: Use Solver to extract this?
    CScript::const_iterator pc = dest.begin();
    opcodetype opcode;
    std::vector<unsigned char> vch;
    if (!dest.GetOp(pc, opcode, vch) || vch.size() < 33 || vch.size() > 65)
        return false;
    pubKeyOut = CPubKey(vch);
    if (!pubKeyOut.IsFullyValid())
        return false;
    if (!dest.GetOp(pc, opcode, vch) || opcode != OP_CHECKSIG || dest.GetOp(pc, opcode, vch))
        return false;
    return true;
}

bool CBasicKeyStore::AddWatchOnly(const CScript &dest)
{
    LOCK(cs_KeyStore);
    setWatchOnly.insert(dest);
    CPubKey pubKey;
    if (ExtractPubKey(dest, pubKey))
        mapWatchKeys[pubKey.GetID()] = pubKey;
    return true;
}

bool CBasicKeyStore::RemoveWatchOnly(const CScript &dest)
{
    LOCK(cs_KeyStore);
    setWatchOnly.erase(dest);
    CPubKey pubKey;
    if (ExtractPubKey(dest, pubKey))
        mapWatchKeys.erase(pubKey.GetID());
    return true;
}

bool CBasicKeyStore::HaveWatchOnly(const CScript &dest) const
{
    LOCK(cs_KeyStore);
    return setWatchOnly.count(dest) > 0;
}

bool CBasicKeyStore::HaveWatchOnly() const
{
    LOCK(cs_KeyStore);
    return (!setWatchOnly.empty());
}


bool CBasicKeyStore::AddWords(const uint256& p_hash, const std::vector<unsigned char>& p_vchWords)
{
    return AddWords(p_hash, SecureVector(p_vchWords.begin(), p_vchWords.end()));
}

bool CBasicKeyStore::AddWords(const uint256& p_hash, SecureVector p_vchWords)
{
    LOCK(cs_KeyStore);
    nWordHash = p_hash;
    vchWords.swap(p_vchWords);
    return true;
}

bool CBasicKeyStore::AddPassphrase(const std::vector<unsigned char>& p_vchPassphrase)
{
    return AddPassphrase(SecureVector(p_vchPassphrase.begin(), p_vchPassphrase.end()));
}

bool CBasicKeyStore::AddPassphrase(SecureVector p_vchPassphrase)
{
    LOCK(cs_KeyStore);
    vchPassphrase.swap(p_vchPassphrase);
    return true;
}

bool CBasicKeyStore::HasValidBip39Seed() const
{
    LOCK(cs_KeyStore);
    return g_vchSeed.size() == BIP39_SEED_SIZE;
}

void CBasicKeyStore::GetBip39Data(uint256& p_hash, std::vector<unsigned char>& p_vchWords, std::vector<unsigned char>& p_vchPassphrase, std::vector<unsigned char>& p_vchSeed)
{
    LOCK(cs_KeyStore);
    p_hash = nWordHash;
    p_vchWords.assign(vchWords.begin(), vchWords.end());
    p_vchPassphrase.assign(vchPassphrase.begin(), vchPassphrase.end());
    p_vchSeed.assign(g_vchSeed.begin(), g_vchSeed.end());
}

bool CBasicKeyStore::AddVchSeed(const std::vector<unsigned char>& p_vchSeed)
{
    return AddVchSeed(SecureVector(p_vchSeed.begin(), p_vchSeed.end()));
}

bool CBasicKeyStore::AddVchSeed(SecureVector p_vchSeed)
{
    LOCK(cs_KeyStore);
    g_vchSeed.swap(p_vchSeed);
    return true;
}

bool CBasicKeyStore::GetBip39Seed(SecureVector& p_vchSeed) const
{
    LOCK(cs_KeyStore);
    if (g_vchSeed.size() != BIP39_SEED_SIZE) {
        SecureVector().swap(p_vchSeed);
        return false;
    }

    SecureVector seed(g_vchSeed);
    p_vchSeed.swap(seed);
    return true;
}
