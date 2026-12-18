// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2021 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <base58.h>
#include <assets/assets.h>
#include <validation.h>
#include "script/standard.h"
#include "hash.h"

#include "pubkey.h"
#include "script/script.h"
#include "util.h"
#include "utilstrencodings.h"

typedef std::vector<unsigned char> valtype;

bool fAcceptDatacarrier = DEFAULT_ACCEPT_DATACARRIER;
unsigned nMaxDatacarrierBytes = MAX_OP_RETURN_RELAY;

CScriptID::CScriptID(const CScript& in) : uint160(Hash160(in.begin(), in.end())) {}

const char* GetTxnOutputType(txnouttype t)
{
    switch (t)
    {
    case TX_NONSTANDARD: return "nonstandard";
    case TX_PUBKEY: return "pubkey";
    case TX_PUBKEYHASH: return "pubkeyhash";
    case TX_SCRIPTHASH: return "scripthash";
    case TX_MULTISIG: return "multisig";
    case TX_NULL_DATA: return "nulldata";
    case TX_RESTRICTED_ASSET_DATA: return "nullassetdata";
    case TX_WITNESS_V0_KEYHASH: return "witness_v0_keyhash";
    case TX_WITNESS_V0_SCRIPTHASH: return "witness_v0_scripthash";
    case TX_WITNESS_V2_PQ_KEYHASH: return "witness_v2_pq_keyhash";
    case TX_WITNESS_V3_PQ_SCRIPTHASH: return "witness_v3_pq_scripthash";

    /** RVN START */
    case TX_NEW_ASSET: return ASSET_NEW_STRING;
    case TX_TRANSFER_ASSET: return ASSET_TRANSFER_STRING;
    case TX_REISSUE_ASSET: return ASSET_REISSUE_STRING;
    case TX_ISSUE_MINEABLE: return "issuemineable";
    case TX_REISSUE_MINEABLE: return "reissuemineable";
    case TX_ASSET_AUTH: return "assetauth";
    /** RVN END */
    }
    return nullptr;
}

bool Solver(const CScript& scriptPubKey, txnouttype& typeRet, std::vector<std::vector<unsigned char> >& vSolutionsRet)
{
    // Templates
    static std::multimap<txnouttype, CScript> mTemplates;
    if (mTemplates.empty())
    {
        // Standard tx, sender provides pubkey, receiver adds signature
        mTemplates.insert(std::make_pair(TX_PUBKEY, CScript() << OP_PUBKEY << OP_CHECKSIG));

        // Raven address tx, sender provides hash of pubkey, receiver provides signature and pubkey
        mTemplates.insert(std::make_pair(TX_PUBKEYHASH, CScript() << OP_DUP << OP_HASH160 << OP_PUBKEYHASH << OP_EQUALVERIFY << OP_CHECKSIG));

        // Sender provides N pubkeys, receivers provides M signatures
        mTemplates.insert(std::make_pair(TX_MULTISIG, CScript() << OP_SMALLINTEGER << OP_PUBKEYS << OP_SMALLINTEGER << OP_CHECKMULTISIG));
    }

    vSolutionsRet.clear();

    // Shortcut for pay-to-script-hash, which are more constrained than the other types:
    // it is always OP_HASH160 20 [20 byte hash] OP_EQUAL
    if (scriptPubKey.IsPayToScriptHash())
    {
        typeRet = TX_SCRIPTHASH;
        std::vector<unsigned char> hashBytes(scriptPubKey.begin()+2, scriptPubKey.begin()+22);
        vSolutionsRet.push_back(hashBytes);
        return true;
    }
    /** RVN START */
    // Pay-to-asset-hash (P2AH): native witness v4, OP_4 <32-byte SHA256(preimage)>.
    // Assets held by a P2AH use the protected OP_1 OP_4 asset form and are
    // classified as asset scripts below.
    if (scriptPubKey.IsPayToAssetAuthHash()) {
        typeRet = TX_ASSET_AUTH;
        std::vector<unsigned char> hashBytes(scriptPubKey.begin()+2, scriptPubKey.begin()+34);
        vSolutionsRet.push_back(hashBytes);
        return true;
    }

    int nType = 0;
    bool fIsOwner = false;
    if (scriptPubKey.IsAssetScript(nType, fIsOwner)) {
        typeRet = (txnouttype)nType;
        std::vector<unsigned char> hashBytes(scriptPubKey.begin()+3, scriptPubKey.begin()+23);
        vSolutionsRet.push_back(hashBytes);
        return true;
    }
    /** RVN END */

    int witnessversion;
    std::vector<unsigned char> witnessprogram;
    if (scriptPubKey.IsWitnessProgram(witnessversion, witnessprogram)) {
        if (witnessversion == 0 && witnessprogram.size() == 20) {
            typeRet = TX_WITNESS_V0_KEYHASH;
            vSolutionsRet.push_back(witnessprogram);
            return true;
        }
        if (witnessversion == 0 && witnessprogram.size() == 32) {
            typeRet = TX_WITNESS_V0_SCRIPTHASH;
            vSolutionsRet.push_back(witnessprogram);
            return true;
        }
        // RIP-25: Witness v2 programs are 32-byte hashes of hybrid PQ keys
        if (witnessversion == 2 && witnessprogram.size() == 32) {
            typeRet = TX_WITNESS_V2_PQ_KEYHASH;
            vSolutionsRet.push_back(witnessprogram);
            return true;
        }
        // RIP-25: witness v3 programs are SHA256 of a post-quantum witness script
        if (witnessversion == 3 && witnessprogram.size() == 32) {
            typeRet = TX_WITNESS_V3_PQ_SCRIPTHASH;
            vSolutionsRet.push_back(witnessprogram);
            return true;
        }
        return false;
    }

    // Provably prunable, data-carrying output
    //
    // So long as script passes the IsUnspendable() test and all but the first
    // byte passes the IsPushOnly() test we don't care what exactly is in the
    // script.
    if (scriptPubKey.size() >= 1 && scriptPubKey[0] == OP_RETURN && scriptPubKey.IsPushOnly(scriptPubKey.begin()+1)) {
        typeRet = TX_NULL_DATA;
        return true;
    }

    // Provably prunable, asset data-carrying output
    //
    // So long as script passes the IsUnspendable() test and all but the first three
    // byte passes the IsPushOnly()
    if (scriptPubKey.size() >= 1 && scriptPubKey[0] == OP_RVN_ASSET && scriptPubKey.IsPushOnly(scriptPubKey.begin()+1)) {
        typeRet = TX_RESTRICTED_ASSET_DATA;

        if (scriptPubKey.size() >= 23 && scriptPubKey[1] != OP_RESERVED) {
            if (scriptPubKey[1] == 0x14) {
                std::vector<unsigned char> hashBytes(scriptPubKey.begin() + 2, scriptPubKey.begin() + 22);
                vSolutionsRet.push_back(hashBytes);
            } else if (scriptPubKey[1] == 0x15 && scriptPubKey.size() >= 24) {
                std::vector<unsigned char> typedBytes(scriptPubKey.begin() + 2, scriptPubKey.begin() + 23);
                vSolutionsRet.push_back(typedBytes);
            }
        }
        return true;
    }

    // Scan templates
    const CScript& script1 = scriptPubKey;
    for (const std::pair<txnouttype, CScript>& tplate : mTemplates)
    {
        const CScript& script2 = tplate.second;
        vSolutionsRet.clear();

        opcodetype opcode1, opcode2;
        std::vector<unsigned char> vch1, vch2;

        // Compare
        CScript::const_iterator pc1 = script1.begin();
        CScript::const_iterator pc2 = script2.begin();
        while (true)
        {
            if (pc1 == script1.end() && pc2 == script2.end())
            {
                // Found a match
                typeRet = tplate.first;
                if (typeRet == TX_MULTISIG)
                {
                    // Additional checks for TX_MULTISIG:
                    unsigned char m = vSolutionsRet.front()[0];
                    unsigned char n = vSolutionsRet.back()[0];
                    if (m < 1 || n < 1 || m > n || vSolutionsRet.size()-2 != n)
                        return false;
                }
                return true;
            }
            if (!script1.GetOp(pc1, opcode1, vch1))
                break;
            if (!script2.GetOp(pc2, opcode2, vch2))
                break;

            // Template matching opcodes:
            if (opcode2 == OP_PUBKEYS)
            {
                while (vch1.size() >= 33 && vch1.size() <= 65)
                {
                    vSolutionsRet.push_back(vch1);
                    if (!script1.GetOp(pc1, opcode1, vch1))
                        break;
                }
                if (!script2.GetOp(pc2, opcode2, vch2))
                    break;
                // Normal situation is to fall through
                // to other if/else statements
            }

            if (opcode2 == OP_PUBKEY)
            {
                if (vch1.size() < 33 || vch1.size() > 65)
                    break;
                vSolutionsRet.push_back(vch1);
            }
            else if (opcode2 == OP_PUBKEYHASH)
            {
                if (vch1.size() != sizeof(uint160))
                    break;
                vSolutionsRet.push_back(vch1);
            }
            else if (opcode2 == OP_SMALLINTEGER)
            {   // Single-byte small integer pushed onto vSolutions
                if (opcode1 == OP_0 ||
                    (opcode1 >= OP_1 && opcode1 <= OP_16))
                {
                    char n = (char)CScript::DecodeOP_N(opcode1);
                    vSolutionsRet.push_back(valtype(1, n));
                }
                else
                    break;
            }
            else if (opcode1 != opcode2 || vch1 != vch2)
            {
                // Others must match exactly
                break;
            }
        }
    }

    vSolutionsRet.clear();
    typeRet = TX_NONSTANDARD;
    return false;
}

bool ExtractDestination(const CScript& scriptPubKey, CTxDestination& addressRet)
{
    std::vector<valtype> vSolutions;
    txnouttype whichType;
    if (!Solver(scriptPubKey, whichType, vSolutions)) {
        return false;
    }

    if (whichType == TX_PUBKEY)
    {
        CPubKey pubKey(vSolutions[0]);
        if (!pubKey.IsValid())
            return false;

        addressRet = pubKey.GetID();
        return true;
    }
    else if (whichType == TX_PUBKEYHASH)
    {
        addressRet = CKeyID(uint160(vSolutions[0]));
        return true;
    }
    else if (whichType == TX_SCRIPTHASH)
    {
        addressRet = CScriptID(uint160(vSolutions[0]));
        return true;
    /** RVN START */
    } else if (whichType == TX_ASSET_AUTH) {
        addressRet = CAssetAuthID(uint256(vSolutions[0]));
        return true;
    } else if (whichType == TX_NEW_ASSET || whichType == TX_REISSUE_ASSET || whichType == TX_TRANSFER_ASSET
               || whichType == TX_ISSUE_MINEABLE || whichType == TX_REISSUE_MINEABLE) {
        // Classical and protected (OP_1 OP_1 / OP_1 OP_3 / OP_1 OP_4) asset
        // outputs are all recorded under the 20-byte holder ID in bytes 3..23.
        addressRet = CKeyID(uint160(vSolutions[0]));
        return true;
    } else if (whichType == TX_RESTRICTED_ASSET_DATA) {
        return NullAssetDataDestinationFromScript(scriptPubKey, addressRet);
    } else if (whichType == TX_WITNESS_V2_PQ_KEYHASH) {
        uint256 wp;
        memcpy(wp.begin(), vSolutions[0].data(), 32);
        addressRet = WitnessV2PQDestination(wp);
        return true;
    } else if (whichType == TX_WITNESS_V3_PQ_SCRIPTHASH) {
        uint256 sh;
        memcpy(sh.begin(), vSolutions[0].data(), 32);
        addressRet = WitnessV3PQScriptDestination(sh);
        return true;
    }
     /** RVN END */
    // Multisig txns have more than one address...
    return false;
}

bool ExtractDestinations(const CScript& scriptPubKey, txnouttype& typeRet, std::vector<CTxDestination>& addressRet, int& nRequiredRet)
{
    addressRet.clear();
    typeRet = TX_NONSTANDARD;
    std::vector<valtype> vSolutions;
    if (!Solver(scriptPubKey, typeRet, vSolutions))
        return false;
    if (typeRet == TX_NULL_DATA) {
        // This is data, not addresses
        return false;
    }

    if (typeRet == TX_MULTISIG)
    {
        nRequiredRet = vSolutions.front()[0];
        for (unsigned int i = 1; i < vSolutions.size()-1; i++)
        {
            CPubKey pubKey(vSolutions[i]);
            if (!pubKey.IsValid())
                continue;

            CTxDestination address = pubKey.GetID();
            addressRet.push_back(address);
        }

        if (addressRet.empty())
            return false;
    }
    else
    {
        nRequiredRet = 1;
        CTxDestination address;
        if (!ExtractDestination(scriptPubKey, address))
           return false;
        addressRet.push_back(address);
    }

    return true;
}

namespace
{
class CScriptVisitor : public boost::static_visitor<bool>
{
private:
    CScript *script;
public:
    explicit CScriptVisitor(CScript *scriptin) { script = scriptin; }

    bool operator()(const CNoDestination &dest) const {
        script->clear();
        return false;
    }

    bool operator()(const CKeyID &keyID) const {
        script->clear();
        *script << OP_DUP << OP_HASH160 << ToByteVector(keyID) << OP_EQUALVERIFY << OP_CHECKSIG;
        return true;
    }

    bool operator()(const CScriptID &scriptID) const {
        script->clear();
        *script << OP_HASH160 << ToByteVector(scriptID) << OP_EQUAL;
        return true;
    }

    bool operator()(const WitnessV2PQDestination &dest) const {
        script->clear();
        *script << OP_2 << ToByteVector(dest.witnessProgram);
        return true;
    }

    bool operator()(const CAssetAuthID &assetAuthID) const {
        script->clear();
        *script << OP_4 << ToByteVector(assetAuthID);
        return true;
    }

    bool operator()(const WitnessV3PQScriptDestination &dest) const {
        script->clear();
        *script << OP_3 << ToByteVector(dest.scriptHash);
        return true;
    }
};
} // namespace

namespace
{
    class CNullAssetScriptVisitor : public boost::static_visitor<bool>
    {
    private:
        CScript *script;
    public:
        explicit CNullAssetScriptVisitor(CScript *scriptin) { script = scriptin; }

        bool operator()(const CNoDestination &dest) const {
            script->clear();
            return false;
        }

        bool operator()(const CKeyID &keyID) const {
            script->clear();
            *script << OP_RVN_ASSET << ToByteVector(keyID);
            return true;
        }

        bool operator()(const CScriptID &scriptID) const {
            script->clear();
            *script << OP_RVN_ASSET << ToByteVector(scriptID);
            return true;
        }

        bool operator()(const WitnessV2PQDestination &) const {
            script->clear();
            return false;
        }

        bool operator()(const WitnessV3PQScriptDestination &) const {
            script->clear();
            return false;
        }

        bool operator()(const CAssetAuthID &assetAuthID) const {
            script->clear();
            std::vector<unsigned char> payload;
            payload.push_back(static_cast<unsigned char>(NullAssetDataDestType::P2AH));
            payload.insert(payload.end(), assetAuthID.begin(), assetAuthID.end());
            *script << OP_RVN_ASSET << ToByteVector(payload);
            return true;
        }
    };
} // namespace

uint160 AssetAuthIndexHash(const CScript& p2ahScript)
{
    if (!p2ahScript.IsPayToAssetAuthHash())
        return uint160();
    return Hash160(p2ahScript.begin() + 2, p2ahScript.begin() + 34);
}

std::string AssetAuthIndexLabel(const uint160& indexHash)
{
    return "p2ah-index:" + indexHash.GetHex();
}

bool NullAssetDataScriptUsesTypedDestination(const CScript& scriptPubKey)
{
    return scriptPubKey.IsTypedNullAssetTxDataScript();
}

size_t NullAssetTxDataPayloadOffset(const CScript& scriptPubKey)
{
    // Decoder only: callers decide whether the typed form is active.
    if (!scriptPubKey.IsNullAssetTxDataScript(true))
        return 0;
    if (scriptPubKey[1] == 0x14)
        return NULL_ASSET_DATA_PAYLOAD_OFFSET_LEGACY;
    if (scriptPubKey[1] == 0x15)
        return NULL_ASSET_DATA_PAYLOAD_OFFSET_TYPED;
    if (scriptPubKey[1] == 0x21)
        return NULL_ASSET_DATA_PAYLOAD_OFFSET_TYPED32;
    return 0;
}

bool NullAssetDataDestinationFromScript(const CScript& scriptPubKey, CTxDestination& dest)
{
    // Decoder only: callers decide whether the typed form is active.
    if (!scriptPubKey.IsNullAssetTxDataScript(true))
        return false;

    if (scriptPubKey[1] == 0x14) {
        if (scriptPubKey.size() < 22)
            return false;
        dest = CKeyID(uint160(std::vector<unsigned char>(scriptPubKey.begin() + 2, scriptPubKey.begin() + 22)));
        return true;
    }

    // Typed push33: a 32-byte P2AH identity
    if (scriptPubKey[1] == 0x21) {
        if (scriptPubKey.size() < 35 || static_cast<NullAssetDataDestType>(scriptPubKey[2]) != NullAssetDataDestType::P2AH)
            return false;
        dest = CAssetAuthID(uint256(std::vector<unsigned char>(scriptPubKey.begin() + 3, scriptPubKey.begin() + 35)));
        return true;
    }

    if (scriptPubKey[1] != 0x15 || scriptPubKey.size() < 23)
        return false;

    const uint8_t nType = scriptPubKey[2];
    const uint160 hash(std::vector<unsigned char>(scriptPubKey.begin() + 3, scriptPubKey.begin() + 23));
    switch (static_cast<NullAssetDataDestType>(nType)) {
        case NullAssetDataDestType::P2PKH:
            dest = CKeyID(hash);
            return true;
        case NullAssetDataDestType::P2SH:
            dest = CScriptID(hash);
            return true;
        case NullAssetDataDestType::P2AH:
            // P2AH identities are 32 bytes and use the push33 form
            return false;
        default:
            return false;
    }
}

CScript GetScriptForDestination(const CTxDestination& dest)
{
    CScript script;

    boost::apply_visitor(CScriptVisitor(&script), dest);
    return script;
}

CScript GetScriptForNullAssetDataDestination(const CTxDestination &dest)
{
    CScript script;

    boost::apply_visitor(CNullAssetScriptVisitor(&script), dest);
    return script;
}

CScript GetScriptForRawPubKey(const CPubKey& pubKey)
{
    return CScript() << std::vector<unsigned char>(pubKey.begin(), pubKey.end()) << OP_CHECKSIG;
}

CScript GetScriptForMultisig(int nRequired, const std::vector<CPubKey>& keys)
{
    CScript script;

    script << CScript::EncodeOP_N(nRequired);
    for (const CPubKey& key : keys)
        script << ToByteVector(key);
    script << CScript::EncodeOP_N(keys.size()) << OP_CHECKMULTISIG;
    return script;
}

CScript GetScriptForWitness(const CScript& redeemscript)
{
    CScript ret;

    txnouttype typ;
    std::vector<std::vector<unsigned char> > vSolutions;
    if (Solver(redeemscript, typ, vSolutions)) {
        if (typ == TX_PUBKEY) {
            unsigned char h160[20];
            CHash160().Write(&vSolutions[0][0], vSolutions[0].size()).Finalize(h160);
            ret << OP_0 << std::vector<unsigned char>(&h160[0], &h160[20]);
            return ret;
        } else if (typ == TX_PUBKEYHASH) {
           ret << OP_0 << vSolutions[0];
           return ret;
        }
    }
    uint256 hash;
    CSHA256().Write(&redeemscript[0], redeemscript.size()).Finalize(hash.begin());
    ret << OP_0 << ToByteVector(hash);
    return ret;
}

CScript GetScriptForWitnessV2PQ(const uint256& witnessProgram)
{
    CScript ret;
    ret << OP_2 << ToByteVector(witnessProgram);
    return ret;
}

CScript GetScriptForWitnessV3PQScript(const CScript& witnessScript)
{
    uint256 hash;
    CSHA256().Write(witnessScript.data(), witnessScript.size()).Finalize(hash.begin());
    CScript ret;
    ret << OP_3 << ToByteVector(hash);
    return ret;
}

bool IsValidDestination(const CTxDestination& dest) {
    return dest.which() != 0;
}

bool IsSupportedAssetDestination(const CTxDestination& dest)
{
    return boost::get<CKeyID>(&dest) != nullptr || boost::get<CAssetAuthID>(&dest) != nullptr;
}

bool IsSupportedNullAssetDestination(const CTxDestination& dest)
{
    return boost::get<CKeyID>(&dest) != nullptr || boost::get<CScriptID>(&dest) != nullptr ||
           boost::get<CAssetAuthID>(&dest) != nullptr;
}
