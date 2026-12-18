// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2021 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <util.h>
#include "ismine.h"

#include "assets/assets.h"
#include "key.h"
#include "keystore.h"
#include "script/script.h"
#include "script/standard.h"
#include "script/sign.h"
#include "crypto/sha256.h"
#include "validation.h"


typedef std::vector<unsigned char> valtype;

/**
 * P2AH-based asset outputs (asset data appended to a P2AH base script) belong
 * to a watched P2AH address, but their full script never matches the bare
 * watch-only script registered by addassetauthaddress. Track them as
 * watch-only when the wallet watches that P2AH identity and knows its
 * preimage, so inbound transfers from third parties reach the wallet. They
 * remain non-spendable by signatures (no SPENDABLE bit is ever returned).
 */
static bool IsWatchedAssetAuthOutput(const CKeyStore& keystore, const CScript& scriptPubKey, const valtype& hashBytes)
{
    // Native witness-v4 P2AH (32-byte commitment) or an asset held by a P2AH
    // (commitment in the trailing program slot).
    uint256 authHash;
    if (scriptPubKey.IsPayToAssetAuthHash()) {
        if (hashBytes.size() != 32)
            return false;
        authHash = uint256(hashBytes);
    } else if (!AssetAuthHashFromScript(scriptPubKey, authHash)) {
        return false;
    }
    std::vector<unsigned char> vchPreimage;
    return keystore.GetAssetAuthPreimage(authHash, vchPreimage);
}

unsigned int HaveKeys(const std::vector<valtype>& pubkeys, const CKeyStore& keystore)
{
    unsigned int nResult = 0;
    for (const valtype& pubkey : pubkeys)
    {
        CKeyID keyID = CPubKey(pubkey).GetID();
        if (keystore.HaveKey(keyID))
            ++nResult;
    }
    return nResult;
}

isminetype IsMine(const CKeyStore& keystore, const CScript& scriptPubKey, SigVersion sigversion)
{
    bool isInvalid = false;
    return IsMine(keystore, scriptPubKey, isInvalid, sigversion);
}

isminetype IsMine(const CKeyStore& keystore, const CTxDestination& dest, SigVersion sigversion)
{
    bool isInvalid = false;
    return IsMine(keystore, dest, isInvalid, sigversion);
}

isminetype IsMine(const CKeyStore &keystore, const CTxDestination& dest, bool& isInvalid, SigVersion sigversion)
{
    CScript script = GetScriptForDestination(dest);
    return IsMine(keystore, script, isInvalid, sigversion);
}

isminetype IsMine(const CKeyStore &keystore, const CScript& scriptPubKey, bool& isInvalid, SigVersion sigversion)
{
    isInvalid = false;

    std::vector<valtype> vSolutions;
    txnouttype whichType;
    if (!Solver(scriptPubKey, whichType, vSolutions)) {
        if (keystore.HaveWatchOnly(scriptPubKey))
            return ISMINE_WATCH_UNSOLVABLE;
        return ISMINE_NO;
    }
    CKeyID keyID;
    switch (whichType) {
        case TX_NONSTANDARD:
        case TX_NULL_DATA:
            break;
        case TX_RESTRICTED_ASSET_DATA:
            break;
        case TX_PUBKEY:
            keyID = CPubKey(vSolutions[0]).GetID();
            if (sigversion != SIGVERSION_BASE && vSolutions[0].size() != 33) {
                isInvalid = true;
                return ISMINE_NO;
            }
            if (keystore.HaveKey(keyID))
                return ISMINE_SPENDABLE;
            break;
        case TX_WITNESS_V0_KEYHASH: {
            if (!keystore.HaveCScript(CScriptID(CScript() << OP_0 << vSolutions[0]))) {
                // We do not support bare witness outputs unless the P2SH version of it would be
                // acceptable as well. This protects against matching before segwit activates.
                // This also applies to the P2WSH case.
                break;
            }
            isminetype ret = ::IsMine(keystore, GetScriptForDestination(CKeyID(uint160(vSolutions[0]))), isInvalid,
                                      SIGVERSION_WITNESS_V0);
            if (ret == ISMINE_SPENDABLE || ret == ISMINE_WATCH_SOLVABLE || (ret == ISMINE_NO && isInvalid))
                return ret;
            break;
        }
        case TX_PUBKEYHASH:
            keyID = CKeyID(uint160(vSolutions[0]));
            if (sigversion != SIGVERSION_BASE) {
                CPubKey pubkey;
                if (keystore.GetPubKey(keyID, pubkey) && !pubkey.IsCompressed()) {
                    isInvalid = true;
                    return ISMINE_NO;
                }
            }
            if (keystore.HaveKey(keyID))
                return ISMINE_SPENDABLE;
            break;
        case TX_SCRIPTHASH: {
            CScriptID scriptID = CScriptID(uint160(vSolutions[0]));
            CScript subscript;
            if (keystore.GetCScript(scriptID, subscript)) {
                isminetype ret = IsMine(keystore, subscript, isInvalid);
                if (ret == ISMINE_SPENDABLE || ret == ISMINE_WATCH_SOLVABLE || (ret == ISMINE_NO && isInvalid))
                    return ret;
            }
            break;
        }
        case TX_WITNESS_V0_SCRIPTHASH: {
            if (!keystore.HaveCScript(CScriptID(CScript() << OP_0 << vSolutions[0]))) {
                break;
            }
            uint160 hash;
            CRIPEMD160().Write(&vSolutions[0][0], vSolutions[0].size()).Finalize(hash.begin());
            CScriptID scriptID = CScriptID(hash);
            CScript subscript;
            if (keystore.GetCScript(scriptID, subscript)) {
                isminetype ret = IsMine(keystore, subscript, isInvalid, SIGVERSION_WITNESS_V0);
                if (ret == ISMINE_SPENDABLE || ret == ISMINE_WATCH_SOLVABLE || (ret == ISMINE_NO && isInvalid))
                    return ret;
            }
            break;
        }

        case TX_WITNESS_V3_PQ_SCRIPTHASH: {
            // RIP-25 witness v3: spendable when the wallet holds the witness script
            // and every key it names. Partly owned scripts are only watched, and so
            // are timelocked ones: coin selection cannot satisfy their lock, and one
            // selected coin would fail signing for the whole transaction.
            if (vSolutions[0].size() == 32) {
                uint256 scriptHash;
                memcpy(scriptHash.begin(), vSolutions[0].data(), 32);
                CScript witnessScript;
                int nRequired = 0;
                bool fSingle = false;
                bool fTimelocked = false;
                std::vector<valtype> keys;
                if (keystore.GetWitnessV3Script(scriptHash, witnessScript) &&
                    ParsePQScriptTemplate(witnessScript, nRequired, keys, fSingle, &fTimelocked) &&
                    !fTimelocked) {
                    bool fAll = true;
                    for (const valtype& key : keys) {
                        uint256 program;
                        CSHA256().Write(key.data(), key.size()).Finalize(program.begin());
                        if (!keystore.HavePQKey(program)) {
                            fAll = false;
                            break;
                        }
                    }
                    if (fAll)
                        return ISMINE_SPENDABLE;
                }
            }
            break;
        }

        case TX_WITNESS_V2_PQ_KEYHASH: {
            // RIP-25: PQ witness v2: check if we have the ML-DSA key for this witness program
            if (vSolutions[0].size() == 32) {
                uint256 wp;
                memcpy(wp.begin(), vSolutions[0].data(), 32);
                if (keystore.HavePQKey(wp))
                    return ISMINE_SPENDABLE;
            }
            break;
        }

        case TX_MULTISIG: {
            // Only consider transactions "mine" if we own ALL the
            // keys involved. Multi-signature transactions that are
            // partially owned (somebody else has a key that can spend
            // them) enable spend-out-from-under-you attacks, especially
            // in shared-wallet situations.
            std::vector<valtype> keys(vSolutions.begin() + 1, vSolutions.begin() + vSolutions.size() - 1);
            if (sigversion != SIGVERSION_BASE) {
                for (size_t i = 0; i < keys.size(); i++) {
                    if (keys[i].size() != 33) {
                        isInvalid = true;
                        return ISMINE_NO;
                    }
                }
            }
            if (HaveKeys(keys, keystore) == keys.size())
                return ISMINE_SPENDABLE;
            break;
        }
            /** RVN START */
        case TX_NEW_ASSET: {
            if (!AreAssetsDeployed())
                return ISMINE_NO;
            uint256 program;
            if (IsWatchedAssetAuthOutput(keystore, scriptPubKey, vSolutions[0]))
                return ISMINE_WATCH_SOLVABLE;
            if (IsPQOnlyAssetScript(scriptPubKey, program))
                break;
            keyID = CKeyID(uint160(vSolutions[0]));
            if (sigversion != SIGVERSION_BASE) {
                CPubKey pubkey;
                if (keystore.GetPubKey(keyID, pubkey) && !pubkey.IsCompressed()) {
                    isInvalid = true;
                    return ISMINE_NO;
                }
            }
            if (keystore.HaveKey(keyID))
                return ISMINE_SPENDABLE;
            break;

        }

        case TX_TRANSFER_ASSET: {
            if (!AreAssetsDeployed())
                return ISMINE_NO;
            uint256 program;
            if (IsWatchedAssetAuthOutput(keystore, scriptPubKey, vSolutions[0]))
                return ISMINE_WATCH_SOLVABLE;
            if (IsPQOnlyAssetScript(scriptPubKey, program))
                break;
            keyID = CKeyID(uint160(vSolutions[0]));
            if (sigversion != SIGVERSION_BASE) {
                CPubKey pubkey;
                if (keystore.GetPubKey(keyID, pubkey) && !pubkey.IsCompressed()) {
                    isInvalid = true;
                    return ISMINE_NO;
                }
            }
            if (keystore.HaveKey(keyID))
                return ISMINE_SPENDABLE;
            break;
        }

        case TX_REISSUE_ASSET: {
            if (!AreAssetsDeployed())
                return ISMINE_NO;
            uint256 program;
            if (IsWatchedAssetAuthOutput(keystore, scriptPubKey, vSolutions[0]))
                return ISMINE_WATCH_SOLVABLE;
            if (IsPQOnlyAssetScript(scriptPubKey, program))
                break;
            keyID = CKeyID(uint160(vSolutions[0]));
            if (sigversion != SIGVERSION_BASE) {
                CPubKey pubkey;
                if (keystore.GetPubKey(keyID, pubkey) && !pubkey.IsCompressed()) {
                    isInvalid = true;
                    return ISMINE_NO;
                }
            }
            if (keystore.HaveKey(keyID))
                return ISMINE_SPENDABLE;
            break;
        }

        case TX_ASSET_AUTH: {
            // P2AH outputs are never ISMINE_SPENDABLE even if the wallet knows the
            // preimage. They are not spendable by signatures, only by moving the
            // committed owner assets, so they must never be selected as inputs by
            // normal wallet coin selection. Wallets track them as watch-only.
            break;
        }
            /** RVN END*/
    }

    if (keystore.HaveWatchOnly(scriptPubKey)) {
        // TODO: This could be optimized some by doing some work after the above solver
        SignatureData sigs;
        return ProduceSignature(DummySignatureCreator(&keystore), scriptPubKey, sigs) ? ISMINE_WATCH_SOLVABLE : ISMINE_WATCH_UNSOLVABLE;
    }
    return ISMINE_NO;
}
