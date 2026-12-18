// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2021 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "script/sign.h"

#include "assets/assets.h"
#include "key.h"
#include "keystore.h"
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "script/standard.h"
#include "uint256.h"
#include "pqkey.h"
#include "crypto/mldsa.h"
#include "crypto/sha256.h"

#include <set>


typedef std::vector<unsigned char> valtype;

TransactionSignatureCreator::TransactionSignatureCreator(const CKeyStore* keystoreIn, const CTransaction* txToIn, unsigned int nInIn, const CAmount& amountIn, int nHashTypeIn) : BaseSignatureCreator(keystoreIn), txTo(txToIn), nIn(nInIn), nHashType(nHashTypeIn), amount(amountIn), checker(txTo, nIn, amountIn) {}

TransactionSignatureCreator::TransactionSignatureCreator(const CKeyStore* keystoreIn, const CTransaction* txToIn, unsigned int nInIn, const CAmount& amountIn, int nHashTypeIn, const Consensus::PQSignatureContext& pqSignatureContextIn) : BaseSignatureCreator(keystoreIn), txTo(txToIn), nIn(nInIn), nHashType(nHashTypeIn), amount(amountIn), checker(txTo, nIn, amountIn, pqSignatureContextIn) {}

bool TransactionSignatureCreator::CreateSig(std::vector<unsigned char>& vchSig, const CKeyID& address, const CScript& scriptCode, SigVersion sigversion) const
{
    CKey key;
    if (!keystore->GetKey(address, key))
        return false;

    // Signing with uncompressed keys is disabled in witness scripts
    if (sigversion == SIGVERSION_WITNESS_V0 && !key.IsCompressed())
        return false;

    uint256 hash = SignatureHash(scriptCode, *txTo, nIn, nHashType, amount, sigversion);
    if (!key.Sign(hash, vchSig))
        return false;
    vchSig.push_back((unsigned char)nHashType);
    return true;
}

static bool Sign1(const CKeyID& address, const BaseSignatureCreator& creator, const CScript& scriptCode, std::vector<valtype>& ret, SigVersion sigversion)
{
    std::vector<unsigned char> vchSig;
    if (!creator.CreateSig(vchSig, address, scriptCode, sigversion))
        return false;
    ret.push_back(vchSig);
    return true;
}

static bool SignN(const std::vector<valtype>& multisigdata, const BaseSignatureCreator& creator, const CScript& scriptCode, std::vector<valtype>& ret, SigVersion sigversion)
{
    int nSigned = 0;
    int nRequired = multisigdata.front()[0];
    for (unsigned int i = 1; i < multisigdata.size()-1 && nSigned < nRequired; i++)
    {
        const valtype& pubkey = multisigdata[i];
        CKeyID keyID = CPubKey(pubkey).GetID();
        if (Sign1(keyID, creator, scriptCode, ret, sigversion))
            ++nSigned;
    }
    return nSigned==nRequired;
}

/**
 * Sign scriptPubKey using signature made with creator.
 * Signatures are returned in scriptSigRet (or returns false if scriptPubKey can't be signed),
 * unless whichTypeRet is TX_SCRIPTHASH, in which case scriptSigRet is the redemption script.
 * Returns false if scriptPubKey could not be completely satisfied.
 */
/**
 * RIP-25 witness v3 templates the wallet can satisfy:
 *   <pk> OP_CHECKSIG
 *   OP_m <pk>... OP_n OP_CHECKMULTISIG
 * optionally behind "<n> OP_CHECKLOCKTIMEVERIFY OP_DROP" or
 * "<n> OP_CHECKSEQUENCEVERIFY OP_DROP". Keys are 1312-byte ML-DSA-44 keys.
 */
bool ParsePQScriptTemplate(const CScript& script, int& nRequired, std::vector<valtype>& keys, bool& fSingle, bool* pfTimelocked)
{
    keys.clear();
    if (pfTimelocked)
        *pfTimelocked = false;
    std::vector<std::pair<opcodetype, valtype>> ops;
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    valtype data;
    while (pc < script.end()) {
        if (!script.GetOp(pc, opcode, data))
            return false;
        ops.emplace_back(opcode, data);
    }
    size_t i = 0;
    if (ops.size() >= 3 && (ops[1].first == OP_CHECKLOCKTIMEVERIFY || ops[1].first == OP_CHECKSEQUENCEVERIFY) &&
        ops[2].first == OP_DROP) {
        // The lock value must be a plain number push
        if (ops[0].first > OP_PUSHDATA4 && (ops[0].first < OP_1 || ops[0].first > OP_16))
            return false;
        if (pfTimelocked)
            *pfTimelocked = true;
        i = 3;
    }
    const size_t n = ops.size() - i;
    if (n == 2 && ops[i].second.size() == 1312 && ops[i + 1].first == OP_CHECKSIG) {
        keys.push_back(ops[i].second);
        nRequired = 1;
        fSingle = true;
        return true;
    }
    if (n >= 4 && ops.back().first == OP_CHECKMULTISIG) {
        const opcodetype opM = ops[i].first;
        const opcodetype opN = ops[ops.size() - 2].first;
        if (opM < OP_1 || opM > OP_16 || opN < OP_1 || opN > OP_16)
            return false;
        const int m = CScript::DecodeOP_N(opM);
        const int nKeys = CScript::DecodeOP_N(opN);
        if ((size_t)nKeys != n - 3 || m > nKeys)
            return false;
        for (size_t k = i + 1; k < ops.size() - 2; ++k) {
            if (ops[k].second.size() != 1312)
                return false;
            keys.push_back(ops[k].second);
        }
        nRequired = m;
        fSingle = false;
        return true;
    }
    return false;
}

static uint256 PQKeyProgram(const valtype& pubkey)
{
    uint256 program;
    CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(program.begin());
    return program;
}

/** Sign a v3 witness script with the wallet's ML-DSA keys. Returns true when complete;
 *  partial m-of-n signatures are left in witnessOut for CombineSignatures. */
static bool SignPQScript(const BaseSignatureCreator& creator, const CScript& script, std::vector<valtype>& witnessOut)
{
    int nRequired = 0;
    bool fSingle = false;
    std::vector<valtype> keys;
    if (!ParsePQScriptTemplate(script, nRequired, keys, fSingle))
        return false;
    const TransactionSignatureCreator* txCreator = dynamic_cast<const TransactionSignatureCreator*>(&creator);
    if (!txCreator || !Consensus::IsValidPQSignatureContext(txCreator->GetPQSignatureContext()))
        return false;
    const int nHashType = txCreator->GetHashType();
    const uint256 sighash = SignatureHash(script, *txCreator->GetTransaction(), txCreator->GetInput(),
                                          nHashType, txCreator->GetAmount(), SIGVERSION_WITNESS_V3_PQ);
    std::vector<valtype> sigs;
    for (const valtype& key : keys) {
        if ((int)sigs.size() >= nRequired)
            break;
        CPQKey pqKey;
        if (!creator.KeyStore().GetPQKey(PQKeyProgram(key), pqKey))
            continue;
        valtype sig;
        if (!pqKey.Sign(sighash, sig, txCreator->GetPQSignatureContext().data(),
                        txCreator->GetPQSignatureContext().size()))
            return false;
        sig.push_back((unsigned char)nHashType);
        sigs.push_back(sig);
    }
    witnessOut.clear();
    if (!fSingle)
        witnessOut.push_back(valtype()); // CHECKMULTISIG dummy
    const bool complete = (int)sigs.size() >= nRequired;
    for (int k = 0; k < nRequired; ++k)
        witnessOut.push_back(k < (int)sigs.size() ? sigs[k] : valtype());
    witnessOut.push_back(valtype(script.begin(), script.end()));
    return complete;
}

/** Merge partial v3 signatures: keep each signature that verifies against a template key, in key order. */
static std::vector<valtype> CombinePQScript(const BaseSignatureChecker& checker, const valtype& program,
                                            const std::vector<valtype>& w1, const std::vector<valtype>& w2)
{
    // Only trust a witness whose script hashes to the program being spent, so a
    // malformed partial transaction cannot displace a good one.
    const auto commits = [&program](const std::vector<valtype>& w) {
        if (w.empty() || program.size() != 32)
            return false;
        unsigned char hash[CSHA256::OUTPUT_SIZE];
        CSHA256().Write(w.back().data(), w.back().size()).Finalize(hash);
        return std::equal(program.begin(), program.end(), hash);
    };
    const bool fFirst = commits(w1);
    if (!fFirst && !commits(w2))
        return w1.size() >= w2.size() ? w1 : w2;
    const std::vector<valtype>& withScript = fFirst ? w1 : w2;
    const CScript script(withScript.back().begin(), withScript.back().end());
    int nRequired = 0;
    bool fSingle = false;
    std::vector<valtype> keys;
    if (!ParsePQScriptTemplate(script, nRequired, keys, fSingle))
        return withScript;
    std::set<valtype> candidates;
    for (const auto* w : {&w1, &w2})
        for (size_t i = 0; i + 1 < w->size(); ++i)
            if (!(*w)[i].empty())
                candidates.insert((*w)[i]);
    std::vector<valtype> ordered;
    for (const valtype& key : keys) {
        if ((int)ordered.size() >= nRequired)
            break;
        for (const valtype& sig : candidates) {
            if (checker.CheckSig(sig, key, script, SIGVERSION_WITNESS_V3_PQ)) {
                ordered.push_back(sig);
                break;
            }
        }
    }
    std::vector<valtype> out;
    if (!fSingle)
        out.push_back(valtype());
    for (int k = 0; k < nRequired; ++k)
        out.push_back(k < (int)ordered.size() ? ordered[k] : valtype());
    out.push_back(valtype(script.begin(), script.end()));
    return out;
}


static bool SignStep(const BaseSignatureCreator& creator, const CScript& scriptPubKey,
                     std::vector<valtype>& ret, txnouttype& whichTypeRet, SigVersion sigversion)
{
    CScript scriptRet;
    uint160 h160;
    ret.clear();

    std::vector<valtype> vSolutions;
    if (!Solver(scriptPubKey, whichTypeRet, vSolutions))
        return false;

    CKeyID keyID;
    switch (whichTypeRet)
    {
    case TX_NONSTANDARD:
    case TX_NULL_DATA:
        return false;
    case TX_RESTRICTED_ASSET_DATA:
        return false;
    /** RVN START */
    case TX_NEW_ASSET:
    case TX_TRANSFER_ASSET:
    case TX_REISSUE_ASSET:
    case TX_ISSUE_MINEABLE:
    case TX_REISSUE_MINEABLE:
        {
        uint256 program;
        int nProtectedVersion = 0;
        if (scriptPubKey.size() > 0 && scriptPubKey[0] == OP_1 &&
            GetPQAssetProgramVersion(scriptPubKey, program, nProtectedVersion)) {
            if (nProtectedVersion == 2) {
                // Held at a PQ key: empty scriptSig; the matching witness-v2
                // anchor input carries the ML-DSA signature.
                CPQKey pqKey;
                return creator.KeyStore().GetPQKey(program, pqKey) && pqKey.IsValid();
            }
            if (nProtectedVersion == 4) {
                // Held by a P2AH: the canonical preimage is the only scriptSig push.
                std::vector<unsigned char> vchPreimage;
                if (creator.KeyStore().GetAssetAuthPreimage(program, vchPreimage)) {
                    ret.push_back(vchPreimage);
                    return true;
                }
                return false;
            }
            // Held at a PQ script: empty scriptSig; the witness-v3 anchor runs the script.
            return creator.KeyStore().HaveWitnessV3Script(program);
        }
        }
        keyID = CKeyID(uint160(vSolutions[0]));
        if (!Sign1(keyID, creator, scriptPubKey, ret, sigversion))
            return false;
        else
        {
            CPubKey vch;
            creator.KeyStore().GetPubKey(keyID, vch);
            ret.push_back(ToByteVector(vch));
        }
        return true;

    case TX_ASSET_AUTH:
        // Native witness-v4 P2AH: ProduceSignature places the preimage in the witness.
        ret.push_back(vSolutions[0]);
        return true;
    /** RVN END */
    case TX_PUBKEY:
        keyID = CPubKey(vSolutions[0]).GetID();
        return Sign1(keyID, creator, scriptPubKey, ret, sigversion);
    case TX_PUBKEYHASH:
        keyID = CKeyID(uint160(vSolutions[0]));
        if (!Sign1(keyID, creator, scriptPubKey, ret, sigversion))
            return false;
        else
        {
            CPubKey vch;
            creator.KeyStore().GetPubKey(keyID, vch);
            ret.push_back(ToByteVector(vch));
        }
        return true;
    case TX_SCRIPTHASH:
        if (creator.KeyStore().GetCScript(uint160(vSolutions[0]), scriptRet)) {
            ret.push_back(std::vector<unsigned char>(scriptRet.begin(), scriptRet.end()));
            return true;
        }
        return false;

    case TX_MULTISIG:
        ret.push_back(valtype()); // workaround CHECKMULTISIG bug
        return (SignN(vSolutions, creator, scriptPubKey, ret, sigversion));

    case TX_WITNESS_V0_KEYHASH:
        ret.push_back(vSolutions[0]);
        return true;

    case TX_WITNESS_V0_SCRIPTHASH:
        CRIPEMD160().Write(&vSolutions[0][0], vSolutions[0].size()).Finalize(h160.begin());
        if (creator.KeyStore().GetCScript(h160, scriptRet)) {
            ret.push_back(std::vector<unsigned char>(scriptRet.begin(), scriptRet.end()));
            return true;
        }
        return false;

    case TX_WITNESS_V2_PQ_KEYHASH:
        // RIP-25: Return the witness program hash; actual signing happens in ProduceSignature
        ret.push_back(vSolutions[0]);
        return true;

    case TX_WITNESS_V3_PQ_SCRIPTHASH:
        // RIP-25 v3: the witness script is fetched and signed in ProduceSignature
        ret.push_back(vSolutions[0]);
        return true;

    default:
        return false;
    }
}

static CScript PushAll(const std::vector<valtype>& values)
{
    CScript result;
    for (const valtype& v : values) {
        if (v.size() == 0) {
            result << OP_0;
        } else if (v.size() == 1 && v[0] >= 1 && v[0] <= 16) {
            result << CScript::EncodeOP_N(v[0]);
        } else {
            result << v;
        }
    }
    return result;
}

bool ProduceSignature(const BaseSignatureCreator& creator, const CScript& fromPubKey, SignatureData& sigdata)
{
    CScript script = fromPubKey;
    std::vector<valtype> result;
    txnouttype whichType;
    bool solved = SignStep(creator, script, result, whichType, SIGVERSION_BASE);
    bool P2SH = false;
    CScript subscript;
    sigdata.scriptWitness.stack.clear();

    if (solved && whichType == TX_SCRIPTHASH)
    {
        // Solver returns the subscript that needs to be evaluated;
        // the final scriptSig is the signatures from that
        // and then the serialized subscript:
        script = subscript = CScript(result[0].begin(), result[0].end());
        solved = solved && SignStep(creator, script, result, whichType, SIGVERSION_BASE) && whichType != TX_SCRIPTHASH;
        P2SH = true;
    }

    if (solved && whichType == TX_WITNESS_V0_KEYHASH)
    {
        CScript witnessscript;
        witnessscript << OP_DUP << OP_HASH160 << ToByteVector(result[0]) << OP_EQUALVERIFY << OP_CHECKSIG;
        txnouttype subType;
        solved = solved && SignStep(creator, witnessscript, result, subType, SIGVERSION_WITNESS_V0);
        sigdata.scriptWitness.stack = result;
        result.clear();
    }
    else if (solved && whichType == TX_WITNESS_V0_SCRIPTHASH)
    {
        CScript witnessscript(result[0].begin(), result[0].end());
        txnouttype subType;
        solved = solved && SignStep(creator, witnessscript, result, subType, SIGVERSION_WITNESS_V0) && subType != TX_SCRIPTHASH && subType != TX_WITNESS_V0_SCRIPTHASH && subType != TX_WITNESS_V0_KEYHASH;
        result.push_back(std::vector<unsigned char>(witnessscript.begin(), witnessscript.end()));
        sigdata.scriptWitness.stack = result;
        result.clear();
    }
    else if (solved && whichType == TX_WITNESS_V2_PQ_KEYHASH)
    {
        // RIP-25: Witness v2 ML-DSA-44 signing
        // result[0] = 32-byte witness program (SHA256 of ML-DSA pubkey)
        uint256 witnessProgram;
        if (result[0].size() == 32) {
            memcpy(witnessProgram.begin(), result[0].data(), 32);
        }

        CPQKey pqKey;
        CPQPubKey pqPubKey;
        if (creator.KeyStore().HavePQKey(witnessProgram) &&
            creator.KeyStore().GetPQKey(witnessProgram, pqKey) &&
            creator.KeyStore().GetPQPubKey(witnessProgram, pqPubKey))
        {
            // Compute sighash for witness v2
            const TransactionSignatureCreator* txCreator =
                dynamic_cast<const TransactionSignatureCreator*>(&creator);
            if (txCreator && txCreator->GetHashType() == SIGHASH_ALL &&
                Consensus::IsValidPQSignatureContext(txCreator->GetPQSignatureContext())) {
                CScript pqScriptCode; // empty for witness v2
                uint256 sighash = SignatureHash(pqScriptCode, *txCreator->GetTransaction(),
                    txCreator->GetInput(), SIGHASH_ALL,
                    txCreator->GetAmount(), SIGVERSION_WITNESS_V2_PQ);

                std::vector<unsigned char> mldsa_sig;
                if (pqKey.Sign(sighash, mldsa_sig,
                               txCreator->GetPQSignatureContext().data(),
                               txCreator->GetPQSignatureContext().size())) {
                    sigdata.scriptWitness.stack.clear();
                    sigdata.scriptWitness.stack.push_back(mldsa_sig);
                    sigdata.scriptWitness.stack.push_back(pqPubKey.GetVch());
                } else {
                    solved = false;
                }
            } else {
                // Non-transaction creator (e.g. DummySignatureCreator): cannot sign.
                // Fee estimation handles this in DummySignTx with correctly-sized dummy witness.
                solved = false;
            }
        } else {
            solved = false;
        }
        result.clear();
    }

    else if (solved && whichType == TX_WITNESS_V3_PQ_SCRIPTHASH)
    {
        // RIP-25 witness v3: sign the stored witness script's template
        uint256 scriptHash;
        if (result.size() == 1 && result[0].size() == 32)
            memcpy(scriptHash.begin(), result[0].data(), 32);
        CScript witnessScript;
        std::vector<valtype> witness;
        if (creator.KeyStore().GetWitnessV3Script(scriptHash, witnessScript)) {
            solved = SignPQScript(creator, witnessScript, witness);
            sigdata.scriptWitness.stack = witness;
        } else {
            solved = false;
        }
        result.clear();
    }
    else if (solved && whichType == TX_ASSET_AUTH)
    {
        // RIP-25 native witness-v4 P2AH: witness [preimage], empty scriptSig.
        uint256 authHash;
        if (result.size() == 1 && result[0].size() == 32)
            memcpy(authHash.begin(), result[0].data(), 32);
        std::vector<unsigned char> vchPreimage;
        if (creator.KeyStore().GetAssetAuthPreimage(authHash, vchPreimage)) {
            sigdata.scriptWitness.stack.clear();
            sigdata.scriptWitness.stack.push_back(vchPreimage);
        } else {
            solved = false;
        }
        result.clear();
    }

    if (P2SH) {
        result.push_back(std::vector<unsigned char>(subscript.begin(), subscript.end()));
    }
    sigdata.scriptSig = PushAll(result);

    // Test the completed solution. PQ signing must validate under the active
    // witness-v2 rules even though activation is applied contextually elsewhere.
    unsigned int verifyFlags = STANDARD_SCRIPT_VERIFY_FLAGS;
    if (whichType == TX_WITNESS_V2_PQ_KEYHASH) verifyFlags |= SCRIPT_VERIFY_PQ_HYBRID;
    if (whichType == TX_ASSET_AUTH) verifyFlags |= SCRIPT_VERIFY_ASSETAUTH_V4;
    if (whichType == TX_WITNESS_V3_PQ_SCRIPTHASH) verifyFlags |= SCRIPT_VERIFY_PQ_HYBRID;
    return solved && VerifyScript(sigdata.scriptSig, fromPubKey, &sigdata.scriptWitness, verifyFlags, creator.Checker());
}

SignatureData DataFromTransaction(const CMutableTransaction& tx, unsigned int nIn)
{
    SignatureData data;
    assert(tx.vin.size() > nIn);
    data.scriptSig = tx.vin[nIn].scriptSig;
    data.scriptWitness = tx.vin[nIn].scriptWitness;
    return data;
}

void UpdateTransaction(CMutableTransaction& tx, unsigned int nIn, const SignatureData& data)
{
    assert(tx.vin.size() > nIn);
    tx.vin[nIn].scriptSig = data.scriptSig;
    tx.vin[nIn].scriptWitness = data.scriptWitness;
}

bool SignSignature(const CKeyStore &keystore, const CScript& fromPubKey, CMutableTransaction& txTo, unsigned int nIn, const CAmount& amount, int nHashType, const Consensus::PQSignatureContext& pqSignatureContext)
{
    assert(nIn < txTo.vin.size());

    CTransaction txToConst(txTo);
    TransactionSignatureCreator creator(&keystore, &txToConst, nIn, amount,
                                        nHashType, pqSignatureContext);

    SignatureData sigdata;
    bool ret = ProduceSignature(creator, fromPubKey, sigdata);
    UpdateTransaction(txTo, nIn, sigdata);
    return ret;
}

bool SignSignature(const CKeyStore &keystore, const CTransaction& txFrom, CMutableTransaction& txTo, unsigned int nIn, int nHashType, const Consensus::PQSignatureContext& pqSignatureContext)
{
    assert(nIn < txTo.vin.size());
    CTxIn& txin = txTo.vin[nIn];
    assert(txin.prevout.n < txFrom.vout.size());
    const CTxOut& txout = txFrom.vout[txin.prevout.n];

    return SignSignature(keystore, txout.scriptPubKey, txTo, nIn,
                         txout.nValue, nHashType, pqSignatureContext);
}

static std::vector<valtype> CombineMultisig(const CScript& scriptPubKey, const BaseSignatureChecker& checker,
                               const std::vector<valtype>& vSolutions,
                               const std::vector<valtype>& sigs1, const std::vector<valtype>& sigs2, SigVersion sigversion)
{
    // Combine all the signatures we've got:
    std::set<valtype> allsigs;
    for (const valtype& v : sigs1)
    {
        if (!v.empty())
            allsigs.insert(v);
    }
    for (const valtype& v : sigs2)
    {
        if (!v.empty())
            allsigs.insert(v);
    }

    // Build a map of pubkey -> signature by matching sigs to pubkeys:
    assert(vSolutions.size() > 1);
    unsigned int nSigsRequired = vSolutions.front()[0];
    unsigned int nPubKeys = vSolutions.size()-2;
    std::map<valtype, valtype> sigs;
    for (const valtype& sig : allsigs)
    {
        for (unsigned int i = 0; i < nPubKeys; i++)
        {
            const valtype& pubkey = vSolutions[i+1];
            if (sigs.count(pubkey))
                continue; // Already got a sig for this pubkey

            if (checker.CheckSig(sig, pubkey, scriptPubKey, sigversion))
            {
                sigs[pubkey] = sig;
                break;
            }
        }
    }
    // Now build a merged CScript:
    unsigned int nSigsHave = 0;
    std::vector<valtype> result; result.push_back(valtype()); // pop-one-too-many workaround
    for (unsigned int i = 0; i < nPubKeys && nSigsHave < nSigsRequired; i++)
    {
        if (sigs.count(vSolutions[i+1]))
        {
            result.push_back(sigs[vSolutions[i+1]]);
            ++nSigsHave;
        }
    }
    // Fill any missing with OP_0:
    for (unsigned int i = nSigsHave; i < nSigsRequired; i++)
        result.push_back(valtype());

    return result;
}

namespace
{
struct Stacks
{
    std::vector<valtype> script;
    std::vector<valtype> witness;

    Stacks() {}
    explicit Stacks(const std::vector<valtype>& scriptSigStack_) : script(scriptSigStack_), witness() {}
    explicit Stacks(const SignatureData& data) : witness(data.scriptWitness.stack) {
        EvalScript(script, data.scriptSig, SCRIPT_VERIFY_STRICTENC, BaseSignatureChecker(), SIGVERSION_BASE);
    }

    SignatureData Output() const {
        SignatureData result;
        result.scriptSig = PushAll(script);
        result.scriptWitness.stack = witness;
        return result;
    }
};
}

static Stacks CombineSignatures(const CScript& scriptPubKey, const BaseSignatureChecker& checker,
                                 const txnouttype txType, const std::vector<valtype>& vSolutions,
                                 Stacks sigs1, Stacks sigs2, SigVersion sigversion)
{
    switch (txType)
    {
    case TX_NONSTANDARD:
    case TX_NULL_DATA:
        // Don't know anything about this, assume bigger one is correct:
        if (sigs1.script.size() >= sigs2.script.size())
            return sigs1;
        return sigs2;
    case TX_RESTRICTED_ASSET_DATA:
        // Don't know anything about this, assume bigger one is correct:
        if (sigs1.script.size() >= sigs2.script.size())
            return sigs1;
        return sigs2;
    case TX_PUBKEY:
    case TX_PUBKEYHASH:
        // Signatures are bigger than placeholders or empty scripts:
        if (sigs1.script.empty() || sigs1.script[0].empty())
            return sigs2;
        return sigs1;
    case TX_WITNESS_V0_KEYHASH:
        // Signatures are bigger than placeholders or empty scripts:
        if (sigs1.witness.empty() || sigs1.witness[0].empty())
            return sigs2;
        return sigs1;
    case TX_SCRIPTHASH:
        if (sigs1.script.empty() || sigs1.script.back().empty())
            return sigs2;
        else if (sigs2.script.empty() || sigs2.script.back().empty())
            return sigs1;
        else
        {
            // Recur to combine:
            valtype spk = sigs1.script.back();
            CScript pubKey2(spk.begin(), spk.end());

            txnouttype txType2;
            std::vector<std::vector<unsigned char> > vSolutions2;
            Solver(pubKey2, txType2, vSolutions2);
            sigs1.script.pop_back();
            sigs2.script.pop_back();
            Stacks result = CombineSignatures(pubKey2, checker, txType2, vSolutions2, sigs1, sigs2, sigversion);
            result.script.push_back(spk);
            return result;
        }
    case TX_MULTISIG:
        return Stacks(CombineMultisig(scriptPubKey, checker, vSolutions, sigs1.script, sigs2.script, sigversion));
    case TX_WITNESS_V0_SCRIPTHASH:
        if (sigs1.witness.empty() || sigs1.witness.back().empty())
            return sigs2;
        else if (sigs2.witness.empty() || sigs2.witness.back().empty())
            return sigs1;
        else
        {
            // Recur to combine:
            CScript pubKey2(sigs1.witness.back().begin(), sigs1.witness.back().end());
            txnouttype txType2;
            std::vector<valtype> vSolutions2;
            Solver(pubKey2, txType2, vSolutions2);
            sigs1.witness.pop_back();
            sigs1.script = sigs1.witness;
            sigs1.witness.clear();
            sigs2.witness.pop_back();
            sigs2.script = sigs2.witness;
            sigs2.witness.clear();
            Stacks result = CombineSignatures(pubKey2, checker, txType2, vSolutions2, sigs1, sigs2, SIGVERSION_WITNESS_V0);
            result.witness = result.script;
            result.script.clear();
            result.witness.push_back(valtype(pubKey2.begin(), pubKey2.end()));
            return result;
        }
    case TX_TRANSFER_ASSET:
        // Signatures are bigger than placeholders or empty scripts:
        if (sigs1.script.empty() || sigs1.script[0].empty())
            return sigs2;
        return sigs1;
    case TX_NEW_ASSET:
        // Signatures are bigger than placeholders or empty scripts:
        if (sigs1.script.empty() || sigs1.script[0].empty())
            return sigs2;
        return sigs1;
    case TX_REISSUE_ASSET:
        // Signatures are bigger than placeholders or empty scripts:
        if (sigs1.script.empty() || sigs1.script[0].empty())
            return sigs2;
        return sigs1;
    case TX_WITNESS_V2_PQ_KEYHASH:
        if (sigs1.witness.empty() || sigs1.witness[0].empty())
            return sigs2;
        return sigs1;
    case TX_WITNESS_V3_PQ_SCRIPTHASH: {
        Stacks result;
        result.witness = CombinePQScript(checker, vSolutions.empty() ? valtype() : vSolutions[0], sigs1.witness, sigs2.witness);
        return result;
    }
    case TX_ASSET_AUTH:
        // Native witness-v4: the preimage is the only witness item
        if (sigs1.witness.empty() || sigs1.witness[0].empty())
            return sigs2;
        return sigs1;

        default:
        return Stacks();
    }
}

SignatureData CombineSignatures(const CScript& scriptPubKey, const BaseSignatureChecker& checker,
                          const SignatureData& scriptSig1, const SignatureData& scriptSig2)
{
    txnouttype txType;
    std::vector<std::vector<unsigned char> > vSolutions;
    Solver(scriptPubKey, txType, vSolutions);

    return CombineSignatures(scriptPubKey, checker, txType, vSolutions, Stacks(scriptSig1), Stacks(scriptSig2), SIGVERSION_BASE).Output();
}

namespace {
/** Dummy signature checker which accepts all signatures. */
class DummySignatureChecker : public BaseSignatureChecker
{
public:
    DummySignatureChecker() {}

    bool CheckSig(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const override
    {
        return true;
    }
};
const DummySignatureChecker dummyChecker;
} // namespace

const BaseSignatureChecker& DummySignatureCreator::Checker() const
{
    return dummyChecker;
}

bool DummySignatureCreator::CreateSig(std::vector<unsigned char>& vchSig, const CKeyID& keyid, const CScript& scriptCode, SigVersion sigversion) const
{
    // Create a dummy signature that is a valid DER-encoding
    vchSig.assign(72, '\000');
    vchSig[0] = 0x30;
    vchSig[1] = 69;
    vchSig[2] = 0x02;
    vchSig[3] = 33;
    vchSig[4] = 0x01;
    vchSig[4 + 33] = 0x02;
    vchSig[5 + 33] = 32;
    vchSig[6 + 33] = 0x01;
    vchSig[6 + 33 + 32] = SIGHASH_ALL;
    return true;
}
