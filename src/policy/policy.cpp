// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2021 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// NOTE: This file is intended to be customised by the end user, and includes only local node policy logic

#include "policy/policy.h"

#include "consensus/authchain.h"
#include "consensus/pqanchorbind.h"
#include "consensus/validation.h"
#include "validation.h"
#include "coins.h"
#include "tinyformat.h"
#include "util.h"
#include "utilstrencodings.h"


CAmount GetDustThreshold(const CTxOut& txout, const CFeeRate& dustRelayFeeIn)
{
    // "Dust" is defined in terms of dustRelayFee,
    // which has units satoshis-per-kilobyte.
    // If you'd pay more in fees than the value of the output
    // to spend something, then we consider it dust.
    // A typical spendable non-segwit txout is 34 bytes big, and will
    // need a CTxIn of at least 148 bytes to spend:
    // so dust is a spendable txout less than
    // 182*dustRelayFee/1000 (in satoshis).
    // 546 satoshis at the default rate of 3000 sat/kB.
    // A typical spendable segwit txout is 31 bytes big, and will
    // need a CTxIn of at least 67 bytes to spend:
    // so dust is a spendable txout less than
    // 98*dustRelayFee/1000 (in satoshis).
    // 294 satoshis at the default rate of 3000 sat/kB.
    if (txout.scriptPubKey.IsUnspendable())
        return 0;

    size_t nSize = GetSerializeSize(txout, SER_DISK, 0);
    int witnessversion = 0;
    std::vector<unsigned char> witnessprogram;

    if (txout.scriptPubKey.IsWitnessProgram(witnessversion, witnessprogram)) {
        if (witnessversion == 2 || witnessversion == 3) {
            // RIP-25: PQ witness v2 inputs: ML-DSA sig (2420) + ML-DSA pk (1312) = 3732 bytes;
            // a single-key v3 spend carries about the same (sig + key inside the script)
            // Apply PQ witness discount (1/8 weight)
            nSize += (32 + 4 + 1 + (3732 / PQ_WITNESS_SCALE_FACTOR) + 4);
        } else {
            // sum the sizes of the parts of a transaction input
            // with 75% segwit discount applied to the script size.
            nSize += (32 + 4 + 1 + (107 / WITNESS_SCALE_FACTOR) + 4);
        }
    } else {
        nSize += (32 + 4 + 1 + 107 + 4); // the 148 mentioned above
    }

    return dustRelayFeeIn.GetFee(nSize);
}

bool IsDust(const CTxOut& txout, const CFeeRate& dustRelayFeeIn)
{

    if (txout.scriptPubKey.IsAssetScript())
        return false;
    else
        return (txout.nValue < GetDustThreshold(txout, dustRelayFeeIn));
}

std::set<uint32_t> GetPQPinOutputIndexes(const std::vector<CTxOut>& vout)
{
    std::set<std::pair<unsigned char, uint256>> holders;
    for (const CTxOut& out : vout) {
        unsigned char version = 0;
        uint256 program;
        if (GetPQAssetHolderProgram(out.scriptPubKey, version, program))
            holders.insert(std::make_pair(version, program));
    }
    std::set<uint32_t> pins;
    if (holders.empty())
        return pins;
    std::set<std::pair<unsigned char, uint256>> seen;
    for (size_t n = 0; n < vout.size(); ++n) {
        unsigned char version = 0;
        uint256 program;
        if (!GetPQNativeProgram(vout[n].scriptPubKey, version, program))
            continue;
        const auto key = std::make_pair(version, program);
        if (seen.insert(key).second && holders.count(key))
            pins.insert(static_cast<uint32_t>(n));
    }
    return pins;
}

// RIP-25 witness programs governed by bit 12: v2 (PQ key) and v3 (PQ script hash).
// Callers use this for activation gating and rollback cleanup, so both versions count.
bool IsPQWitnessV2Program(const CScript& scriptPubKey)
{
    int witnessVersion = -1;
    std::vector<unsigned char> witnessProgram;
    return scriptPubKey.IsWitnessProgram(witnessVersion, witnessProgram) &&
           (witnessVersion == 2 || witnessVersion == 3) && witnessProgram.size() == 32;
}

bool HasPQWitnessV2Output(const CTransaction& tx)
{
    for (const CTxOut& txout : tx.vout) {
        if (IsPQWitnessV2Program(txout.scriptPubKey))
            return true;
    }
    return false;
}

bool HasPQOnlyAssetOutput(const CTransaction& tx)
{
    // Any protected asset form: held at a PQ key (OP_1 OP_1), a PQ script
    // (OP_1 OP_3) or a P2AH (OP_1 OP_4).
    for (const CTxOut& txout : tx.vout) {
        const CScript& script = txout.scriptPubKey;
        if (script.size() > 25 && script[0] == OP_1 &&
            (script[1] == OP_1 || script[1] == OP_3 || script[1] == OP_4) &&
            script[2] == 20 && script[23] == OP_DROP &&
            script[24] == OP_DROP && script[25] == OP_RVN_ASSET)
            return true;
    }
    return false;
}

bool HasAssetAuthOutput(const CTransaction& tx)
{
    for (const CTxOut& txout : tx.vout) {
        if (txout.scriptPubKey.IsPayToAssetAuthHash() || txout.scriptPubKey.IsP2AHHeldAssetScript())
            return true;
    }
    return false;
}

bool SpendsPQWitnessV2Program(const CTxIn& txin, const CScript& prevScriptPubKey)
{
    if (IsPQWitnessV2Program(prevScriptPubKey))
        return true;
    if (!prevScriptPubKey.IsPayToScriptHash())
        return false;

    CScript::const_iterator pc = txin.scriptSig.begin();
    opcodetype opcode;
    std::vector<unsigned char> redeemBytes;
    if (!txin.scriptSig.GetOp(pc, opcode, redeemBytes) || opcode > OP_PUSHDATA4 ||
        pc != txin.scriptSig.end()) {
        return false;
    }

    const CScript redeemScript(redeemBytes.begin(), redeemBytes.end());
    if (txin.scriptSig != CScript() << redeemBytes)
        return false;
    const CScriptID redeemScriptID(redeemScript);
    const CScript expectedP2SH = CScript() << OP_HASH160 << ToByteVector(redeemScriptID) << OP_EQUAL;
    if (expectedP2SH != prevScriptPubKey)
        return false;
    return IsPQWitnessV2Program(redeemScript);
}

bool IsStandard(const CScript& scriptPubKey, txnouttype& whichType, const bool witnessEnabled) {
    std::vector<std::vector<unsigned char> > vSolutions;
    if (!Solver(scriptPubKey, whichType, vSolutions))
        return false;


    if (whichType == TX_MULTISIG) {
        unsigned char m = vSolutions.front()[0];
        unsigned char n = vSolutions.back()[0];
        // Support up to x-of-3 multisig txns as standard
        if (n < 1 || n > 3)
            return false;
        if (m < 1 || m > n)
            return false;
    } else if (whichType == TX_NULL_DATA &&
               (!fAcceptDatacarrier ||
                (scriptPubKey.size() > nMaxDatacarrierBytes &&
                 !(IsAuthChainCarrier(scriptPubKey) && scriptPubKey.size() <= MAX_SCRIPT_SIZE))))
        return false;
    else if (whichType == TX_RESTRICTED_ASSET_DATA && scriptPubKey.size() > MAX_OP_RETURN_RELAY)
        return false;
    else if (!witnessEnabled && (whichType == TX_WITNESS_V0_KEYHASH || whichType == TX_WITNESS_V0_SCRIPTHASH))
        return false;
    else if (whichType == TX_WITNESS_V2_PQ_KEYHASH || whichType == TX_WITNESS_V3_PQ_SCRIPTHASH)
        return true; // RIP-25: structurally standard; activation relay policy is enforced in validation.cpp
    // Pay-to-asset-hash (P2AH) outputs are only standard once the deployment is active
    else if (whichType == TX_ASSET_AUTH && !AreAssetAuthDeployed())
        return false;
    // Asset data appended to a P2AH base script is also only standard once active
    else if ((whichType == TX_TRANSFER_ASSET || whichType == TX_NEW_ASSET || whichType == TX_REISSUE_ASSET) &&
             scriptPubKey.IsAssetAuthScript() && !AreAssetAuthDeployed())
        return false;

    return whichType != TX_NONSTANDARD ;
}

bool IsStandardTx(const CTransaction& tx, std::string& reason, const bool witnessEnabled)
{
    if (tx.nVersion > CTransaction::MAX_STANDARD_VERSION || tx.nVersion < 1) {
        reason = "version";
        return false;
    }

    // Extremely large transactions with lots of inputs can cost the network
    // almost as much to process as they cost the sender in fees, because
    // computing signature hashes is O(ninputs*txsize). Limiting transactions
    // to MAX_STANDARD_TX_WEIGHT mitigates CPU exhaustion attacks.
    unsigned int sz = GetTransactionWeight(tx);
    if (sz >= MAX_STANDARD_TX_WEIGHT) {
        reason = "tx-size";
        return false;
    }

    for (const CTxIn& txin : tx.vin)
    {
        // Biggest 'standard' txin is a 15-of-15 P2SH multisig with compressed
        // keys (remember the 520 byte limit on redeemScript size). That works
        // out to a (15*(33+1))+3=513 byte redeemScript, 513+1+15*(73+1)+3=1627
        // bytes of scriptSig, which we round off to 1650 bytes for some minor
        // future-proofing. That's also enough to spend a 20-of-20
        // CHECKMULTISIG scriptPubKey, though such a scriptPubKey is not
        // considered standard.
        if (txin.scriptSig.size() > 1650) {
            reason = "scriptsig-size";
            return false;
        }
        if (!txin.scriptSig.IsPushOnly()) {
            reason = "scriptsig-not-pushonly";
            return false;
        }
    }

    unsigned int nDataOut = 0;
    unsigned int nAssetDataOut = 0;
    txnouttype whichType;
    // A post-quantum pin may hold any amount from 1 sat.
    const std::set<uint32_t> pqPins = AreAssetAuthDeployed() ? GetPQPinOutputIndexes(tx.vout) : std::set<uint32_t>();
    for (size_t nOut = 0; nOut < tx.vout.size(); ++nOut) {
        const CTxOut& txout = tx.vout[nOut];
        if (!::IsStandard(txout.scriptPubKey, whichType, witnessEnabled)) {
            reason = "scriptpubkey";
            return false;
        }

        if (whichType == TX_NULL_DATA)
            nDataOut++;
        else if (whichType == TX_RESTRICTED_ASSET_DATA)
            nAssetDataOut++;
        else if ((whichType == TX_MULTISIG) && (!fIsBareMultisigStd)) {
            reason = "bare-multisig";
            return false;
        } else if (IsDust(txout, ::dustRelayFee) && !(txout.nValue > 0 && pqPins.count(nOut))) {
            reason = "dust";
            return false;
        }
    }

    // only one OP_RETURN txout is permitted
    if (nDataOut > 1) {
        reason = "multi-op-return";
        return false;
    }

    // only one hundred OP_RAVEN_ASSET txout is permitted
    if (nAssetDataOut > 100) {
        reason = "tomany-op-rvn-asset";
        return false;
    }

    return true;
}

/**
 * Check transaction inputs to mitigate two
 * potential denial-of-service attacks:
 *
 * 1. scriptSigs with extra data stuffed into them,
 *    not consumed by scriptPubKey (or P2SH script)
 * 2. P2SH scripts with a crazy number of expensive
 *    CHECKSIG/CHECKMULTISIG operations
 *
 * Why bother? To avoid denial-of-service attacks; an attacker
 * can submit a standard HASH... OP_EQUAL transaction,
 * which will get accepted into blocks. The redemption
 * script can be anything; an attacker could use a very
 * expensive-to-check-upon-redemption script like:
 *   DUP CHECKSIG DROP ... repeated 100 times... OP_1
 */
bool AreInputsStandard(const CTransaction& tx, const CCoinsViewCache& mapInputs)
{
    if (tx.IsCoinBase())
        return true; // Coinbases don't use vin normally

    for (unsigned int i = 0; i < tx.vin.size(); i++)
    {
        const CTxOut& prev = mapInputs.AccessCoin(tx.vin[i].prevout).out;

        std::vector<std::vector<unsigned char> > vSolutions;
        txnouttype whichType;
        // get the scriptPubKey corresponding to this input:
        const CScript& prevScript = prev.scriptPubKey;
        if (!Solver(prevScript, whichType, vSolutions))
            return false;

        if (whichType == TX_SCRIPTHASH)
        {
            std::vector<std::vector<unsigned char> > stack;
            // convert the scriptSig into a stack, so we can inspect the redeemScript
            if (!EvalScript(stack, tx.vin[i].scriptSig, SCRIPT_VERIFY_NONE, BaseSignatureChecker(), SIGVERSION_BASE))
                return false;
            if (stack.empty())
                return false;
            CScript subscript(stack.back().begin(), stack.back().end());
            if (subscript.GetSigOpCount(true) > MAX_P2SH_SIGOPS) {
                return false;
            }
        }
        else if (whichType == TX_ASSET_AUTH ||
                 (prevScript.IsAssetAuthScript() &&
                  (whichType == TX_TRANSFER_ASSET || whichType == TX_NEW_ASSET || whichType == TX_REISSUE_ASSET)))
        {
            // Pay-to-asset-hash (P2AH) inputs are only standard once the deployment is
            // active, and the scriptSig must be a single push of the preimage
            if (!AreAssetAuthDeployed())
                return false;
            if (tx.vin[i].scriptSig.size() > MAX_SCRIPT_ELEMENT_SIZE + 3)
                return false;
            if (!tx.vin[i].scriptSig.IsPushOnly())
                return false;
        }
    }

    return true;
}

bool IsWitnessStandard(const CTransaction& tx, const CCoinsViewCache& mapInputs)
{
    if (tx.IsCoinBase())
        return true; // Coinbases are skipped

    for (unsigned int i = 0; i < tx.vin.size(); i++)
    {
        // We don't care if witness for this input is empty, since it must not be bloated.
        // If the script is invalid without witness, it would be caught sooner or later during validation.
        if (tx.vin[i].scriptWitness.IsNull())
            continue;

        const CTxOut &prev = mapInputs.AccessCoin(tx.vin[i].prevout).out;

        // get the scriptPubKey corresponding to this input:
        CScript prevScript = prev.scriptPubKey;

        if (prevScript.IsPayToScriptHash()) {
            std::vector <std::vector<unsigned char> > stack;
            // If the scriptPubKey is P2SH, we try to extract the redeemScript casually by converting the scriptSig
            // into a stack. We do not check IsPushOnly nor compare the hash as these will be done later anyway.
            // If the check fails at this stage, we know that this txid must be a bad one.
            if (!EvalScript(stack, tx.vin[i].scriptSig, SCRIPT_VERIFY_NONE, BaseSignatureChecker(), SIGVERSION_BASE))
                return false;
            if (stack.empty())
                return false;
            prevScript = CScript(stack.back().begin(), stack.back().end());
        }

        int witnessversion = 0;
        std::vector<unsigned char> witnessprogram;

        // Non-witness program must not be associated with any witness
        if (!prevScript.IsWitnessProgram(witnessversion, witnessprogram))
            return false;

        // Check P2WSH standard limits
        if (witnessversion == 0 && witnessprogram.size() == 32) {
            if (tx.vin[i].scriptWitness.stack.back().size() > MAX_STANDARD_P2WSH_SCRIPT_SIZE)
                return false;
            size_t sizeWitnessStack = tx.vin[i].scriptWitness.stack.size() - 1;
            if (sizeWitnessStack > MAX_STANDARD_P2WSH_STACK_ITEMS)
                return false;
            for (unsigned int j = 0; j < sizeWitnessStack; j++) {
                if (tx.vin[i].scriptWitness.stack[j].size() > MAX_STANDARD_P2WSH_STACK_ITEM_SIZE)
                    return false;
            }
        }

        // RIP-25: Check witness v2 PQ standard limits
        if (witnessversion == 2 && witnessprogram.size() == 32) {
            // Must have exactly 2 stack items: mldsa_sig, mldsa_pk
            if (tx.vin[i].scriptWitness.stack.size() != 2)
                return false;
            // Each element must be within the PQ witness element size limit
            for (unsigned int j = 0; j < tx.vin[i].scriptWitness.stack.size(); j++) {
                if (tx.vin[i].scriptWitness.stack[j].size() > MAX_PQ_WITNESS_ELEMENT_SIZE)
                    return false;
            }
        }

        // RIP-25: witness v3 PQ script-hash standard limits
        if (witnessversion == 3 && witnessprogram.size() == 32) {
            const auto& stack = tx.vin[i].scriptWitness.stack;
            if (stack.empty() || stack.back().size() > (size_t)MAX_PQ_WITNESS_SCRIPT_SIZE)
                return false;
            const CScript witnessScript(stack.back().begin(), stack.back().end());
            if (witnessScript.GetSigOpCount(true) > MAX_STANDARD_PQ_SCRIPT_SIGOPS)
                return false;
            if (stack.size() - 1 > MAX_STANDARD_PQ_SCRIPT_STACK_ITEMS)
                return false;
            for (unsigned int j = 0; j + 1 < stack.size(); j++) {
                if (stack[j].size() > MAX_PQ_WITNESS_ELEMENT_SIZE)
                    return false;
            }
        }
    }
    return true;
}

CFeeRate incrementalRelayFee = CFeeRate(DEFAULT_INCREMENTAL_RELAY_FEE);
CFeeRate dustRelayFee = CFeeRate(DUST_RELAY_TX_FEE);
unsigned int nBytesPerSigOp = DEFAULT_BYTES_PER_SIGOP;

int64_t GetVirtualTransactionSize(int64_t nWeight, int64_t nSigOpCost)
{
    return (std::max(nWeight, nSigOpCost * nBytesPerSigOp) + WITNESS_SCALE_FACTOR - 1) / WITNESS_SCALE_FACTOR;
}

int64_t GetVirtualTransactionSize(const CTransaction& tx, int64_t nSigOpCost)
{
    return GetVirtualTransactionSize(GetTransactionWeight(tx), nSigOpCost);
}
