// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2021 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef RAVEN_SCRIPT_STANDARD_H
#define RAVEN_SCRIPT_STANDARD_H

#include "script/interpreter.h"
#include "uint256.h"

#include <boost/variant.hpp>

#include <stdint.h>

static const bool DEFAULT_ACCEPT_DATACARRIER = true;

class CKeyID;
class CScript;

/** A reference to a CScript: the Hash160 of its serialization (see script.h) */
class CScriptID : public uint160
{
public:
    CScriptID() : uint160() {}
    CScriptID(const CScript& in);
    CScriptID(const uint160& in) : uint160(in) {}
};

/** RVN START */
/** A reference to a P2AH asset authorization set: the SHA256 of the serialized
 *  CAssetAuthPreimage, committed by the native witness-v4 output OP_4 <32>. */
class CAssetAuthID : public uint256
{
public:
    CAssetAuthID() : uint256() {}
    CAssetAuthID(const uint256& in) : uint256(in) {}
};
/** RVN END */

/**
 * Default setting for nMaxDatacarrierBytes. 80 bytes of data, +1 for OP_RETURN,
 * +2 for the pushdata opcodes.
 */
static const unsigned int MAX_OP_RETURN_RELAY = 83;

/**
 * A data carrying output is an unspendable output containing data. The script
 * type is designated as TX_NULL_DATA.
 */
extern bool fAcceptDatacarrier;

/** Maximum size of TX_NULL_DATA scripts that this node considers standard. */
extern unsigned nMaxDatacarrierBytes;

/**
 * Mandatory script verification flags that all new blocks must comply with for
 * them to be valid. (but old blocks may not comply with) Currently just P2SH,
 * but in the future other flags may be added, such as a soft-fork to enforce
 * strict DER encoding.
 *
 * Failing one of these tests may trigger a DoS ban - see CheckInputs() for
 * details.
 */
static const unsigned int MANDATORY_SCRIPT_VERIFY_FLAGS = SCRIPT_VERIFY_P2SH;

enum txnouttype
{
    TX_NONSTANDARD = 0,
    // 'standard' transaction types:
    TX_PUBKEY = 1,
    TX_PUBKEYHASH = 2,
    TX_SCRIPTHASH = 3,
    TX_MULTISIG = 4,
    TX_NULL_DATA = 5, //!< unspendable OP_RETURN script that carries data
    TX_WITNESS_V0_SCRIPTHASH = 6,
    TX_WITNESS_V0_KEYHASH = 7,
    /** RVN START */
    TX_WITNESS_V2_PQ_KEYHASH = 12, // RIP-25: Witness v2 PQ hybrid key hash
    TX_NEW_ASSET = 8,
    TX_REISSUE_ASSET = 9,
    TX_TRANSFER_ASSET = 10,
    TX_RESTRICTED_ASSET_DATA = 11, //!< unspendable OP_RAVEN_ASSET script that carries data
    TX_ISSUE_MINEABLE = 13,
    TX_REISSUE_MINEABLE = 14,
    TX_ASSET_AUTH = 15, //!< pay-to-asset-hash (P2AH): spendable by moving committed owner assets
    TX_WITNESS_V3_PQ_SCRIPTHASH = 16, //!< RIP-25: witness v3, SHA256 of a post-quantum witness script
    /** RVN END */
};

class CNoDestination {
public:
    friend bool operator==(const CNoDestination &a, const CNoDestination &b) { return true; }
    friend bool operator<(const CNoDestination &a, const CNoDestination &b) { return true; }
};

/** RIP-25: Witness v2 PQ destination: holds the 32-byte witness program (SHA256 of ML-DSA pubkey) */
class WitnessV2PQDestination {
public:
    uint256 witnessProgram;

    WitnessV2PQDestination() : witnessProgram() {}
    WitnessV2PQDestination(const uint256& wp) : witnessProgram(wp) {}

    friend bool operator==(const WitnessV2PQDestination& a, const WitnessV2PQDestination& b) { return a.witnessProgram == b.witnessProgram; }
    friend bool operator<(const WitnessV2PQDestination& a, const WitnessV2PQDestination& b) { return a.witnessProgram < b.witnessProgram; }
};

/** RIP-25: witness v3 PQ script-hash destination: SHA256 of the witness script */
class WitnessV3PQScriptDestination {
public:
    uint256 scriptHash;

    WitnessV3PQScriptDestination() : scriptHash() {}
    WitnessV3PQScriptDestination(const uint256& h) : scriptHash(h) {}

    friend bool operator==(const WitnessV3PQScriptDestination& a, const WitnessV3PQScriptDestination& b) { return a.scriptHash == b.scriptHash; }
    friend bool operator<(const WitnessV3PQScriptDestination& a, const WitnessV3PQScriptDestination& b) { return a.scriptHash < b.scriptHash; }
};

/**
 * A txout script template with a specific destination. It is either:
 *  * CNoDestination: no destination set
 *  * CKeyID: TX_PUBKEYHASH destination
 *  * CScriptID: TX_SCRIPTHASH destination
 *  * CAssetAuthID: TX_ASSET_AUTH (P2AH) destination
 *  A CTxDestination is the internal data type encoded in a ravencoin address
 */
typedef boost::variant<CNoDestination, CKeyID, CScriptID, WitnessV2PQDestination, CAssetAuthID, WitnessV3PQScriptDestination> CTxDestination;

/** Check whether a CTxDestination is a CNoDestination. */
bool IsValidDestination(const CTxDestination& dest);

/**
 * Asset-bearing outputs currently use the legacy P2PKH asset envelope.
 * Witness-v2 PQ and P2SH destinations cannot carry spendable assets.
 */
bool IsSupportedAssetDestination(const CTxDestination& dest);

/**
 * Address tag and freeze records support legacy 20-byte key or script IDs,
 * but not witness-v2 PQ destinations.
 */
bool IsSupportedNullAssetDestination(const CTxDestination& dest);

/** Get the name of a txnouttype as a C string, or nullptr if unknown. */
const char* GetTxnOutputType(txnouttype t);

/**
 * Parse a scriptPubKey and identify script type for standard scripts. If
 * successful, returns script type and parsed pubkeys or hashes, depending on
 * the type. For example, for a P2SH script, vSolutionsRet will contain the
 * script hash, for P2PKH it will contain the key hash, etc.
 *
 * @param[in]   scriptPubKey   Script to parse
 * @param[out]  typeRet        The script type
 * @param[out]  vSolutionsRet  Vector of parsed pubkeys and hashes
 * @return                     True if script matches standard template
 */
bool Solver(const CScript& scriptPubKey, txnouttype& typeRet, std::vector<std::vector<unsigned char> >& vSolutionsRet);

/**
 * Parse a standard scriptPubKey for the destination address. Assigns result to
 * the addressRet parameter and returns true if successful. For multisig
 * scripts, instead use ExtractDestinations. Currently only works for P2PK,
 * P2PKH, and P2SH scripts.
 */
bool ExtractDestination(const CScript& scriptPubKey, CTxDestination& addressRet);

/**
 * Parse a standard scriptPubKey with one or more destination addresses. For
 * multisig scripts, this populates the addressRet vector with the pubkey IDs
 * and nRequiredRet with the n required to spend. For other destinations,
 * addressRet is populated with a single value and nRequiredRet is set to 1.
 * Returns true if successful. Currently does not extract address from
 * pay-to-witness scripts.
 */
bool ExtractDestinations(const CScript& scriptPubKey, txnouttype& typeRet, std::vector<CTxDestination>& addressRet, int& nRequiredRet);

/**
 * Generate a Raven scriptPubKey for the given CTxDestination. Returns a P2PKH
 * script for a CKeyID destination, a P2SH script for a CScriptID, and an empty
 * script for CNoDestination.
 */
CScript GetScriptForDestination(const CTxDestination& dest);

/** Generate a P2PK script for the given pubkey. */
CScript GetScriptForRawPubKey(const CPubKey& pubkey);

/** Generate a multisig script. */
CScript GetScriptForMultisig(int nRequired, const std::vector<CPubKey>& keys);

/** Generate a script that contains an address used for qualifier, and restricted assets data transactions */
CScript GetScriptForNullAssetDataDestination(const CTxDestination &dest);

/** Destination-type byte in typed null-asset-data scripts (21-byte push after OP_RVN_ASSET). */
enum class NullAssetDataDestType : uint8_t {
    P2PKH = 1,
    P2SH = 2,
    P2AH = 3,
};

static const size_t NULL_ASSET_DATA_PAYLOAD_OFFSET_LEGACY = 23;
static const size_t NULL_ASSET_DATA_PAYLOAD_OFFSET_TYPED = 24;
/** Typed push33 form carrying a 32-byte P2AH identity */
static const size_t NULL_ASSET_DATA_PAYLOAD_OFFSET_TYPED32 = 36;

/** Address and spent index key for a native P2AH output: Hash160 of its 32-byte program.
 *  The index key is a lookup handle only; authorization always uses the full 32 bytes. */
uint160 AssetAuthIndexHash(const CScript& p2ahScript);
/** Render a P2AH address-index key. The 32-byte address cannot be recovered
 *  from the 20-byte index key, so it is shown as a labelled lookup handle. */
std::string AssetAuthIndexLabel(const uint160& indexHash);

/** True when script uses the typed (push-21) null-asset-data address format. */
bool NullAssetDataScriptUsesTypedDestination(const CScript& scriptPubKey);

/** Byte offset of the serialized CNullAssetTxData push in a null-asset-data script. */
size_t NullAssetTxDataPayloadOffset(const CScript& scriptPubKey);

/** Decode the tagged address from a null-asset-data script (legacy or typed). */
bool NullAssetDataDestinationFromScript(const CScript& scriptPubKey, CTxDestination& dest);

/**
 * Generate a pay-to-witness script for the given redeem script. If the redeem
 * script is P2PK or P2PKH, this returns a P2WPKH script, otherwise it returns a
 * P2WSH script.
 */
CScript GetScriptForWitness(const CScript& redeemscript);

/** RIP-25: Generate a witness v2 scriptPubKey for a PQ witness program (32 bytes) */
CScript GetScriptForWitnessV2PQ(const uint256& witnessProgram);
/** RIP-25: witness v3 output OP_3 <SHA256(witnessScript)> */
CScript GetScriptForWitnessV3PQScript(const CScript& witnessScript);

#endif // RAVEN_SCRIPT_STANDARD_H
