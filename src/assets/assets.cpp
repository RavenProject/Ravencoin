// Copyright (c) 2017-2021 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <algorithm>
#include <limits>
#include <regex>
#include <script/script.h>
#include <version.h>
#include <streams.h>
#include <primitives/transaction.h>
#include <iostream>
#include <script/standard.h>
#include <util.h>
#include <chainparams.h>
#include <base58.h>
#include <validation.h>
#include <txmempool.h>
#include <tinyformat.h>
#include <wallet/wallet.h>
#include <boost/algorithm/string.hpp>
#include <consensus/validation.h>
#include <consensus/tx_verify.h>
#include <hash.h>
#include <rpc/protocol.h>
#include <net.h>
#include "assets.h"
#include "assetdb.h"
#include "assettypes.h"
#include "mineable.h"
#include "mineabledb.h"
#include "protocol.h"
#include "wallet/coincontrol.h"
#include "utilmoneystr.h"
#include "coins.h"
#include "wallet/wallet.h"
#include "LibBoolEE.h"

#define SIX_MONTHS 15780000 // Six months worth of seconds

#define OFFSET_THREE 3
#define OFFSET_FOUR 4
#define OFFSET_TWENTY_THREE 23


std::map<uint256, std::string> mapReissuedTx;
std::map<std::string, uint256> mapReissuedAssets;

// excluding owner tag ('!')
static const auto MAX_NAME_LENGTH = 31;
static const auto MAX_CHANNEL_NAME_LENGTH = 12;

// min lengths are expressed by quantifiers
static const std::regex ROOT_NAME_CHARACTERS("^[A-Z0-9._]{3,}$");
static const std::regex SUB_NAME_CHARACTERS("^[A-Z0-9._]+$");
static const std::regex UNIQUE_TAG_CHARACTERS("^[-A-Za-z0-9@$%&*()[\\]{}_.?:]+$");
static const std::regex MSG_CHANNEL_TAG_CHARACTERS("^[A-Za-z0-9_]+$");
static const std::regex VOTE_TAG_CHARACTERS("^[A-Z0-9._]+$");

// Restricted assets
static const std::regex QUALIFIER_NAME_CHARACTERS("#[A-Z0-9._]{3,}$");
static const std::regex SUB_QUALIFIER_NAME_CHARACTERS("#[A-Z0-9._]+$");
static const std::regex RESTRICTED_NAME_CHARACTERS("\\$[A-Z0-9._]{3,}$");

static const std::regex DOUBLE_PUNCTUATION("^.*[._]{2,}.*$");
static const std::regex LEADING_PUNCTUATION("^[._].*$");
static const std::regex TRAILING_PUNCTUATION("^.*[._]$");
static const std::regex QUALIFIER_LEADING_PUNCTUATION("^[#\\$][._].*$"); // Used for qualifier assets, and restricted asset only

static const std::string SUB_NAME_DELIMITER = "/";
static const std::string UNIQUE_TAG_DELIMITER = "#";
static const std::string MSG_CHANNEL_TAG_DELIMITER = "~";
static const std::string VOTE_TAG_DELIMITER = "^";
static const std::string RESTRICTED_TAG_DELIMITER = "$";

static const std::regex UNIQUE_INDICATOR(R"(^[^^~#!]+#[^~#!\/]+$)");
static const std::regex MSG_CHANNEL_INDICATOR(R"(^[^^~#!]+~[^~#!\/]+$)");
static const std::regex OWNER_INDICATOR(R"(^[^^~#!]+!$)");
static const std::regex VOTE_INDICATOR(R"(^[^^~#!]+\^[^~#!\/]+$)");

static const std::regex QUALIFIER_INDICATOR("^[#][A-Z0-9._]{3,}$"); // Starts with #
static const std::regex SUB_QUALIFIER_INDICATOR("^#[A-Z0-9._]+\\/#[A-Z0-9._]+$"); // Starts with #
static const std::regex RESTRICTED_INDICATOR("^[\\$][A-Z0-9._]{3,}$"); // Starts with $
static const std::regex MINEABLE_INDICATOR("^[&][A-Z0-9._]{3,}$"); // Starts with &

static const std::regex RAVEN_NAMES("^RVN$|^RAVEN$|^RAVENCOIN$|^#RVN$|^#RAVEN$|^#RAVENCOIN$");

bool IsRootNameValid(const std::string& name)
{
    return std::regex_match(name, ROOT_NAME_CHARACTERS)
        && !std::regex_match(name, DOUBLE_PUNCTUATION)
        && !std::regex_match(name, LEADING_PUNCTUATION)
        && !std::regex_match(name, TRAILING_PUNCTUATION)
        && !std::regex_match(name, RAVEN_NAMES);
}

bool IsQualifierNameValid(const std::string& name)
{
    return std::regex_match(name, QUALIFIER_NAME_CHARACTERS)
           && !std::regex_match(name, DOUBLE_PUNCTUATION)
           && !std::regex_match(name, QUALIFIER_LEADING_PUNCTUATION)
           && !std::regex_match(name, TRAILING_PUNCTUATION)
           && !std::regex_match(name, RAVEN_NAMES);
}

bool IsRestrictedNameValid(const std::string& name)
{
    return std::regex_match(name, RESTRICTED_NAME_CHARACTERS)
           && !std::regex_match(name, DOUBLE_PUNCTUATION)
           && !std::regex_match(name, LEADING_PUNCTUATION)
           && !std::regex_match(name, TRAILING_PUNCTUATION)
           && !std::regex_match(name, RAVEN_NAMES);
}

bool IsSubQualifierNameValid(const std::string& name)
{
    return std::regex_match(name, SUB_QUALIFIER_NAME_CHARACTERS)
           && !std::regex_match(name, DOUBLE_PUNCTUATION)
           && !std::regex_match(name, LEADING_PUNCTUATION)
           && !std::regex_match(name, TRAILING_PUNCTUATION);
}

bool IsSubNameValid(const std::string& name)
{
    return std::regex_match(name, SUB_NAME_CHARACTERS)
        && !std::regex_match(name, DOUBLE_PUNCTUATION)
        && !std::regex_match(name, LEADING_PUNCTUATION)
        && !std::regex_match(name, TRAILING_PUNCTUATION);
}

bool IsUniqueTagValid(const std::string& tag)
{
    return std::regex_match(tag, UNIQUE_TAG_CHARACTERS);
}

bool IsVoteTagValid(const std::string& tag)
{
    return std::regex_match(tag, VOTE_TAG_CHARACTERS);
}

bool IsMsgChannelTagValid(const std::string &tag)
{
    return std::regex_match(tag, MSG_CHANNEL_TAG_CHARACTERS)
        && !std::regex_match(tag, DOUBLE_PUNCTUATION)
        && !std::regex_match(tag, LEADING_PUNCTUATION)
        && !std::regex_match(tag, TRAILING_PUNCTUATION);
}

bool IsNameValidBeforeTag(const std::string& name)
{
    std::vector<std::string> parts;
    boost::split(parts, name, boost::is_any_of(SUB_NAME_DELIMITER));

    if (!IsRootNameValid(parts.front())) return false;

    if (parts.size() > 1)
    {
        for (unsigned long i = 1; i < parts.size(); i++)
        {
            if (!IsSubNameValid(parts[i])) return false;
        }
    }

    return true;
}

bool IsQualifierNameValidBeforeTag(const std::string& name)
{
    std::vector<std::string> parts;
    boost::split(parts, name, boost::is_any_of(SUB_NAME_DELIMITER));

    if (!IsQualifierNameValid(parts.front())) return false;

    // Qualifiers can only have one sub qualifier under it
    if (parts.size() > 2) {
        return false;
    }

    if (parts.size() > 1)
    {

        for (unsigned long i = 1; i < parts.size(); i++)
        {
            if (!IsSubQualifierNameValid(parts[i])) return false;
        }
    }

    return true;
}

bool IsAssetNameASubasset(const std::string& name)
{
    std::vector<std::string> parts;
    boost::split(parts, name, boost::is_any_of(SUB_NAME_DELIMITER));

    if (!IsRootNameValid(parts.front())) return false;

    return parts.size() > 1;
}

bool IsAssetNameASubQualifier(const std::string& name)
{
    std::vector<std::string> parts;
    boost::split(parts, name, boost::is_any_of(SUB_NAME_DELIMITER));

    if (!IsQualifierNameValid(parts.front())) return false;

    return parts.size() > 1;
}


bool IsAssetNameValid(const std::string& name, AssetType& assetType, std::string& error)
{
    // Do a max length check first to stop the possibility of a stack exhaustion.
    // We check for a value that is larger than the max asset name
    if (name.length() > 40)
        return false;

    assetType = AssetType::INVALID;
    if (std::regex_match(name, UNIQUE_INDICATOR))
    {
        bool ret = IsTypeCheckNameValid(AssetType::UNIQUE, name, error);
        if (ret)
            assetType = AssetType::UNIQUE;

        return ret;
    }
    else if (std::regex_match(name, MSG_CHANNEL_INDICATOR))
    {
        bool ret = IsTypeCheckNameValid(AssetType::MSGCHANNEL, name, error);
        if (ret)
            assetType = AssetType::MSGCHANNEL;

        return ret;
    }
    else if (std::regex_match(name, OWNER_INDICATOR))
    {
        bool ret = IsTypeCheckNameValid(AssetType::OWNER, name, error);
        if (ret)
            assetType = AssetType::OWNER;

        return ret;
    }
    else if (std::regex_match(name, VOTE_INDICATOR))
    {
        bool ret = IsTypeCheckNameValid(AssetType::VOTE, name, error);
        if (ret)
            assetType = AssetType::VOTE;

        return ret;
    }
    else if (std::regex_match(name, QUALIFIER_INDICATOR))
    {
        bool ret = IsTypeCheckNameValid(AssetType::QUALIFIER, name, error);
        if (ret) {
            if (IsAssetNameASubQualifier(name))
                assetType = AssetType::SUB_QUALIFIER;
            else
                assetType = AssetType::QUALIFIER;
        }

        return ret;
    }
    else if (std::regex_match(name, SUB_QUALIFIER_INDICATOR))
    {
        bool ret = IsTypeCheckNameValid(AssetType::SUB_QUALIFIER, name, error);
        if (ret) {
            if (IsAssetNameASubQualifier(name))
                assetType = AssetType::SUB_QUALIFIER;
        }

        return ret;
    }
    else if (std::regex_match(name, RESTRICTED_INDICATOR))
    {
        bool ret = IsTypeCheckNameValid(AssetType::RESTRICTED, name, error);
        if (ret)
            assetType = AssetType::RESTRICTED;

        return ret;
    }
    else if (std::regex_match(name, MINEABLE_INDICATOR))
    {
        bool ret = IsTypeCheckNameValid(AssetType::MINEABLE, name, error);
        if (ret)
            assetType = AssetType::MINEABLE;

        return ret;
    }
    else
    {
        auto type = IsAssetNameASubasset(name) ? AssetType::SUB : AssetType::ROOT;
        bool ret = IsTypeCheckNameValid(type, name, error);
        if (ret)
            assetType = type;

        return ret;
    }
}

bool IsAssetNameValid(const std::string& name)
{
    AssetType _assetType;
    std::string _error;
    return IsAssetNameValid(name, _assetType, _error);
}

bool IsAssetNameValid(const std::string& name, AssetType& assetType)
{
    std::string _error;
    return IsAssetNameValid(name, assetType, _error);
}

bool IsAssetNameARoot(const std::string& name)
{
    AssetType type;
    return IsAssetNameValid(name, type) && type == AssetType::ROOT;
}

bool IsAssetNameAnOwner(const std::string& name)
{
    return IsAssetNameValid(name) && std::regex_match(name, OWNER_INDICATOR);
}

bool IsAssetNameAnRestricted(const std::string& name)
{
    return IsAssetNameValid(name) && std::regex_match(name, RESTRICTED_INDICATOR);
}

bool IsAssetNameAQualifier(const std::string& name, bool fOnlyQualifiers)
{
    if (fOnlyQualifiers) {
        return IsAssetNameValid(name) && std::regex_match(name, QUALIFIER_INDICATOR);
    }

    return IsAssetNameValid(name) && (std::regex_match(name, QUALIFIER_INDICATOR) || std::regex_match(name, SUB_QUALIFIER_INDICATOR));
}

bool IsAssetNameAnMsgChannel(const std::string& name)
{
    return IsAssetNameValid(name) && std::regex_match(name, MSG_CHANNEL_INDICATOR);
}

// TODO get the string translated below
bool IsTypeCheckNameValid(const AssetType type, const std::string& name, std::string& error)
{
    if (type == AssetType::UNIQUE) {
        if (name.size() > MAX_NAME_LENGTH) { error = "Name is greater than max length of " + std::to_string(MAX_NAME_LENGTH); return false; }
        std::vector<std::string> parts;
        boost::split(parts, name, boost::is_any_of(UNIQUE_TAG_DELIMITER));
        bool valid = IsNameValidBeforeTag(parts.front()) && IsUniqueTagValid(parts.back());
        if (!valid) { error = "Unique name contains invalid characters (Valid characters are: A-Z a-z 0-9 @ $ % & * ( ) [ ] { } _ . ? : -)";  return false; }
        return true;
    } else if (type == AssetType::MSGCHANNEL) {
        if (name.size() > MAX_NAME_LENGTH) { error = "Name is greater than max length of " + std::to_string(MAX_NAME_LENGTH); return false; }
        std::vector<std::string> parts;
        boost::split(parts, name, boost::is_any_of(MSG_CHANNEL_TAG_DELIMITER));
        bool valid = IsNameValidBeforeTag(parts.front()) && IsMsgChannelTagValid(parts.back());
        if (parts.back().size() > MAX_CHANNEL_NAME_LENGTH) { error = "Channel name is greater than max length of " + std::to_string(MAX_CHANNEL_NAME_LENGTH); return false; }
        if (!valid) { error = "Message Channel name contains invalid characters (Valid characters are: A-Z 0-9 _ .) (special characters can't be the first or last characters)";  return false; }
        return true;
    } else if (type == AssetType::OWNER) {
        if (name.size() > MAX_NAME_LENGTH) { error = "Name is greater than max length of " + std::to_string(MAX_NAME_LENGTH); return false; }
        bool valid = IsNameValidBeforeTag(name.substr(0, name.size() - 1));
        if (!valid) { error = "Owner name contains invalid characters (Valid characters are: A-Z 0-9 _ .) (special characters can't be the first or last characters)";  return false; }
        return true;
    } else if (type == AssetType::VOTE) {
        if (name.size() > MAX_NAME_LENGTH) { error = "Name is greater than max length of " + std::to_string(MAX_NAME_LENGTH); return false; }
        std::vector<std::string> parts;
        boost::split(parts, name, boost::is_any_of(VOTE_TAG_DELIMITER));
        bool valid = IsNameValidBeforeTag(parts.front()) && IsVoteTagValid(parts.back());
        if (!valid) { error = "Vote name contains invalid characters (Valid characters are: A-Z 0-9 _ .) (special characters can't be the first or last characters)";  return false; }
        return true;
    } else if (type == AssetType::QUALIFIER || type == AssetType::SUB_QUALIFIER) {
        if (name.size() > MAX_NAME_LENGTH) { error = "Name is greater than max length of " + std::to_string(MAX_NAME_LENGTH); return false; }
        bool valid = IsQualifierNameValidBeforeTag(name);
        if (!valid) { error = "Qualifier name must start with '#' followed by at least 3 characters (valid characters are: A-Z 0-9 _ .; _ and . can't be the first or last characters)";  return false; }
        return true;
    } else if (type == AssetType::RESTRICTED) {
        if (name.size() > MAX_NAME_LENGTH) { error = "Name is greater than max length of " + std::to_string(MAX_NAME_LENGTH); return false; }
        bool valid = IsRestrictedNameValid(name);
        if (!valid) { error = "Restricted name contains invalid characters (Valid characters are: A-Z 0-9 _ .) ($ must be the first character, _ . special characters can't be the first or last characters)";  return false; }
        return true;
    } else if (type == AssetType::MINEABLE) {
        if (name.size() > MAX_NAME_LENGTH) { error = "Name is greater than max length of " + std::to_string(MAX_NAME_LENGTH); return false; }
        if (name.size() < 4) { error = "Mineable name must contain at least 3 characters after &"; return false; }
        std::string body = name.substr(1);
        bool valid = IsRootNameValid(body);
        if (!valid) { error = "Mineable name contains invalid characters"; return false; }
        return true;
    } else {
        if (name.size() > MAX_NAME_LENGTH - 1) { error = "Name is greater than max length of " + std::to_string(MAX_NAME_LENGTH - 1); return false; }  //Assets and sub-assets need to leave one extra char for OWNER indicator
        if (!IsAssetNameASubasset(name) && name.size() < MIN_ASSET_LENGTH) { error = "Name must be contain " + std::to_string(MIN_ASSET_LENGTH) + " characters"; return false; }
        bool valid = IsNameValidBeforeTag(name);
        if (!valid && IsAssetNameASubasset(name) && name.size() < 3) { error = "Name must have at least 3 characters (Valid characters are: A-Z 0-9 _ .)";  return false; }
        if (!valid) { error = "Name contains invalid characters (Valid characters are: A-Z 0-9 _ .) (special characters can't be the first or last characters)";  return false; }
        return true;
    }
}

std::string RestrictedNameToOwnerName(const std::string& name)
{
    if (!IsAssetNameAnRestricted(name)) {
        return "";
    }

    std::string temp_owner = name.substr(1,name.length());
    temp_owner = temp_owner + OWNER_TAG;

    return temp_owner;
}

std::string GetAssetOwnerName(const std::string& name)
{
    if (IsAssetNameAnRestricted(name))
        return RestrictedNameToOwnerName(name);

    return name + OWNER_TAG;
}

std::string GetParentName(const std::string& name)
{
    AssetType type;
    if (!IsAssetNameValid(name, type))
        return "";

    auto index = std::string::npos;
    if (type == AssetType::SUB) {
        index = name.find_last_of(SUB_NAME_DELIMITER);
    } else if (type == AssetType::UNIQUE) {
        index = name.find_last_of(UNIQUE_TAG_DELIMITER);
    } else if (type == AssetType::MSGCHANNEL) {
        index = name.find_last_of(MSG_CHANNEL_TAG_DELIMITER);
    } else if (type == AssetType::VOTE) {
        index = name.find_last_of(VOTE_TAG_DELIMITER);
    } else if (type == AssetType::ROOT) {
        return name;
    } else if (type == AssetType::QUALIFIER) {
        return name;
    } else if (type == AssetType::SUB_QUALIFIER) {
        index = name.find_last_of(SUB_NAME_DELIMITER);
    } else if (type == AssetType::RESTRICTED) {
        return name;
    }

    if (std::string::npos != index)
    {
        return name.substr(0, index);
    }

    return name;
}

std::string GetUniqueAssetName(const std::string& parent, const std::string& tag)
{
    std::string unique = parent + "#" + tag;

    AssetType type;
    if (!IsAssetNameValid(unique, type)) {
        return "";
    }

    if (type != AssetType::UNIQUE)
        return "";

    return unique;
}

bool CNewAsset::IsNull() const
{
    return strName == "";
}

CNewAsset::CNewAsset(const CNewAsset& asset)
{
    this->strName = asset.strName;
    this->nAmount = asset.nAmount;
    this->units = asset.units;
    this->nHasIPFS = asset.nHasIPFS;
    this->nReissuable = asset.nReissuable;
    this->strIPFSHash = asset.strIPFSHash;
}

CNewAsset& CNewAsset::operator=(const CNewAsset& asset)
{
    this->strName = asset.strName;
    this->nAmount = asset.nAmount;
    this->units = asset.units;
    this->nHasIPFS = asset.nHasIPFS;
    this->nReissuable = asset.nReissuable;
    this->strIPFSHash = asset.strIPFSHash;
    return *this;
}

std::string CNewAsset::ToString()
{
    std::stringstream ss;
    ss << "Printing an asset" << "\n";
    ss << "name : " << strName << "\n";
    ss << "amount : " << nAmount << "\n";
    ss << "units : " << std::to_string(units) << "\n";
    ss << "reissuable : " << std::to_string(nReissuable) << "\n";
    ss << "has_ipfs : " << std::to_string(nHasIPFS) << "\n";

    if (nHasIPFS)
        ss << "ipfs_hash : " << strIPFSHash;

    return ss.str();
}

CNewAsset::CNewAsset(const std::string& strName, const CAmount& nAmount, const int& units, const int& nReissuable, const int& nHasIPFS, const std::string& strIPFSHash)
{
    this->SetNull();
    this->strName = strName;
    this->nAmount = nAmount;
    this->units = int8_t(units);
    this->nReissuable = int8_t(nReissuable);
    this->nHasIPFS = int8_t(nHasIPFS);
    this->strIPFSHash = strIPFSHash;
}
CNewAsset::CNewAsset(const std::string& strName, const CAmount& nAmount)
{
    this->SetNull();
    this->strName = strName;
    this->nAmount = nAmount;
    this->units = int8_t(DEFAULT_UNITS);
    this->nReissuable = int8_t(DEFAULT_REISSUABLE);
    this->nHasIPFS = int8_t(DEFAULT_HAS_IPFS);
    this->strIPFSHash = DEFAULT_IPFS;
}

CDatabasedAssetData::CDatabasedAssetData(const CNewAsset& asset, const int& nHeight, const uint256& blockHash)
{
    this->SetNull();
    this->asset = asset;
    this->nHeight = nHeight;
    this->blockHash = blockHash;
}

CDatabasedAssetData::CDatabasedAssetData()
{
    this->SetNull();
}

/**
 * Constructs a CScript that carries the asset name and quantity and adds to to the end of the given script
 * @param dest - The destination that the asset will belong to
 * @param script - This script needs to be a pay to address script
 */
void CNewAsset::ConstructTransaction(CScript& script) const
{
    CDataStream ssAsset(SER_NETWORK, PROTOCOL_VERSION);
    ssAsset << *this;

    std::vector<unsigned char> vchMessage;
    vchMessage.push_back(RVN_R); // r
    vchMessage.push_back(RVN_V); // v
    vchMessage.push_back(RVN_N); // n
    vchMessage.push_back(RVN_Q); // q

    vchMessage.insert(vchMessage.end(), ssAsset.begin(), ssAsset.end());
    script << OP_RVN_ASSET << ToByteVector(vchMessage) << OP_DROP;
}

void CNewAsset::ConstructOwnerTransaction(CScript& script) const
{
    CDataStream ssOwner(SER_NETWORK, PROTOCOL_VERSION);
    ssOwner << std::string(this->strName + OWNER_TAG);

    std::vector<unsigned char> vchMessage;
    vchMessage.push_back(RVN_R); // r
    vchMessage.push_back(RVN_V); // v
    vchMessage.push_back(RVN_N); // n
    vchMessage.push_back(RVN_O); // o

    vchMessage.insert(vchMessage.end(), ssOwner.begin(), ssOwner.end());
    script << OP_RVN_ASSET << ToByteVector(vchMessage) << OP_DROP;
}

bool AssetFromTransaction(const CTransaction& tx, CNewAsset& asset, std::string& strAddress)
{
    // Check to see if the transaction is an new asset issue tx
    if (!tx.IsNewAsset())
        return false;

    // Get the scriptPubKey from the last tx in vout
    CScript scriptPubKey = tx.vout[tx.vout.size() - 1].scriptPubKey;

    return AssetFromScript(scriptPubKey, asset, strAddress);
}

bool MsgChannelAssetFromTransaction(const CTransaction& tx, CNewAsset& asset, std::string& strAddress)
{
    // Check to see if the transaction is an new asset issue tx
    if (!tx.IsNewMsgChannelAsset())
        return false;

    // Get the scriptPubKey from the last tx in vout
    CScript scriptPubKey = tx.vout[tx.vout.size() - 1].scriptPubKey;

    return MsgChannelAssetFromScript(scriptPubKey, asset, strAddress);
}

bool QualifierAssetFromTransaction(const CTransaction& tx, CNewAsset& asset, std::string& strAddress)
{
    // Check to see if the transaction is an new asset qualifier issue tx
    if (!tx.IsNewQualifierAsset())
        return false;

    // Get the scriptPubKey from the last tx in vout
    CScript scriptPubKey = tx.vout[tx.vout.size() - 1].scriptPubKey;

    return QualifierAssetFromScript(scriptPubKey, asset, strAddress);
}
bool RestrictedAssetFromTransaction(const CTransaction& tx, CNewAsset& asset, std::string& strAddress)
{
    // Check to see if the transaction is an new asset qualifier issue tx
    if (!tx.IsNewRestrictedAsset())
        return false;

    // Get the scriptPubKey from the last tx in vout
    CScript scriptPubKey = tx.vout[tx.vout.size() - 1].scriptPubKey;

    return RestrictedAssetFromScript(scriptPubKey, asset, strAddress);
}

bool ReissueAssetFromTransaction(const CTransaction& tx, CReissueAsset& reissue, std::string& strAddress)
{
    // Check to see if the transaction is a reissue tx
    if (!tx.IsReissueAsset())
        return false;

    // Get the scriptPubKey from the last tx in vout
    CScript scriptPubKey = tx.vout[tx.vout.size() - 1].scriptPubKey;

    return ReissueAssetFromScript(scriptPubKey, reissue, strAddress);
}

bool UniqueAssetFromTransaction(const CTransaction& tx, CNewAsset& asset, std::string& strAddress)
{
    // Check to see if the transaction is an new asset issue tx
    if (!tx.IsNewUniqueAsset())
        return false;

    // Get the scriptPubKey from the last tx in vout
    CScript scriptPubKey = tx.vout[tx.vout.size() - 1].scriptPubKey;

    return AssetFromScript(scriptPubKey, asset, strAddress);
}

bool IsNewOwnerTxValid(const CTransaction& tx, const std::string& assetName, const std::string& address, std::string& errorMsg)
{
    // TODO when ready to ship. Put the owner validation code in own method if needed
    std::string ownerName;
    std::string ownerAddress;
    if (!OwnerFromTransaction(tx, ownerName, ownerAddress)) {
        errorMsg = "bad-txns-bad-owner";
        return false;
    }

    int size = ownerName.size();

    if (ownerAddress != address) {
        errorMsg = "bad-txns-owner-address-mismatch";
        return false;
    }

    if (size < OWNER_LENGTH + MIN_ASSET_LENGTH) {
        errorMsg = "bad-txns-owner-asset-length";
        return false;
    }

    if (ownerName != std::string(assetName + OWNER_TAG)) {
        errorMsg = "bad-txns-owner-name-mismatch";
        return false;
    }

    return true;
}

bool OwnerFromTransaction(const CTransaction& tx, std::string& ownerName, std::string& strAddress)
{
    // Check to see if the transaction is an new asset issue tx
    if (!tx.IsNewAsset())
        return false;

    // Get the scriptPubKey from the last tx in vout
    CScript scriptPubKey = tx.vout[tx.vout.size() - 2].scriptPubKey;

    return OwnerAssetFromScript(scriptPubKey, ownerName, strAddress);
}

bool TransferAssetFromScript(const CScript& scriptPubKey, CAssetTransfer& assetTransfer, std::string& strAddress)
{
    return TransferAssetFromScript(scriptPubKey, assetTransfer, strAddress, AreTransferScriptsSizeDeployed());
}

bool TransferAssetFromScript(const CScript& scriptPubKey, CAssetTransfer& assetTransfer, std::string& strAddress, bool fTransferScriptsSizeDeployed)
{
    int nStartingIndex = 0;
    if (!IsScriptTransferAsset(scriptPubKey, nStartingIndex)) {
        return false;
    }

    CTxDestination destination;
    ExtractDestination(scriptPubKey, destination);

    strAddress = EncodeDestination(destination);

    std::vector<unsigned char> vchTransferAsset;

    if (fTransferScriptsSizeDeployed) {
        // Before kawpow activation we used the hardcoded 31 to find the data
        // This created a bug where large transfers scripts would fail to serialize.
        // This fixes that issue (https://github.com/RavenProject/Ravencoin/issues/752)
        // TODO, after the kawpow fork goes active, we should be able to remove this if/else statement and just use this line.
        vchTransferAsset.insert(vchTransferAsset.end(), scriptPubKey.begin() + nStartingIndex, scriptPubKey.end());
    } else {
        vchTransferAsset.insert(vchTransferAsset.end(), scriptPubKey.begin() + 31, scriptPubKey.end());
    }

    CDataStream ssAsset(vchTransferAsset, SER_NETWORK, PROTOCOL_VERSION);

    try {
        ssAsset >> assetTransfer;
    } catch(std::exception& e) {
        error("Failed to get the transfer asset from the stream: %s", e.what());
        return false;
    }

    return true;
}

bool AssetFromScript(const CScript& scriptPubKey, CNewAsset& assetNew, std::string& strAddress)
{
    int nStartingIndex = 0;
    if (!IsScriptNewAsset(scriptPubKey, nStartingIndex))
        return false;

    CTxDestination destination;
    ExtractDestination(scriptPubKey, destination);

    strAddress = EncodeDestination(destination);

    std::vector<unsigned char> vchNewAsset;
    vchNewAsset.insert(vchNewAsset.end(), scriptPubKey.begin() + nStartingIndex, scriptPubKey.end());
    CDataStream ssAsset(vchNewAsset, SER_NETWORK, PROTOCOL_VERSION);

    try {
        ssAsset >> assetNew;
    } catch(std::exception& e) {
        error("Failed to get the asset from the stream: %s", e.what());
        return false;
    }

    return true;
}

bool MsgChannelAssetFromScript(const CScript& scriptPubKey, CNewAsset& assetNew, std::string& strAddress)
{
    int nStartingIndex = 0;
    if (!IsScriptNewMsgChannelAsset(scriptPubKey, nStartingIndex))
        return false;

    CTxDestination destination;
    ExtractDestination(scriptPubKey, destination);

    strAddress = EncodeDestination(destination);

    std::vector<unsigned char> vchNewAsset;
    vchNewAsset.insert(vchNewAsset.end(), scriptPubKey.begin() + nStartingIndex, scriptPubKey.end());
    CDataStream ssAsset(vchNewAsset, SER_NETWORK, PROTOCOL_VERSION);

    try {
        ssAsset >> assetNew;
    } catch(std::exception& e) {
        error("Failed to get the msg channel asset from the stream: %s", e.what());
        return false;
    }

    return true;
}

bool QualifierAssetFromScript(const CScript& scriptPubKey, CNewAsset& assetNew, std::string& strAddress)
{
    int nStartingIndex = 0;
    if (!IsScriptNewQualifierAsset(scriptPubKey, nStartingIndex))
        return false;

    CTxDestination destination;
    ExtractDestination(scriptPubKey, destination);

    strAddress = EncodeDestination(destination);

    std::vector<unsigned char> vchNewAsset;
    vchNewAsset.insert(vchNewAsset.end(), scriptPubKey.begin() + nStartingIndex, scriptPubKey.end());
    CDataStream ssAsset(vchNewAsset, SER_NETWORK, PROTOCOL_VERSION);

    try {
        ssAsset >> assetNew;
    } catch(std::exception& e) {
        error("Failed to get the qualifier asset from the stream: %s", e.what());
        return false;
    }

    return true;
}

bool RestrictedAssetFromScript(const CScript& scriptPubKey, CNewAsset& assetNew, std::string& strAddress)
{
    int nStartingIndex = 0;
    if (!IsScriptNewRestrictedAsset(scriptPubKey, nStartingIndex))
        return false;

    CTxDestination destination;
    ExtractDestination(scriptPubKey, destination);

    strAddress = EncodeDestination(destination);

    std::vector<unsigned char> vchNewAsset;
    vchNewAsset.insert(vchNewAsset.end(), scriptPubKey.begin() + nStartingIndex, scriptPubKey.end());
    CDataStream ssAsset(vchNewAsset, SER_NETWORK, PROTOCOL_VERSION);

    try {
        ssAsset >> assetNew;
    } catch(std::exception& e) {
        error("Failed to get the restricted asset from the stream: %s", e.what());
        return false;
    }

    return true;
}

bool OwnerAssetFromScript(const CScript& scriptPubKey, std::string& assetName, std::string& strAddress)
{
    int nStartingIndex = 0;
    if (!IsScriptOwnerAsset(scriptPubKey, nStartingIndex))
        return false;

    CTxDestination destination;
    ExtractDestination(scriptPubKey, destination);

    strAddress = EncodeDestination(destination);

    std::vector<unsigned char> vchOwnerAsset;
    vchOwnerAsset.insert(vchOwnerAsset.end(), scriptPubKey.begin() + nStartingIndex, scriptPubKey.end());
    CDataStream ssOwner(vchOwnerAsset, SER_NETWORK, PROTOCOL_VERSION);

    try {
        ssOwner >> assetName;
    } catch(std::exception& e) {
        error("Failed to get the owner asset from the stream: %s", e.what());
        return false;
    }

    return true;
}

bool ReissueAssetFromScript(const CScript& scriptPubKey, CReissueAsset& reissue, std::string& strAddress)
{
    int nStartingIndex = 0;
    if (!IsScriptReissueAsset(scriptPubKey, nStartingIndex))
        return false;

    CTxDestination destination;
    ExtractDestination(scriptPubKey, destination);

    strAddress = EncodeDestination(destination);

    std::vector<unsigned char> vchReissueAsset;
    vchReissueAsset.insert(vchReissueAsset.end(), scriptPubKey.begin() + nStartingIndex, scriptPubKey.end());
    CDataStream ssReissue(vchReissueAsset, SER_NETWORK, PROTOCOL_VERSION);

    try {
        ssReissue >> reissue;
    } catch(std::exception& e) {
        error("Failed to get the reissue asset from the stream: %s", e.what());
        return false;
    }

    return true;
}

bool AssetNullDataFromScript(const CScript& scriptPubKey, CNullAssetTxData& assetData, std::string& strAddress)
{
    // Decoder only: consensus callers decide whether the typed form is active.
    if (!scriptPubKey.IsNullAssetTxDataScript(true)) {
        return false;
    }

    CTxDestination destination;
    if (!NullAssetDataDestinationFromScript(scriptPubKey, destination))
        return false;

    strAddress = EncodeDestination(destination);

    const size_t nOffset = NullAssetTxDataPayloadOffset(scriptPubKey);
    if (nOffset == 0)
        return false;

    std::vector<unsigned char> vchAssetData;
    vchAssetData.insert(vchAssetData.end(), scriptPubKey.begin() + nOffset, scriptPubKey.end());
    CDataStream ssData(vchAssetData, SER_NETWORK, PROTOCOL_VERSION);

    try {
        ssData >> assetData;
    } catch(std::exception& e) {
        error("Failed to get the null asset tx data from the stream: %s", e.what());
        return false;
    }

    return true;
}

bool GlobalAssetNullDataFromScript(const CScript& scriptPubKey, CNullAssetTxData& assetData)
{
    if (!scriptPubKey.IsNullGlobalRestrictionAssetTxDataScript()) {
        return false;
    }

    std::vector<unsigned char> vchAssetData;
    vchAssetData.insert(vchAssetData.end(), scriptPubKey.begin() + OFFSET_FOUR, scriptPubKey.end());
    CDataStream ssData(vchAssetData, SER_NETWORK, PROTOCOL_VERSION);

    try {
        ssData >> assetData;
    } catch(std::exception& e) {
        error("Failed to get the global restriction asset tx data from the stream: %s", e.what());
        return false;
    }

    return true;
}

bool AssetNullVerifierDataFromScript(const CScript& scriptPubKey, CNullAssetTxVerifierString& verifierData)
{
    if (!scriptPubKey.IsNullAssetVerifierTxDataScript()) {
        return false;
    }

    std::vector<unsigned char> vchAssetData;
    vchAssetData.insert(vchAssetData.end(), scriptPubKey.begin() + OFFSET_THREE, scriptPubKey.end());
    CDataStream ssData(vchAssetData, SER_NETWORK, PROTOCOL_VERSION);

    try {
        ssData >> verifierData;
    } catch(std::exception& e) {
        error("Failed to get the verifier string from the stream: %s", e.what());
        return false;
    }

    return true;
}

//! Call VerifyNewAsset if this function returns true
bool CTransaction::IsNewAsset() const
{
    // New Asset transaction will always have at least three outputs.
    // 1. Owner Token output
    // 2. Issue Asset output
    // 3. RVN Burn Fee
    if (vout.size() < 3) {
        return false;
    }

    // Check for the assets data CTxOut. This will always be the last output in the transaction
    if (!CheckIssueDataTx(vout[vout.size() - 1]))
        return false;

    // Check to make sure the owner asset is created
    if (!CheckOwnerDataTx(vout[vout.size() - 2]))
        return false;

    // Don't overlap with IsNewUniqueAsset()
    CScript script = vout[vout.size() - 1].scriptPubKey;
    if (IsScriptNewUniqueAsset(script)|| IsScriptNewRestrictedAsset(script))
        return false;

    return true;
}

//! Make sure to call VerifyNewUniqueAsset if this call returns true
bool CTransaction::IsNewUniqueAsset() const
{
    // Check trailing outpoint for issue data with unique asset name
    if (!CheckIssueDataTx(vout[vout.size() - 1]))
        return false;

    if (!IsScriptNewUniqueAsset(vout[vout.size() - 1].scriptPubKey))
        return false;

    return true;
}

//! Call this function after IsNewUniqueAsset
bool CTransaction::VerifyNewUniqueAsset(std::string& strError) const
{
    return VerifyNewUniqueAsset(strError, AreTransferScriptsSizeDeployed());
}

bool CTransaction::VerifyNewUniqueAsset(std::string& strError, bool fTransferScriptsSizeDeployed) const
{
    // Must contain at least 3 outpoints (RVN burn, owner change and one or more new unique assets that share a root (should be in trailing position))
    if (vout.size() < 3) {
        strError  = "bad-txns-unique-vout-size-to-small";
        return false;
    }

    // check for (and count) new unique asset outpoints.  make sure they share a root.
    std::set<std::string> setUniqueAssets;
    std::string assetRoot = "";
    int assetOutpointCount = 0;

    for (auto out : vout) {
        if (IsScriptNewUniqueAsset(out.scriptPubKey)) {
            CNewAsset asset;
            std::string address;
            if (!AssetFromScript(out.scriptPubKey, asset, address)) {
                strError = "bad-txns-issue-unique-asset-from-script";
                return false;
            }
            std::string root = GetParentName(asset.strName);
            if (assetRoot.compare("") == 0)
                assetRoot = root;
            if (assetRoot.compare(root) != 0) {
                strError = "bad-txns-issue-unique-asset-compare-failed";
                return false;
            }

            // Check for duplicate unique assets in the same transaction
            if (setUniqueAssets.count(asset.strName)) {
                strError = "bad-txns-issue-unique-duplicate-name-in-same-tx";
                return false;
            }

            setUniqueAssets.insert(asset.strName);
            assetOutpointCount += 1;
        }
    }

    if (assetOutpointCount == 0) {
        strError = "bad-txns-issue-unique-asset-bad-outpoint-count";
        return false;
    }

    // check for burn outpoint (must account for each new asset)
    bool fBurnOutpointFound = false;
    for (auto out : vout) {
        if (CheckIssueBurnTx(out, AssetType::UNIQUE, assetOutpointCount)) {
            fBurnOutpointFound = true;
            break;
        }
    }

    if (!fBurnOutpointFound) {
        strError = "bad-txns-issue-unique-asset-burn-outpoints-not-found";
        return false;
    }

    // check for owner change outpoint that matches root
    bool fOwnerOutFound = false;
    for (auto out : vout) {
        CAssetTransfer transfer;
        std::string transferAddress;
        if (TransferAssetFromScript(out.scriptPubKey, transfer, transferAddress, fTransferScriptsSizeDeployed)) {
            if (assetRoot + OWNER_TAG == transfer.strName) {
                fOwnerOutFound = true;
                break;
            }
        }
    }

    if (!fOwnerOutFound) {
        strError = "bad-txns-issue-unique-asset-missing-owner-asset";
        return false;
    }

    // Loop through all of the vouts and make sure only the expected asset creations are taking place
    int nTransfers = 0;
    int nOwners = 0;
    int nIssues = 0;
    int nReissues = 0;
    GetTxOutAssetTypes(vout, nIssues, nReissues, nTransfers, nOwners);

    if (nOwners > 0 || nReissues > 0 || nIssues != assetOutpointCount) {
        strError = "bad-txns-failed-unique-asset-formatting-check";
        return false;
    }

    return true;
}

//! To be called on CTransactions where IsNewAsset returns true
bool CTransaction::VerifyNewAsset(std::string& strError) const {
    return VerifyNewAsset(strError, AreTransferScriptsSizeDeployed());
}

bool CTransaction::VerifyNewAsset(std::string& strError, bool fTransferScriptsSizeDeployed) const {
    // Issuing an Asset must contain at least 3 CTxOut( Raven Burn Tx, Any Number of other Outputs ..., Owner Asset Tx, New Asset Tx)
    if (vout.size() < 3) {
        strError = "bad-txns-issue-vout-size-to-small";
        return false;
    }

    // Check for the assets data CTxOut. This will always be the last output in the transaction
    if (!CheckIssueDataTx(vout[vout.size() - 1])) {
        strError = "bad-txns-issue-data-not-found";
        return false;
    }

    // Check to make sure the owner asset is created
    if (!CheckOwnerDataTx(vout[vout.size() - 2])) {
        strError = "bad-txns-issue-owner-data-not-found";
        return false;
    }

    // Get the asset type
    CNewAsset asset;
    std::string address;
    if (!AssetFromScript(vout[vout.size() - 1].scriptPubKey, asset, address)) {
        strError = "bad-txns-issue-serialzation-failed";
        return error("%s : Failed to get new asset from transaction: %s", __func__, this->GetHash().GetHex());
    }

    AssetType assetType;
    IsAssetNameValid(asset.strName, assetType);

    std::string strOwnerName;
    if (!OwnerAssetFromScript(vout[vout.size() - 2].scriptPubKey, strOwnerName, address)) {
        strError = "bad-txns-issue-owner-serialzation-failed";
        return false;
    }

    if (strOwnerName != asset.strName + OWNER_TAG) {
        strError = "bad-txns-issue-owner-name-doesn't-match";
        return false;
    }

    // Check for the Burn CTxOut in one of the vouts ( This is needed because the change CTxOut is places in a random position in the CWalletTx
    bool fFoundIssueBurnTx = false;
    for (auto out : vout) {
        if (CheckIssueBurnTx(out, assetType)) {
            fFoundIssueBurnTx = true;
            break;
        }
    }

    if (!fFoundIssueBurnTx) {
        strError = "bad-txns-issue-burn-not-found";
        return false;
    }

    if (assetType == AssetType::SUB) {
        std::string root = GetParentName(asset.strName);
        bool fOwnerOutFound = false;
        for (auto out : this->vout) {
            CAssetTransfer transfer;
            std::string transferAddress;
            if (TransferAssetFromScript(out.scriptPubKey, transfer, transferAddress, fTransferScriptsSizeDeployed)) {
                if (root + OWNER_TAG == transfer.strName) {
                    fOwnerOutFound = true;
                    break;
                }
            }
        }

        if (!fOwnerOutFound) {
            strError = "bad-txns-issue-new-asset-missing-owner-asset";
            return false;
        }
    }

    // Loop through all of the vouts and make sure only the expected asset creations are taking place
    int nTransfers = 0;
    int nOwners = 0;
    int nIssues = 0;
    int nReissues = 0;
    GetTxOutAssetTypes(vout, nIssues, nReissues, nTransfers, nOwners);

    if (nOwners != 1 || nIssues != 1 || nReissues > 0) {
        strError = "bad-txns-failed-issue-asset-formatting-check";
        return false;
    }

    return true;
}

//! Make sure to call VerifyNewUniqueAsset if this call returns true
bool CTransaction::IsNewMsgChannelAsset() const
{
    // Check trailing outpoint for issue data with unique asset name
    if (!CheckIssueDataTx(vout[vout.size() - 1]))
        return false;

    if (!IsScriptNewMsgChannelAsset(vout[vout.size() - 1].scriptPubKey))
        return false;

    return true;
}

//! To be called on CTransactions where IsNewAsset returns true
bool CTransaction::VerifyNewMsgChannelAsset(std::string &strError) const
{
    return VerifyNewMsgChannelAsset(strError, AreTransferScriptsSizeDeployed());
}

bool CTransaction::VerifyNewMsgChannelAsset(std::string &strError, bool fTransferScriptsSizeDeployed) const
{
    // Issuing an Asset must contain at least 3 CTxOut( Raven Burn Tx, Any Number of other Outputs ..., Owner Asset Tx, New Asset Tx)
    if (vout.size() < 3) {
        strError  = "bad-txns-issue-msgchannel-vout-size-to-small";
        return false;
    }

    // Check for the assets data CTxOut. This will always be the last output in the transaction
    if (!CheckIssueDataTx(vout[vout.size() - 1])) {
        strError  = "bad-txns-issue-data-not-found";
        return false;
    }

    // Get the asset type
    CNewAsset asset;
    std::string address;
    if (!MsgChannelAssetFromScript(vout[vout.size() - 1].scriptPubKey, asset, address)) {
        strError = "bad-txns-issue-msgchannel-serialzation-failed";
        return error("%s : Failed to get new msgchannel asset from transaction: %s", __func__, this->GetHash().GetHex());
    }

    AssetType assetType;
    IsAssetNameValid(asset.strName, assetType);

    // Check for the Burn CTxOut in one of the vouts ( This is needed because the change CTxOut is places in a random position in the CWalletTx
    bool fFoundIssueBurnTx = false;
    for (auto out : vout) {
        if (CheckIssueBurnTx(out, AssetType::MSGCHANNEL)) {
            fFoundIssueBurnTx = true;
            break;
        }
    }

    if (!fFoundIssueBurnTx) {
        strError = "bad-txns-issue-msgchannel-burn-not-found";
        return false;
    }

    // check for owner change outpoint that matches root
    std::string root = GetParentName(asset.strName);
    bool fOwnerOutFound = false;
    for (auto out : vout) {
        CAssetTransfer transfer;
        std::string transferAddress;
        if (TransferAssetFromScript(out.scriptPubKey, transfer, transferAddress, fTransferScriptsSizeDeployed)) {
            if (root + OWNER_TAG == transfer.strName) {
                fOwnerOutFound = true;
                break;
            }
        }
    }

    if (!fOwnerOutFound) {
        strError = "bad-txns-issue-msg-channel-asset-bad-owner-asset";
        return false;
    }

    // Loop through all of the vouts and make sure only the expected asset creations are taking place
    int nTransfers = 0;
    int nOwners = 0;
    int nIssues = 0;
    int nReissues = 0;
    GetTxOutAssetTypes(vout, nIssues, nReissues, nTransfers, nOwners);

    if (nOwners != 0 || nIssues != 1 || nReissues > 0) {
        strError = "bad-txns-failed-issue-msgchannel-asset-formatting-check";
        return false;
    }

    return true;
}

//! Make sure to call VerifyNewQualifierAsset if this call returns true
bool CTransaction::IsNewQualifierAsset() const
{
    // Check trailing outpoint for issue data with unique asset name
    if (!CheckIssueDataTx(vout[vout.size() - 1]))
        return false;

    if (!IsScriptNewQualifierAsset(vout[vout.size() - 1].scriptPubKey))
        return false;

    return true;
}

//! To be called on CTransactions where IsNewQualifierAsset returns true
bool CTransaction::VerifyNewQualfierAsset(std::string &strError) const
{
    return VerifyNewQualfierAsset(strError, AreTransferScriptsSizeDeployed());
}

bool CTransaction::VerifyNewQualfierAsset(std::string &strError, bool fTransferScriptsSizeDeployed) const
{
    // Issuing an Asset must contain at least 2 CTxOut( Raven Burn Tx, New Asset Tx, Any Number of other Outputs...)
    if (vout.size() < 2) {
        strError  = "bad-txns-issue-qualifier-vout-size-to-small";
        return false;
    }

    // Check for the assets data CTxOut. This will always be the last output in the transaction
    if (!CheckIssueDataTx(vout[vout.size() - 1])) {
        strError  = "bad-txns-issue-qualifider-data-not-found";
        return false;
    }

    // Get the asset type
    CNewAsset asset;
    std::string address;
    if (!QualifierAssetFromScript(vout[vout.size() - 1].scriptPubKey, asset, address)) {
        strError = "bad-txns-issue-qualifier-serialzation-failed";
        return error("%s : Failed to get new qualifier asset from transaction: %s", __func__, this->GetHash().GetHex());
    }

    AssetType assetType;
    IsAssetNameValid(asset.strName, assetType);

    // Check for the Burn CTxOut in one of the vouts ( This is needed because the change CTxOut is places in a random position in the CWalletTx
    bool fFoundIssueBurnTx = false;
    for (auto out : vout) {
        if (CheckIssueBurnTx(out, assetType)) {
            fFoundIssueBurnTx = true;
            break;
        }
    }

    if (!fFoundIssueBurnTx) {
        strError = "bad-txns-issue-qualifier-burn-not-found";
        return false;
    }

    if (assetType == AssetType::SUB_QUALIFIER) {
        // Check that there is an asset transfer with the parent name, qualifier use just the parent name, they don't use not parent + !
        bool fOwnerOutFound = false;
        std::string root = GetParentName(asset.strName);
        for (auto out : vout) {
            CAssetTransfer transfer;
            std::string transferAddress;
            if (TransferAssetFromScript(out.scriptPubKey, transfer, transferAddress, fTransferScriptsSizeDeployed)) {
                if (root == transfer.strName) {
                    fOwnerOutFound = true;
                    break;
                }
            }
        }

        if (!fOwnerOutFound) {
            strError  = "bad-txns-issue-sub-qualifier-parent-outpoint-not-found";
            return false;
        }
    }

    // Loop through all of the vouts and make sure only the expected asset creations are taking place
    int nTransfers = 0;
    int nOwners = 0;
    int nIssues = 0;
    int nReissues = 0;
    GetTxOutAssetTypes(vout, nIssues, nReissues, nTransfers, nOwners);

    if (nOwners != 0 || nIssues != 1 || nReissues > 0) {
        strError = "bad-txns-failed-issue-asset-formatting-check";
        return false;
    }

    return true;
}

//! Make sure to call VerifyNewAsset if this call returns true
bool CTransaction::IsNewRestrictedAsset() const
{
    // Check trailing outpoint for issue data with unique asset name
    if (!CheckIssueDataTx(vout[vout.size() - 1]))
        return false;

    if (!IsScriptNewRestrictedAsset(vout[vout.size() - 1].scriptPubKey))
        return false;

    return true;
}

//! To be called on CTransactions where IsNewRestrictedAsset returns true
bool CTransaction::VerifyNewRestrictedAsset(std::string& strError) const {
    return VerifyNewRestrictedAsset(strError, AreTransferScriptsSizeDeployed());
}

bool CTransaction::VerifyNewRestrictedAsset(std::string& strError, bool fTransferScriptsSizeDeployed) const {
    // Issuing a restricted asset must cointain at least 4 CTxOut(Raven Burn Tx, Asset Creation, Root Owner Token Transfer, and CNullAssetTxVerifierString)
    if (vout.size() < 4) {
        strError = "bad-txns-issue-restricted-vout-size-to-small";
        return false;
    }

    // Check for the assets data CTxOut. This will always be the last output in the transaction
    if (!CheckIssueDataTx(vout[vout.size() - 1])) {
        strError = "bad-txns-issue-restricted-data-not-found";
        return false;
    }

    // Get the asset type
    CNewAsset asset;
    std::string address;
    if (!RestrictedAssetFromScript(vout[vout.size() - 1].scriptPubKey, asset, address)) {
        strError = "bad-txns-issue-restricted-serialization-failed";
        return error("%s : Failed to get new restricted asset from transaction: %s", __func__, this->GetHash().GetHex());
    }

    AssetType assetType;
    IsAssetNameValid(asset.strName, assetType);

    // Check for the Burn CTxOut in one of the vouts ( This is needed because the change CTxOut is places in a random position in the CWalletTx
    bool fFoundIssueBurnTx = false;
    for (auto out : vout) {
        if (CheckIssueBurnTx(out, assetType)) {
            fFoundIssueBurnTx = true;
            break;
        }
    }

    if (!fFoundIssueBurnTx) {
        strError = "bad-txns-issue-restricted-burn-not-found";
        return false;
    }

    // Check that there is an asset transfer with the parent name, restricted assets use the root owner token. So issuing $TOKEN requires TOKEN!
    bool fRootOwnerOutFound = false;
    std::string root = GetParentName(asset.strName);
    std::string strippedRoot = root.substr(1, root.size() -1) + OWNER_TAG; // $TOKEN checks for TOKEN!
    for (auto out : vout) {
        CAssetTransfer transfer;
        std::string transferAddress;
        if (TransferAssetFromScript(out.scriptPubKey, transfer, transferAddress, fTransferScriptsSizeDeployed)) {
            if (strippedRoot == transfer.strName) {
                fRootOwnerOutFound = true;
                break;
            }
        }
    }

    if (!fRootOwnerOutFound) {
        strError  = "bad-txns-issue-restricted-root-owner-token-outpoint-not-found";
        return false;
    }

    // Check to make sure we can get the verifier string from the transaction
    CNullAssetTxVerifierString verifier;
    if (!GetVerifierStringFromTx(verifier, strError)) {
        return false;
    }

    // TODO is verifier string valid check, this happen automatically when processing the nullasset tx outputs

    // Loop through all of the vouts and make sure only the expected asset creations are taking place
    int nTransfers = 0;
    int nOwners = 0;
    int nIssues = 0;
    int nReissues = 0;
    GetTxOutAssetTypes(vout, nIssues, nReissues, nTransfers, nOwners);

    if (nOwners != 0 || nIssues != 1 || nReissues > 0) {
        strError = "bad-txns-failed-issue-asset-formatting-check";
        return false;
    }

    return true;
}

bool CTransaction::GetVerifierStringFromTx(CNullAssetTxVerifierString& verifier, std::string& strError, bool& fNotFound) const
{
    fNotFound = false;
    bool found = false;
    int count = 0;
    for (auto out : vout) {
        if (out.scriptPubKey.IsNullAssetVerifierTxDataScript()) {
            count++;

            if (count > 1) {
                strError = _("Multiple verifier strings found in transaction");
                return false;
            }
            if (!AssetNullVerifierDataFromScript(out.scriptPubKey, verifier)) {
                strError = _("Failed to get verifier string from output: ") + out.ToString();
                return false;
            }

            found = true;
        }
    }

    // Set error message, for if it returns false
    if (!found) {
        fNotFound = true;
        strError = _("Verifier string not found");
    }

    return found && count == 1;
}

bool CTransaction::GetVerifierStringFromTx(CNullAssetTxVerifierString& verifier, std::string& strError) const
{
    bool fNotFound = false;
    return GetVerifierStringFromTx(verifier, strError, fNotFound);
}

bool CTransaction::IsReissueAsset() const
{
    // Check for the reissue asset data CTxOut. This will always be the last output in the transaction
    if (!CheckReissueDataTx(vout[vout.size() - 1]))
        return false;

    return true;
}

bool CTransaction::IsIssueMineableAsset() const
{
    for (const auto& out : vout) {
        if (CheckIssueMineableDataTx(out))
            return true;
    }
    return false;
}

static bool TxTransfersOwnerToken(const CTransaction& tx, const std::string& rootAsset)
{
    for (const auto& out : tx.vout) {
        CAssetTransfer transfer;
        std::string transferAddress;
        if (TransferAssetFromScript(out.scriptPubKey, transfer, transferAddress) &&
            transfer.strName == rootAsset + OWNER_TAG && transfer.nAmount == OWNER_ASSET_AMOUNT) {
            return true;
        }
    }
    return false;
}

bool CTransaction::VerifyIssueMineable(std::string& strError) const
{
    if (vout.size() < 2) {
        strError = "bad-txns-mineable-vout-size";
        return false;
    }

    const CTxOut* mineableOut = nullptr;
    for (const auto& out : vout) {
        if (CheckIssueMineableDataTx(out)) {
            mineableOut = &out;
            break;
        }
    }
    if (!mineableOut) {
        strError = "bad-txns-mineable-data-not-found";
        return false;
    }

    CIssueMineable issue;
    std::string address;
    if (!IssueMineableFromTransaction(*this, issue, address)) {
        strError = "bad-txns-mineable-serialization-failed";
        return false;
    }
    if (!CheckIssueMineable(issue, strError))
        return false;

    // A fund share only ever goes to the P2AH of the root's owner token.
    if (issue.nFundAmt > 0 && !IsMineableFundPrefix(mineableOut->scriptPubKey, issue.strRootAsset)) {
        strError = "bad-txns-mineable-fund-destination";
        return false;
    }

    const CAmount expectedBurn = CalculateMineableIssuanceCost(issue);
    bool foundBurn = false;
    for (const auto& out : vout) {
        if (out.scriptPubKey == GetScriptForDestination(DecodeDestination(GetParams().IssueAssetBurnAddress()))) {
            if (out.nValue == expectedBurn)
                foundBurn = true;
        }
    }
    if (!foundBurn) {
        strError = "bad-txns-mineable-burn";
        return false;
    }

    // Only the holder of the root owner token may open a schedule for it.
    // CheckTxAssets balances asset inputs and outputs, so this transfer
    // proves the owner token was spent by the transaction.
    if (!TxTransfersOwnerToken(*this, issue.strRootAsset)) {
        strError = "bad-txns-mineable-issue-owner-outpoint-not-found";
        return false;
    }
    return true;
}

bool CTransaction::IsReissueMineableAsset() const
{
    for (const auto& out : vout) {
        if (CheckReissueMineableDataTx(out))
            return true;
    }
    return false;
}

bool CTransaction::VerifyReissueMineable(std::string& strError) const
{
    if (vout.size() < 2) {
        strError = "bad-txns-mineable-reissue-vout-size";
        return false;
    }

    const CTxOut* reissueOut = nullptr;
    for (const auto& out : vout) {
        if (CheckReissueMineableDataTx(out)) {
            reissueOut = &out;
            break;
        }
    }
    if (!reissueOut) {
        strError = "bad-txns-mineable-reissue-data-not-found";
        return false;
    }

    CReissueMineableSchedule reissue;
    std::string address;
    if (!ReissueMineableFromTransaction(*this, reissue, address)) {
        strError = "bad-txns-mineable-reissue-serialization-failed";
        return false;
    }
    if (!CheckReissueMineableSchedule(reissue, strError))
        return false;

    // The schedule and the burn it implies are checked against the block's
    // mineable view in CheckTxAssets (ContextualCheckReissueMineableTx).
    // Reading the tip database here made block validity depend on the tip.
    if (!IsMineableAssetName(reissue.strMineableAsset) ||
        !TxTransfersOwnerToken(*this, reissue.strMineableAsset.substr(1))) {
        strError = "bad-txns-mineable-reissue-owner-outpoint-not-found";
        return false;
    }

    int nMineableReissues = 0;
    int nTransfers = 0;
    for (const auto& out : vout) {
        if (IsScriptReissueMineableAsset(out.scriptPubKey))
            nMineableReissues++;
        int nType = 0;
        bool fIsOwner = false;
        if (out.scriptPubKey.IsAssetScript(nType, fIsOwner) && nType == TX_TRANSFER_ASSET)
            nTransfers++;
    }
    if (nMineableReissues != 1) {
        strError = "bad-txns-mineable-reissue-format";
        return false;
    }
    if (nTransfers < 1) {
        strError = "bad-txns-mineable-reissue-owner-transfer-missing";
        return false;
    }

    return true;
}

//! To be called on CTransactions where IsReissueAsset returns true
bool CTransaction::VerifyReissueAsset(std::string& strError) const
{
    return VerifyReissueAsset(strError, AreTransferScriptsSizeDeployed());
}

bool CTransaction::VerifyReissueAsset(std::string& strError, bool fTransferScriptsSizeDeployed) const
{
    // Reissuing an Asset must contain at least 3 CTxOut ( Raven Burn Tx, Any Number of other Outputs ..., Reissue Asset Tx, Owner Asset Change Tx)
    if (vout.size() < 3) {
        strError  = "bad-txns-vout-size-to-small";
        return false;
    }

    // Check for the reissue asset data CTxOut. This will always be the last output in the transaction
    if (!CheckReissueDataTx(vout[vout.size() - 1])) {
        strError  = "bad-txns-reissue-data-not-found";
        return false;
    }

    CReissueAsset reissue;
    std::string address;
    if (!ReissueAssetFromScript(vout[vout.size() - 1].scriptPubKey, reissue, address)) {
        strError  = "bad-txns-reissue-serialization-failed";
        return false;
    }

    // Reissuing a regular asset checks the reissue_asset_name + "!"
    AssetType asset_type = AssetType::INVALID;
    IsAssetNameValid(reissue.strName, asset_type);

    // This is going to be the asset name that we need to verify that the owner token of was added to the transaction
    std::string asset_name_to_check = reissue.strName;

    // If the asset type is restricted, remove the $ from the name, so we can check for the correct owner token transfer
    if (asset_type == AssetType::RESTRICTED) {
        asset_name_to_check = reissue.strName.substr(1, reissue.strName.size() -1);
    }

    // Check that there is an asset transfer, this will be the owner asset change
    bool fOwnerOutFound = false;
    for (auto out : vout) {
        CAssetTransfer transfer;
        std::string transferAddress;
        if (TransferAssetFromScript(out.scriptPubKey, transfer, transferAddress, fTransferScriptsSizeDeployed)) {
            if (asset_name_to_check + OWNER_TAG == transfer.strName) {
                fOwnerOutFound = true;
                break;
            }
        }
    }

    if (!fOwnerOutFound) {
        strError  = "bad-txns-reissue-owner-outpoint-not-found";
        return false;
    }

    // Check for the Burn CTxOut in one of the vouts ( This is needed because the change CTxOut is placed in a random position in the CWalletTx
    bool fFoundReissueBurnTx = false;
    for (auto out : vout) {
        if (CheckReissueBurnTx(out)) {
            fFoundReissueBurnTx = true;
            break;
        }
    }

    if (!fFoundReissueBurnTx) {
        strError = "bad-txns-reissue-burn-outpoint-not-found";
        return false;
    }

    // Loop through all of the vouts and make sure only the expected asset creations are taking place
    int nTransfers = 0;
    int nOwners = 0;
    int nIssues = 0;
    int nReissues = 0;
    GetTxOutAssetTypes(vout, nIssues, nReissues, nTransfers, nOwners);

    if (nOwners > 0 || nReissues != 1 || nIssues > 0) {
        strError = "bad-txns-failed-reissue-asset-formatting-check";
        return false;
    }

    return true;
}

bool CTransaction::CheckAddingTagBurnFee(const int& count) const
{
    // check for burn outpoint )
    bool fBurnOutpointFound = false;
    for (auto out : vout) {
        if (CheckIssueBurnTx(out, AssetType::NULL_ADD_QUALIFIER, count)) {
            fBurnOutpointFound = true;
            break;
        }
    }

   return fBurnOutpointFound;
}

CAssetTransfer::CAssetTransfer(const std::string& strAssetName, const CAmount& nAmount, const std::string& message, const int64_t& nExpireTime)
{
    SetNull();
    this->strName = strAssetName;
    this->nAmount = nAmount;
    this->message = message;
    if (!message.empty()) {
        if (nExpireTime) {
            this->nExpireTime = nExpireTime;
        } else {
            this->nExpireTime = 0;
        }
    }
}

bool CAssetTransfer::IsValid(std::string& strError) const
{
    // Don't use this function with any sort of consensus checks
    // All of these checks are run with ContextualCheckTransferAsset also

    strError = "";

    if (!IsAssetNameValid(std::string(strName))) {
        strError = "Invalid parameter: asset_name must only consist of valid characters and have a size between 3 and 30 characters. See help for more details.";
        return false;
    }

    // this function is only being called in createrawtranasction, so it is fine to have a contextual check here
    // if this gets called anywhere else, we will need to move this to a Contextual function
    if (nAmount <= 0) {
        strError = "Invalid parameter: asset amount can't be equal to or less than zero.";
        return false;
    }

    if (message.empty() && nExpireTime > 0) {
        strError = "Invalid parameter: asset transfer expiration time requires a message to be attached to the transfer";
        return false;
    }

    if (nExpireTime < 0) {
        strError = "Invalid parameter: expiration time must be a positive value";
        return false;
    }

    if (message.size() && !CheckEncoded(message, strError)) {
        return false;
    }

    return true;
}

bool CAssetTransfer::ContextualCheckAgainstVerifyString(CAssetsCache *assetCache, const std::string& address,
                                                       std::string& strError, bool assetAuthActive) const
{
    // Get the verifier string
    CNullAssetTxVerifierString verifier;
    if (!assetCache->GetAssetVerifierStringIfExists(this->strName, verifier, true)) {
        // This shouldn't ever happen, but if it does we need to know
        strError = _("Verifier String doesn't exist for asset: ") + this->strName;
        return false;
    }

    if (!ContextualCheckVerifierString(assetCache, verifier.verifier_string, address, strError, nullptr, assetAuthActive))
        return false;

    return true;
}

void CAssetTransfer::ConstructTransaction(CScript& script) const
{
    CDataStream ssTransfer(SER_NETWORK, PROTOCOL_VERSION);
    ssTransfer << *this;

    std::vector<unsigned char> vchMessage;
    vchMessage.push_back(RVN_R); // r
    vchMessage.push_back(RVN_V); // v
    vchMessage.push_back(RVN_N); // n
    vchMessage.push_back(RVN_T); // t

    vchMessage.insert(vchMessage.end(), ssTransfer.begin(), ssTransfer.end());
    script << OP_RVN_ASSET << ToByteVector(vchMessage) << OP_DROP;
}

CAssetAuthPreimage::CAssetAuthPreimage(const uint8_t& nRequired, const std::vector<std::string>& vOwnerAssetNames)
{
    SetNull();
    this->nRequired = nRequired;
    this->vOwnerAssetNames = vOwnerAssetNames;
}

bool CAssetAuthPreimage::IsValid(std::string& strError) const
{
    strError = "";

    if (nRequired < 1) {
        strError = "Invalid parameter: required number of owner assets must be at least 1";
        return false;
    }

    if (vOwnerAssetNames.empty()) {
        strError = "Invalid parameter: list of owner asset names can't be empty";
        return false;
    }

    if (vOwnerAssetNames.size() > MAX_ASSET_AUTH_NAMES) {
        strError = strprintf("Invalid parameter: list of owner asset names can't contain more than %d names", MAX_ASSET_AUTH_NAMES);
        return false;
    }

    if (nRequired > vOwnerAssetNames.size()) {
        strError = "Invalid parameter: required number of owner assets can't be larger than the number of owner asset names";
        return false;
    }

    // Names must be valid owner asset names, sorted ascending and unique so that
    // a given set of names always serializes to the same preimage and hash
    for (size_t i = 0; i < vOwnerAssetNames.size(); i++) {
        if (!IsAssetNameAnOwner(vOwnerAssetNames[i])) {
            strError = strprintf("Invalid parameter: %s is not a valid owner asset name", vOwnerAssetNames[i]);
            return false;
        }

        if (i > 0) {
            if (vOwnerAssetNames[i] == vOwnerAssetNames[i - 1]) {
                strError = strprintf("Invalid parameter: duplicate owner asset name %s", vOwnerAssetNames[i]);
                return false;
            }
            if (vOwnerAssetNames[i] < vOwnerAssetNames[i - 1]) {
                strError = "Invalid parameter: owner asset names must be sorted in ascending order";
                return false;
            }
        }
    }

    // The preimage must fit in a single scriptSig push
    CDataStream ssPreimage(SER_NETWORK, PROTOCOL_VERSION);
    ssPreimage << *this;
    if (ssPreimage.size() > MAX_SCRIPT_ELEMENT_SIZE) {
        strError = strprintf("Invalid parameter: serialized preimage is larger than the max script element size of %d bytes", MAX_SCRIPT_ELEMENT_SIZE);
        return false;
    }

    return true;
}

uint256 CAssetAuthPreimage::GetHash() const
{
    // RIP-25: P2AH commits to the SHA256 of the canonical serialization.
    CDataStream ssPreimage(SER_NETWORK, PROTOCOL_VERSION);
    ssPreimage << *this;
    uint256 hash;
    CSHA256().Write((const unsigned char*)ssPreimage.data(), ssPreimage.size()).Finalize(hash.begin());
    return hash;
}

void CAssetAuthPreimage::ConstructTransaction(CScript& script) const
{
    script.clear();
    const uint256 hash = GetHash();
    script << OP_4 << ToByteVector(hash);
}

/**
 * Structural pre-scan of a serialized preimage payload.
 *
 * Walks the compactsize framing (threshold byte, name count, per-name lengths)
 * without constructing any strings so that hostile length prefixes cannot cause
 * large allocations before the payload is known to be consistent. Enforces:
 *  - total size <= MAX_SCRIPT_ELEMENT_SIZE (a legal script push),
 *  - declared lengths fit within the remaining bytes,
 *  - exact consumption (no trailing data).
 * Acceptance is a superset-free mirror of what CDataStream would decode; any
 * payload accepted here decodes with strictly bounded allocations.
 */
bool AssetAuthPreimageFramingValid(const std::vector<unsigned char>& vchPreimage, std::string& strError)
{
    auto fail = [&strError](const std::string& msg) { strError = msg; return false; };

    if (vchPreimage.empty())
        return fail("preimage payload is empty");
    if (vchPreimage.size() > MAX_SCRIPT_ELEMENT_SIZE)
        return fail(strprintf("preimage payload too large (%d > %d bytes)", vchPreimage.size(), MAX_SCRIPT_ELEMENT_SIZE));

    size_t i = 1; // skip the threshold byte; its range is checked by IsValid
    auto readCompactSize = [&](uint64_t& nSizeRet) -> bool {
        if (i >= vchPreimage.size())
            return false;
        uint64_t nSize = vchPreimage[i++];
        if (nSize == 253) {
            if (vchPreimage.size() - i < 2)
                return false;
            nSize = (uint64_t)vchPreimage[i] | ((uint64_t)vchPreimage[i + 1] << 8);
            i += 2;
        } else if (nSize == 254) {
            if (vchPreimage.size() - i < 4)
                return false;
            nSize = (uint64_t)vchPreimage[i] | ((uint64_t)vchPreimage[i + 1] << 8) |
                    ((uint64_t)vchPreimage[i + 2] << 16) | ((uint64_t)vchPreimage[i + 3] << 24);
            i += 4;
        } else if (nSize == 255) {
            if (vchPreimage.size() - i < 8)
                return false;
            nSize = (uint64_t)vchPreimage[i] | ((uint64_t)vchPreimage[i + 1] << 8) |
                    ((uint64_t)vchPreimage[i + 2] << 16) | ((uint64_t)vchPreimage[i + 3] << 24) |
                    ((uint64_t)vchPreimage[i + 4] << 32) | ((uint64_t)vchPreimage[i + 5] << 40) |
                    ((uint64_t)vchPreimage[i + 6] << 48) | ((uint64_t)vchPreimage[i + 7] << 56);
            i += 8;
        }
        nSizeRet = nSize;
        return true;
    };

    uint64_t nCount = 0;
    if (!readCompactSize(nCount))
        return fail("truncated preimage: missing owner asset name count");
    if (nCount > MAX_ASSET_AUTH_NAMES)
        return fail(strprintf("preimage declares too many owner assets (%d > %d)", nCount, MAX_ASSET_AUTH_NAMES));

    for (uint64_t k = 0; k < nCount; k++) {
        uint64_t nLen = 0;
        if (!readCompactSize(nLen))
            return fail("truncated preimage: missing owner asset name length");
        if (nLen > vchPreimage.size() - i)
            return fail("truncated preimage: declared name length exceeds payload");
        i += (size_t)nLen;
    }

    if (i != vchPreimage.size())
        return fail("preimage payload has trailing data");

    return true;
}

bool AssetAuthPreimageStrictFromRaw(const std::vector<unsigned char>& vchPreimage, CAssetAuthPreimage& preimage, std::string& strError)
{
    // F-07: single strict ingress used by every RPC/wallet/resolver path so
    // decoding semantics match the consensus parser exactly.
    if (!AssetAuthPreimageFramingValid(vchPreimage, strError))
        return false;

    CDataStream ssPreimage(vchPreimage, SER_NETWORK, PROTOCOL_VERSION);
    try {
        ssPreimage >> preimage;
    } catch (const std::exception& e) {
        // Preserves specifics such as non-canonical CompactSize rejections.
        strError = std::string("preimage failed to deserialize: ") + e.what();
        return false;
    }

    std::string strValidError;
    if (!preimage.IsValid(strValidError)) {
        strError = strValidError;
        return false;
    }

    // Canonical form check: reject payloads that only decode with trailing or
    // non-canonical encodings by requiring byte-identical re-serialization.
    CDataStream ssCanon(SER_NETWORK, PROTOCOL_VERSION);
    ssCanon << preimage;
    if (std::vector<unsigned char>(ssCanon.begin(), ssCanon.end()) != vchPreimage) {
        strError = "preimage payload is not in canonical serialized form";
        return false;
    }
    return true;
}

bool AssetAuthPreimageFromScriptSig(const CScript& scriptSig, CAssetAuthPreimage& preimage)
{
    // The scriptSig of a P2AH input must be a single push of the serialized preimage
    opcodetype opcode;
    std::vector<unsigned char> vchPreimage;
    CScript::const_iterator pc = scriptSig.begin();
    if (!scriptSig.GetOp(pc, opcode, vchPreimage))
        return false;

    if (opcode > OP_PUSHDATA4 || vchPreimage.empty())
        return false;

    if (pc != scriptSig.end()) // Must be exactly one push
        return false;

    // A non-minimal push is unsigned data a miner could change, altering the txid
    if (scriptSig != CScript() << vchPreimage)
        return false;

    // F-09: no logging inside this boolean speculative parser; callers decide
    // what (if anything) to report. F-07: identical strict framing/decoding
    // rules as every other ingress path.
    std::string strStrictError;
    if (!AssetAuthPreimageStrictFromRaw(vchPreimage, preimage, strStrictError))
        return false;

    return true;
}

bool AssetAuthHashFromScript(const CScript& scriptPubKey, uint256& hashRet)
{
    // Native P2AH: OP_4 <32>
    if (scriptPubKey.IsPayToAssetAuthHash()) {
        std::copy(scriptPubKey.begin() + 2, scriptPubKey.begin() + 34, hashRet.begin());
        return true;
    }
    // P2AH-held asset: the full 32-byte commitment is the trailing program slot
    if (scriptPubKey.IsP2AHHeldAssetScript() && scriptPubKey.size() >= 26 + 32) {
        std::copy(scriptPubKey.end() - 32, scriptPubKey.end(), hashRet.begin());
        return true;
    }
    return false;
}

bool IsAssetAuthAuthorizerCoin(const Coin& coin)
{
    // In a transaction that spends P2AH, ML-DSA signatures inside a v3 PQ
    // script must commit to the whole transaction (SIGHASH_ALL), so an owner
    // token's authorization cannot be lifted into a different transaction.
    // v2 signatures are always SIGHASH_ALL.
    if (coin.IsSpent())
        return false;
    int witnessVersion = -1;
    std::vector<unsigned char> witnessProgram;
    return coin.out.scriptPubKey.IsWitnessProgram(witnessVersion, witnessProgram) &&
           witnessVersion == 3 && witnessProgram.size() == 32;
}

bool MarkPQAnchorsNeedingSighashAll(const CTransaction& tx, const CCoinsViewCache& inputs, std::vector<uint8_t>& vMarked)
{
    vMarked.resize(tx.vin.size(), 0);
    if (tx.IsCoinBase())
        return false;
    std::set<uint256> setScriptHolders;
    for (const CTxIn& input : tx.vin) {
        const Coin& coin = inputs.AccessCoin(input.prevout);
        uint256 program;
        int nVersion = 0;
        if (!coin.IsSpent() && coin.IsAsset() &&
            GetPQAssetProgramVersion(coin.out.scriptPubKey, program, nVersion) && nVersion == 3)
            setScriptHolders.insert(program);
    }
    if (setScriptHolders.empty())
        return false;
    bool fMarked = false;
    for (size_t i = 0; i < tx.vin.size(); i++) {
        const Coin& coin = inputs.AccessCoin(tx.vin[i].prevout);
        int nVersion = -1;
        std::vector<unsigned char> witnessProgram;
        if (coin.IsSpent() || !coin.out.scriptPubKey.IsWitnessProgram(nVersion, witnessProgram) ||
            nVersion != 3 || witnessProgram.size() != 32)
            continue;
        if (setScriptHolders.count(uint256(witnessProgram))) {
            vMarked[i] = 1;
            fMarked = true;
        }
    }
    return fMarked;
}

/** Before P2AH and the PQ asset rules are both active these shapes have no special
 *  meaning, and restrictions keep using the 20-byte holder. Changing that earlier
 *  would split from nodes that don't know these rules. */
static bool AreP2AHHeldRestrictionsActive(const TxAssetDeploymentContext* pAssetContext)
{
    if (pAssetContext)
        return pAssetContext->fAssetAuthDeployed && pAssetContext->pqAssetActivationHeight >= 0;
    LOCK(cs_main);
    return AreAssetAuthDeployed() &&
           GetPQAssetActivationHeightForPrev(chainActive.Tip(), GetParams().GetConsensus()) >= 0;
}

CTxDestination AssetRestrictionDestination(const CScript& assetScript, const CTxDestination& holder, const TxAssetDeploymentContext* pAssetContext)
{
    uint256 program;
    int nVersion = 0;
    if (GetPQAssetProgramVersion(assetScript, program, nVersion) && nVersion == 4 &&
        AreP2AHHeldRestrictionsActive(pAssetContext))
        return CAssetAuthID(program);
    return holder;
}

std::string AssetRestrictionAddress(const CScript& assetScript, const std::string& holderAddress, const TxAssetDeploymentContext* pAssetContext)
{
    uint256 program;
    int nVersion = 0;
    if (GetPQAssetProgramVersion(assetScript, program, nVersion) && nVersion == 4 &&
        AreP2AHHeldRestrictionsActive(pAssetContext))
        return EncodeDestination(CAssetAuthID(program));
    return holderAddress;
}

std::string AssetRestrictionAddressInTx(const CTransaction& tx, const std::string& holderAddress, const TxAssetDeploymentContext* pAssetContext)
{
    if (!AreP2AHHeldRestrictionsActive(pAssetContext))
        return holderAddress;
    for (const CTxOut& out : tx.vout) {
        uint256 program;
        int nVersion = 0;
        if (GetPQAssetProgramVersion(out.scriptPubKey, program, nVersion) && nVersion == 4 &&
            EncodeDestination(CKeyID(Hash160(program.begin(), program.end()))) == holderAddress)
            return EncodeDestination(CAssetAuthID(program));
    }
    return holderAddress;
}

bool AssetAuthSpendNeedsOwnerRules(const CTransaction& tx, const CCoinsViewCache& inputs, bool fAssetAuthDeployed)
{
    if (!fAssetAuthDeployed || tx.IsCoinBase())
        return false;
    for (size_t i = 0; i < tx.vin.size(); i++) {
        const Coin& coin = inputs.AccessCoin(tx.vin[i].prevout);
        if (coin.IsSpent())
            continue;
        if (coin.out.scriptPubKey.IsPayToAssetAuthHash() || coin.out.scriptPubKey.IsP2AHHeldAssetScript())
            return true;
    }
    return false;
}

bool CheckTxAssetAuthInputs(const CTransaction& tx, const CCoinsViewCache& inputs, std::string& strError, std::vector<CAssetAuthInputInfo>* vInfoRet,
                            int pqAssetActivationHeight)
{
    strError = "";

    // Pass 1: classify the inputs.
    // - P2AH inputs reveal a preimage: native witness-v4 coins carry it as the
    //   only witness item; P2AH-held asset coins carry it as the only scriptSig
    //   push. It must be canonical and hash (SHA256) to the committed value.
    // - Authorization roots are owner tokens held in protected PQ form at a PQ
    //   key (OP_1 OP_1) or a PQ script (OP_1 OP_3), created under the active
    //   rules. CheckTxPQAssets makes each of them move only with its matching
    //   witness-v2 or v3 anchor, so the authorization is post-quantum.
    //   Classical (ECDSA) owner tokens are not roots.
    // - Owner tokens held by a P2AH become authorizers only once that P2AH
    //   input is itself authorized (chaining).
    struct PendingInput {
        size_t nIndex;
        CAssetAuthPreimage preimage;
        std::string strOwnerAssetHeld; // owner asset held at this P2AH input, if any
        bool fAuthorized;
    };

    std::vector<PendingInput> vPending;
    std::set<std::string> setValidAuthorizers;

    for (size_t i = 0; i < tx.vin.size(); i++) {
        const COutPoint& prevout = tx.vin[i].prevout;
        const Coin& coin = inputs.AccessCoin(prevout);
        if (coin.IsSpent()) {
            strError = "bad-txns-assetauth-inputs-missing-or-spent";
            return false;
        }

        std::string strAssetHeld = "";
        if (coin.IsAsset()) {
            std::string strName;
            CAmount nAmount;
            if (GetAssetInfoFromScript(coin.out.scriptPubKey, strName, nAmount)) {
                if (IsAssetNameAnOwner(strName))
                    strAssetHeld = strName;
            }
        }

        const CScript& script = coin.out.scriptPubKey;
        const bool fNativeP2AH = script.IsPayToAssetAuthHash();
        const bool fHeldByP2AH = script.IsP2AHHeldAssetScript();

        if (fNativeP2AH || fHeldByP2AH) {
            PendingInput pending;
            pending.nIndex = i;
            pending.fAuthorized = false;
            pending.strOwnerAssetHeld = strAssetHeld;

            std::string strDecodeError;
            if (fNativeP2AH) {
                if (tx.vin[i].scriptWitness.stack.size() != 1 || !tx.vin[i].scriptSig.empty() ||
                    !AssetAuthPreimageStrictFromRaw(tx.vin[i].scriptWitness.stack[0], pending.preimage, strDecodeError)) {
                    strError = "bad-txns-assetauth-bad-preimage";
                    return false;
                }
            } else {
                if (!tx.vin[i].scriptWitness.IsNull() ||
                    !AssetAuthPreimageFromScriptSig(tx.vin[i].scriptSig, pending.preimage)) {
                    strError = "bad-txns-assetauth-bad-preimage";
                    return false;
                }
            }

            std::string strPreimageError;
            if (!pending.preimage.IsValid(strPreimageError)) {
                strError = "bad-txns-assetauth-bad-preimage";
                return false;
            }

            uint256 hashCommitted;
            if (!AssetAuthHashFromScript(script, hashCommitted)) {
                strError = "bad-txns-assetauth-bad-script";
                return false;
            }
            if (pending.preimage.GetHash() != hashCommitted) {
                strError = "bad-txns-assetauth-hash-mismatch";
                return false;
            }

            vPending.push_back(pending);
        } else if (!strAssetHeld.empty()) {
            uint256 program;
            int nVersion = 0;
            const bool fPQRoot = pqAssetActivationHeight >= 0 &&
                coin.nHeight >= static_cast<uint32_t>(pqAssetActivationHeight) &&
                GetPQAssetProgramVersion(script, program, nVersion) &&
                (nVersion == 2 || nVersion == 3);
            if (fPQRoot)
                setValidAuthorizers.insert(strAssetHeld);
        }
    }

    if (vPending.empty()) {
        return true;
    }

    // Pass 2: worklist fixpoint. An owner asset held by a P2AH only becomes a
    // valid authorizer once that P2AH input is itself authorized. Cycles have
    // no post-quantum root and never make progress.
    std::unordered_map<std::string, std::vector<size_t>> byName;
    byName.reserve(vPending.size() * 2);
    std::vector<uint8_t> vFound(vPending.size(), 0);
    std::deque<size_t> ready;
    for (size_t i = 0; i < vPending.size(); i++) {
        for (const auto& name : vPending[i].preimage.vOwnerAssetNames) {
            byName[name].push_back(i);
            if (setValidAuthorizers.count(name))
                vFound[i]++;
        }
        if (vFound[i] >= vPending[i].preimage.nRequired)
            ready.push_back(i);
    }

    size_t nAuthorized = 0;
    while (!ready.empty()) {
        const size_t i = ready.front();
        ready.pop_front();
        if (vPending[i].fAuthorized)
            continue;
        vPending[i].fAuthorized = true;
        nAuthorized++;
        if (!vPending[i].strOwnerAssetHeld.empty() && setValidAuthorizers.insert(vPending[i].strOwnerAssetHeld).second) {
            const auto it = byName.find(vPending[i].strOwnerAssetHeld);
            if (it != byName.end()) {
                for (const size_t j : it->second) {
                    if (vPending[j].fAuthorized)
                        continue;
                    vFound[j]++;
                    if (vFound[j] >= vPending[j].preimage.nRequired)
                        ready.push_back(j);
                }
            }
        }
    }

    if (vInfoRet) {
        for (const auto& pending : vPending) {
            CAssetAuthInputInfo info;
            info.nIndex = pending.nIndex;
            info.preimage = pending.preimage;
            info.fAuthorized = pending.fAuthorized;
            for (const auto& name : pending.preimage.vOwnerAssetNames) {
                if (setValidAuthorizers.count(name))
                    info.vAuthorizingAssets.push_back(name);
            }
            vInfoRet->push_back(info);
        }
    }

    if (nAuthorized < vPending.size()) {
        strError = "bad-txns-assetauth-insufficient-owner-movement";
        return false;
    }

    return true;
}

CReissueAsset::CReissueAsset(const std::string &strAssetName, const CAmount &nAmount, const int &nUnits, const int &nReissuable,
                             const std::string &strIPFSHash)
{
    SetNull();
    this->strName = strAssetName;
    this->strIPFSHash = strIPFSHash;
    this->nReissuable = int8_t(nReissuable);
    this->nAmount = nAmount;
    this->nUnits = nUnits;
}

void CReissueAsset::ConstructTransaction(CScript& script) const
{
    CDataStream ssReissue(SER_NETWORK, PROTOCOL_VERSION);
    ssReissue << *this;

    std::vector<unsigned char> vchMessage;
    vchMessage.push_back(RVN_R); // r
    vchMessage.push_back(RVN_V); // v
    vchMessage.push_back(RVN_N); // n
    vchMessage.push_back(RVN_R); // r

    vchMessage.insert(vchMessage.end(), ssReissue.begin(), ssReissue.end());
    script << OP_RVN_ASSET << ToByteVector(vchMessage) << OP_DROP;
}

bool CReissueAsset::IsNull() const
{
    return strName == "" || nAmount < 0;
}

bool CAssetsCache::AddTransferAsset(const CAssetTransfer& transferAsset, const std::string& address, const COutPoint& out, const CTxOut& txOut)
{
    AddToAssetBalance(transferAsset.strName, address, transferAsset.nAmount);

    // Add to cache so we can save to database
    CAssetCacheNewTransfer newTransfer(transferAsset, address, out);

    if (setNewTransferAssetsToRemove.count(newTransfer))
        setNewTransferAssetsToRemove.erase(newTransfer);

    setNewTransferAssetsToAdd.insert(newTransfer);

    return true;
}

void CAssetsCache::AddToAssetBalance(const std::string& strName, const std::string& address, const CAmount& nAmount)
{
    if (fAssetIndex) {
        auto pair = std::make_pair(strName, address);
        // Add to map address -> amount map

        // Get the best amount
        if (!GetBestAssetAddressAmount(*this, strName, address))
            mapAssetsAddressAmount.insert(make_pair(pair, 0));

        // Add the new amount to the balance
        if (IsAssetNameAnOwner(strName))
            mapAssetsAddressAmount.at(pair) = OWNER_ASSET_AMOUNT;
        else if (nAmount > 0 && nAmount <= MAX_MONEY) {
            // A single credit is bounded by MAX_MONEY. The stored balance may
            // be larger, so only reject an addition that would overflow int64.
            CAmount& balance = mapAssetsAddressAmount.at(pair);
            if (balance >= 0 && balance <= std::numeric_limits<CAmount>::max() - nAmount)
                balance += nAmount;
        }
    }
}

bool CAssetsCache::TrySpendCoin(const COutPoint& out, const CTxOut& txOut, const TxAssetDeploymentContext* pAssetContext)
{
    // Placeholder strings that will get set if you successfully get the transfer or asset from the script
    std::string address = "";
    std::string assetName = "";
    CAmount nAmount = -1;

    // Get the asset tx data
    int nType = -1;
    bool fIsOwner = false;
    if (txOut.scriptPubKey.IsAssetScript(nType, fIsOwner)) {

        // Get the New Asset or Transfer Asset from the scriptPubKey
        if (nType == TX_NEW_ASSET && !fIsOwner) {
            CNewAsset asset;
            if (AssetFromScript(txOut.scriptPubKey, asset, address)) {
                assetName = asset.strName;
                nAmount = asset.nAmount;
            }
        } else if (nType == TX_TRANSFER_ASSET) {
            CAssetTransfer transfer;
            if (TransferAssetFromScript(txOut.scriptPubKey, transfer, address, pAssetContext ? pAssetContext->fTransferScriptsSizeDeployed : AreTransferScriptsSizeDeployed())) {
                assetName = transfer.strName;
                nAmount = transfer.nAmount;
            }
        } else if (nType == TX_NEW_ASSET && fIsOwner) {
            if (!OwnerAssetFromScript(txOut.scriptPubKey, assetName, address))
                return error("%s : ERROR Failed to get owner asset from the OutPoint: %s", __func__,
                             out.ToString());
            nAmount = OWNER_ASSET_AMOUNT;
        } else if (nType == TX_REISSUE_ASSET) {
            CReissueAsset reissue;
            if (ReissueAssetFromScript(txOut.scriptPubKey, reissue, address)) {
                assetName = reissue.strName;
                nAmount = reissue.nAmount;
            }
        } else if (nType == TX_ISSUE_MINEABLE || nType == TX_REISSUE_MINEABLE) {
            // Mineable schedule data outputs carry no asset balance. Without
            // this, spending one or disconnecting the block that created it
            // failed, so a node could not reorg past a mineable issuance.
            return true;
        }
    } else {
        // If it isn't an asset tx return true, we only fail if an error occurs
        return true;
    }

    // If we got the address and the assetName, proceed to remove it from the database, and in memory objects
    if (address != "" && assetName != "") {
        if (fAssetIndex && nAmount > 0) {
            CAssetCacheSpendAsset spend(assetName, address, nAmount);
            if (GetBestAssetAddressAmount(*this, assetName, address)) {
                auto pair = make_pair(assetName, address);
                if (mapAssetsAddressAmount.count(pair))
                    mapAssetsAddressAmount.at(pair) -= nAmount;

                if (mapAssetsAddressAmount.at(pair) < 0)
                    mapAssetsAddressAmount.at(pair) = 0;

                // Update the cache so we can save to database
                vSpentAssets.push_back(spend);
            }
        }
    } else {
        return error("%s : ERROR Failed to get asset from the OutPoint: %s", __func__, out.ToString());
    }

    return true;
}

bool CAssetsCache::ContainsAsset(const CNewAsset& asset)
{
    return CheckIfAssetExists(asset.strName);
}

bool CAssetsCache::ContainsAsset(const std::string& assetName)
{
    return CheckIfAssetExists(assetName);
}

bool CAssetsCache::UndoAssetCoin(const Coin& coin, const COutPoint& out, const TxAssetDeploymentContext* pAssetContext)
{
    std::string strAddress = "";
    std::string assetName = "";
    CAmount nAmount = 0;

    // Get the asset tx from the script
    int nType = -1;
    bool fIsOwner = false;
    if(coin.out.scriptPubKey.IsAssetScript(nType, fIsOwner)) {

        if (nType == TX_NEW_ASSET && !fIsOwner) {
            CNewAsset asset;
            if (!AssetFromScript(coin.out.scriptPubKey, asset, strAddress)) {
                return error("%s : Failed to get asset from script while trying to undo asset spend. OutPoint : %s",
                             __func__,
                             out.ToString());
            }
            assetName = asset.strName;

            nAmount = asset.nAmount;
        } else if (nType == TX_TRANSFER_ASSET) {
            CAssetTransfer transfer;
            if (!TransferAssetFromScript(coin.out.scriptPubKey, transfer, strAddress, pAssetContext ? pAssetContext->fTransferScriptsSizeDeployed : AreTransferScriptsSizeDeployed()))
                return error(
                        "%s : Failed to get transfer asset from script while trying to undo asset spend. OutPoint : %s",
                        __func__,
                        out.ToString());

            assetName = transfer.strName;
            nAmount = transfer.nAmount;
        } else if (nType == TX_NEW_ASSET && fIsOwner) {
            std::string ownerName;
            if (!OwnerAssetFromScript(coin.out.scriptPubKey, ownerName, strAddress))
                return error(
                        "%s : Failed to get owner asset from script while trying to undo asset spend. OutPoint : %s",
                        __func__, out.ToString());
            assetName = ownerName;
            nAmount = OWNER_ASSET_AMOUNT;
        } else if (nType == TX_REISSUE_ASSET) {
            CReissueAsset reissue;
            if (!ReissueAssetFromScript(coin.out.scriptPubKey, reissue, strAddress))
                return error(
                        "%s : Failed to get reissue asset from script while trying to undo asset spend. OutPoint : %s",
                        __func__, out.ToString());
            assetName = reissue.strName;
            nAmount = reissue.nAmount;
        } else if (nType == TX_ISSUE_MINEABLE || nType == TX_REISSUE_MINEABLE) {
            // Mineable schedule data outputs carry no asset balance.
            return true;
        }
    }

    if (assetName == "" || strAddress == "" || nAmount == 0)
        return error("%s : AssetName, Address or nAmount is invalid., Asset Name: %s, Address: %s, Amount: %d", __func__, assetName, strAddress, nAmount);

    if (!AddBackSpentAsset(coin, assetName, strAddress, nAmount, out))
        return error("%s : Failed to add back the spent asset. OutPoint : %s", __func__, out.ToString());

    return true;
}

//! Changes Memory Only
bool CAssetsCache::AddBackSpentAsset(const Coin& coin, const std::string& assetName, const std::string& address, const CAmount& nAmount, const COutPoint& out)
{
    if (fAssetIndex) {
        // Update the assets address balance
        auto pair = std::make_pair(assetName, address);

        // Get the map address amount from database if the map doesn't have it already
        if (!GetBestAssetAddressAmount(*this, assetName, address))
            mapAssetsAddressAmount.insert(std::make_pair(pair, 0));

        mapAssetsAddressAmount.at(pair) += nAmount;
    }

    // Add the undoAmount to the vector so we know what changes are dirty and what needs to be saved to database
    CAssetCacheUndoAssetAmount undoAmount(assetName, address, nAmount);
    vUndoAssetAmount.push_back(undoAmount);

    return true;
}

//! Changes Memory Only
bool CAssetsCache::UndoTransfer(const CAssetTransfer& transfer, const std::string& address, const COutPoint& outToRemove)
{
    // FINDING-210: a coinbase claim outside the consensus range must not make
    // disconnect fail. Leave the balance unchanged and let the block undo finish.
    if (transfer.nAmount <= 0 || transfer.nAmount > MAX_MONEY) {
        LogPrintf("%s: out-of-range asset undo %lld for %s; balance left unchanged\n",
                  __func__, (long long)transfer.nAmount, transfer.strName);
        return true;
    }
    if (fAssetIndex) {
        // Make sure we are in a valid state to undo the transfer of the asset
        if (!GetBestAssetAddressAmount(*this, transfer.strName, address))
            return error("%s : Failed to get the assets address balance from the database. Asset : %s Address : %s",
                         __func__, transfer.strName, address);

        auto pair = std::make_pair(transfer.strName, address);
        if (!mapAssetsAddressAmount.count(pair))
            return error(
                    "%s : Tried undoing a transfer and the map of address amount didn't have the asset address pair. Asset : %s Address : %s",
                    __func__, transfer.strName, address);

        if (mapAssetsAddressAmount.at(pair) < transfer.nAmount)
            return error(
                    "%s : Tried undoing a transfer and the map of address amount had less than the amount we are trying to undo. Asset : %s Address : %s",
                    __func__, transfer.strName, address);

        // Change the in memory balance of the asset at the address
        mapAssetsAddressAmount[pair] -= transfer.nAmount;
    }

    return true;
}

//! Changes Memory Only
bool CAssetsCache::RemoveNewAsset(const CNewAsset& asset, const std::string address)
{
    if (!CheckIfAssetExists(asset.strName))
        return error("%s : Tried removing an asset that didn't exist. Asset Name : %s", __func__, asset.strName);

    CAssetCacheNewAsset newAsset(asset, address, 0 , uint256());

    if (setNewAssetsToAdd.count(newAsset))
        setNewAssetsToAdd.erase(newAsset);

    setNewAssetsToRemove.insert(newAsset);

    if (fAssetIndex)
        mapAssetsAddressAmount[std::make_pair(asset.strName, address)] = 0;

    return true;
}

//! Changes Memory Only
bool CAssetsCache::AddNewAsset(const CNewAsset& asset, const std::string address, const int& nHeight, const uint256& blockHash)
{
    if(CheckIfAssetExists(asset.strName))
        return error("%s: Tried adding new asset, but it already existed in the set of assets: %s", __func__, asset.strName);

    CAssetCacheNewAsset newAsset(asset, address, nHeight, blockHash);

    if (setNewAssetsToRemove.count(newAsset))
        setNewAssetsToRemove.erase(newAsset);

    setNewAssetsToAdd.insert(newAsset);

    if (fAssetIndex) {
        // Insert the asset into the assests address amount map
        mapAssetsAddressAmount[std::make_pair(asset.strName, address)] = asset.nAmount;
    }

    return true;
}

//! Changes Memory Only
bool CAssetsCache::AddReissueAsset(const CReissueAsset& reissue, const std::string address, const COutPoint& out)
{
    auto pair = std::make_pair(reissue.strName, address);

    CNewAsset asset;
    int assetHeight = 0;
    uint256 assetBlockHash;
    if (!GetAssetMetaDataIfExists(reissue.strName, asset, assetHeight, assetBlockHash))
        return error("%s: Failed to get the original asset that is getting reissued. Asset Name : %s",
                     __func__, reissue.strName);

    // Insert the reissue information into the reissue map
    if (!mapReissuedAssetData.count(reissue.strName)) {
        asset.nAmount += reissue.nAmount;
        asset.nReissuable = reissue.nReissuable;
        if (reissue.nUnits != -1)
            asset.units = reissue.nUnits;

        if (reissue.strIPFSHash != "") {
            asset.nHasIPFS = 1;
            asset.strIPFSHash = reissue.strIPFSHash;
        }
        mapReissuedAssetData.insert(make_pair(reissue.strName, asset));
    } else {
        mapReissuedAssetData.at(reissue.strName).nAmount += reissue.nAmount;
        mapReissuedAssetData.at(reissue.strName).nReissuable = reissue.nReissuable;
        if (reissue.nUnits != -1) {
            mapReissuedAssetData.at(reissue.strName).units = reissue.nUnits;
        }
        if (reissue.strIPFSHash != "") {
            mapReissuedAssetData.at(reissue.strName).nHasIPFS = 1;
            mapReissuedAssetData.at(reissue.strName).strIPFSHash = reissue.strIPFSHash;
        }
    }

    CAssetCacheReissueAsset reissueAsset(reissue, address, out, assetHeight, assetBlockHash);

    if (setNewReissueToRemove.count(reissueAsset))
        setNewReissueToRemove.erase(reissueAsset);

    setNewReissueToAdd.insert(reissueAsset);

    if (fAssetIndex) {
        // Add the reissued amount to the address amount map
        if (!GetBestAssetAddressAmount(*this, reissue.strName, address))
            mapAssetsAddressAmount.insert(make_pair(pair, 0));

        // Add the reissued amount to the amount in the map
        mapAssetsAddressAmount[pair] += reissue.nAmount;
    }

    return true;

}

//! Changes Memory Only
bool CAssetsCache::RemoveReissueAsset(const CReissueAsset& reissue, const std::string address, const COutPoint& out, const std::vector<std::pair<std::string, CBlockAssetUndo> >& vUndoIPFS)
{
    auto pair = std::make_pair(reissue.strName, address);

    CNewAsset assetData;
    int height;
    uint256 blockHash;
    if (!GetAssetMetaDataIfExists(reissue.strName, assetData, height, blockHash))
        return error("%s: Tried undoing reissue of an asset, but that asset didn't exist: %s", __func__, reissue.strName);

    // Change the asset data by undoing what was reissued
    assetData.nAmount -= reissue.nAmount;
    assetData.nReissuable = 1;

    bool fVerifierStringChanged = false;
    std::string verifierString = "";
    // Find the ipfs hash in the undoblock data and restore the ipfs hash to its previous hash
    for (auto undoItem : vUndoIPFS) {
        if (undoItem.first == reissue.strName) {
            if (undoItem.second.fChangedIPFS)
                assetData.strIPFSHash = undoItem.second.strIPFS;
            if(undoItem.second.fChangedUnits)
                assetData.units = undoItem.second.nUnits;
            if (assetData.strIPFSHash == "")
                assetData.nHasIPFS = 0;
            if (undoItem.second.fChangedVerifierString) {
                fVerifierStringChanged = true;
                verifierString = undoItem.second.verifierString;

            }
            break;
        }
    }

    mapReissuedAssetData[assetData.strName] = assetData;

    CAssetCacheReissueAsset reissueAsset(reissue, address, out, height, blockHash);

    if (setNewReissueToAdd.count(reissueAsset))
        setNewReissueToAdd.erase(reissueAsset);

    setNewReissueToRemove.insert(reissueAsset);

    // If the verifier string was changed by this reissue, undo the change
    if (fVerifierStringChanged) {
        RemoveRestrictedVerifier(assetData.strName, verifierString, true);
    }

    if (fAssetIndex) {
        // Get the best amount form the database or dirty cache
        if (!GetBestAssetAddressAmount(*this, reissue.strName, address)) {
            if (reissueAsset.reissue.nAmount != 0)
                return error("%s : Trying to undo reissue of an asset but the assets amount isn't in the database",
                         __func__);
        }
        mapAssetsAddressAmount[pair] -= reissue.nAmount;

        if (mapAssetsAddressAmount[pair] < 0)
            return error("%s : Tried undoing reissue of an asset, but the assets amount went negative: %s", __func__,
                         reissue.strName);
    }

    return true;
}

//! Changes Memory Only
bool CAssetsCache::AddOwnerAsset(const std::string& assetsName, const std::string address)
{
    // Update the cache
    CAssetCacheNewOwner newOwner(assetsName, address);

    if (setNewOwnerAssetsToRemove.count(newOwner))
        setNewOwnerAssetsToRemove.erase(newOwner);

    setNewOwnerAssetsToAdd.insert(newOwner);

    if (fAssetIndex) {
        // Insert the asset into the assests address amount map
        mapAssetsAddressAmount[std::make_pair(assetsName, address)] = OWNER_ASSET_AMOUNT;
    }

    return true;
}

//! Changes Memory Only
bool CAssetsCache::RemoveOwnerAsset(const std::string& assetsName, const std::string address)
{
    // Update the cache
    CAssetCacheNewOwner newOwner(assetsName, address);
    if (setNewOwnerAssetsToAdd.count(newOwner))
        setNewOwnerAssetsToAdd.erase(newOwner);

    setNewOwnerAssetsToRemove.insert(newOwner);

    if (fAssetIndex) {
        auto pair = std::make_pair(assetsName, address);
        mapAssetsAddressAmount[pair] = 0;
    }

    return true;
}

//! Changes Memory Only
bool CAssetsCache::RemoveTransfer(const CAssetTransfer &transfer, const std::string &address, const COutPoint &out)
{
    if (!UndoTransfer(transfer, address, out))
        return error("%s : Failed to undo the transfer", __func__);

    CAssetCacheNewTransfer newTransfer(transfer, address, out);
    if (setNewTransferAssetsToAdd.count(newTransfer))
        setNewTransferAssetsToAdd.erase(newTransfer);

    setNewTransferAssetsToRemove.insert(newTransfer);

    return true;
}

//! Changes Memory Only, this only called when adding a block to the chain
bool CAssetsCache::AddQualifierAddress(const std::string& assetName, const std::string& address, const QualifierType type)
{
    CAssetCacheQualifierAddress newQualifier(assetName, address, type);

    // We are adding a qualifier that was in a transaction, so, if the set of qualifiers
    // that contains qualifiers to undo contains the same qualfier assetName, and address, erase it
    if (setNewQualifierAddressToRemove.count(newQualifier)) {
        setNewQualifierAddressToRemove.erase(newQualifier);
    }

    // If the set of qualifiers from transactions contains our qualifier already, we need to overwrite it
    if (setNewQualifierAddressToAdd.count(newQualifier)) {
        setNewQualifierAddressToAdd.erase(newQualifier);
    }

    if (IsAssetNameASubQualifier(assetName)) {
        if (type == QualifierType::ADD_QUALIFIER) {
            mapRootQualifierAddressesAdd[CAssetCacheRootQualifierChecker(GetParentName(assetName), address)].insert(assetName);
            mapRootQualifierAddressesRemove[CAssetCacheRootQualifierChecker(GetParentName(assetName), address)].erase(assetName);
        } else {
            mapRootQualifierAddressesRemove[CAssetCacheRootQualifierChecker(GetParentName(assetName), address)].insert(assetName);
            mapRootQualifierAddressesAdd[CAssetCacheRootQualifierChecker(GetParentName(assetName), address)].erase(assetName);
        }
    }

    setNewQualifierAddressToAdd.insert(newQualifier);

    return true;
}

//! Changes Memory Only, this is only called when undoing a block from the chain
bool CAssetsCache::RemoveQualifierAddress(const std::string& assetName, const std::string& address, const QualifierType type)
{
    CAssetCacheQualifierAddress newQualifier(assetName, address, type);

    // We are adding a qualifier that was in a transaction, so, if the set of qualifiers
    // that contains qualifiers to undo contains the same qualfier assetName, and address, erase it
    if (setNewQualifierAddressToAdd.count(newQualifier)) {
        setNewQualifierAddressToAdd.erase(newQualifier);
    }

    // If the set of qualifiers from transactions contains our qualifier already, we need to overwrite it
    if (setNewQualifierAddressToRemove.count(newQualifier)) {
        setNewQualifierAddressToRemove.erase(newQualifier);
    }

    if (IsAssetNameASubQualifier(assetName)) {
        if (type == QualifierType::ADD_QUALIFIER) {
            // When undoing a add, we want to remove it
            mapRootQualifierAddressesRemove[CAssetCacheRootQualifierChecker(GetParentName(assetName), address)].insert(assetName);
            mapRootQualifierAddressesAdd[CAssetCacheRootQualifierChecker(GetParentName(assetName), address)].erase(assetName);
        } else {
            // When undoing a remove, we want to add it
            mapRootQualifierAddressesAdd[CAssetCacheRootQualifierChecker(GetParentName(assetName), address)].insert(assetName);
            mapRootQualifierAddressesRemove[CAssetCacheRootQualifierChecker(GetParentName(assetName), address)].erase(assetName);
        }
    }

    setNewQualifierAddressToRemove.insert(newQualifier);

    return true;
}


//! Changes Memory Only, this only called when adding a block to the chain
bool CAssetsCache::AddRestrictedAddress(const std::string& assetName, const std::string& address, const RestrictedType type)
{
    CAssetCacheRestrictedAddress newRestricted(assetName, address, type);

    // We are adding a restricted address that was in a transaction, so, if the set of restricted addresses
    // to undo contains our restricted address. Erase it
    if (setNewRestrictedAddressToRemove.count(newRestricted)) {
        setNewRestrictedAddressToRemove.erase(newRestricted);
    }

    // If the set of restricted addresses from transactions contains our restricted asset address already, we need to overwrite it
    if (setNewRestrictedAddressToAdd.count(newRestricted)) {
        setNewRestrictedAddressToAdd.erase(newRestricted);
    }

    setNewRestrictedAddressToAdd.insert(newRestricted);

    return true;
}

//! Changes Memory Only, this is only called when undoing a block from the chain
bool CAssetsCache::RemoveRestrictedAddress(const std::string& assetName, const std::string& address, const RestrictedType type)
{
    CAssetCacheRestrictedAddress newRestricted(assetName, address, type);

    // We are undoing a restricted address transaction, so if the set that contains restricted address from new block
    // contains this restricted address, erase it.
    if (setNewRestrictedAddressToAdd.count(newRestricted)) {
        setNewRestrictedAddressToAdd.erase(newRestricted);
    }

    // If the set of restricted address to undo contains our restricted address already, we need to overwrite it
    if (setNewRestrictedAddressToRemove.count(newRestricted)) {
        setNewRestrictedAddressToRemove.erase(newRestricted);
    }

    setNewRestrictedAddressToRemove.insert(newRestricted);

    return true;
}

//! Changes Memory Only, this only called when adding a block to the chain
bool CAssetsCache::AddGlobalRestricted(const std::string& assetName, const RestrictedType type)
{
    CAssetCacheRestrictedGlobal newGlobalRestriction(assetName, type);

    // We are adding a global restriction transaction, so if the set the contains undo global restrictions,
    // contains this global restriction, erase it
    if (setNewRestrictedGlobalToRemove.count(newGlobalRestriction)) {
        setNewRestrictedGlobalToRemove.erase(newGlobalRestriction);
    }

    // If the set of global restrictions to add already contains our set, overwrite it
    if (setNewRestrictedGlobalToAdd.count(newGlobalRestriction)) {
        setNewRestrictedGlobalToAdd.erase(newGlobalRestriction);
    }

    setNewRestrictedGlobalToAdd.insert(newGlobalRestriction);

    return true;
}

//! Changes Memory Only, this is only called when undoing a block from the chain
bool CAssetsCache::RemoveGlobalRestricted(const std::string& assetName, const RestrictedType type)
{
    CAssetCacheRestrictedGlobal newGlobalRestriction(assetName, type);

    // We are undoing a global restriction transaction, so if the set the contains new global restrictions,
    // contains this global restriction, erase it
    if (setNewRestrictedGlobalToAdd.count(newGlobalRestriction)) {
        setNewRestrictedGlobalToAdd.erase(newGlobalRestriction);
    }

    // If the set of global restrictions to undo already contains our set, overwrite it
    if (setNewRestrictedGlobalToRemove.count(newGlobalRestriction)) {
        setNewRestrictedGlobalToRemove.erase(newGlobalRestriction);
    }

    setNewRestrictedGlobalToRemove.insert(newGlobalRestriction);

    return true;
}

//! Changes Memory Only
bool CAssetsCache::AddRestrictedVerifier(const std::string& assetName, const std::string& verifier)
{
    // Insert the reissue information into the reissue map
    CAssetCacheRestrictedVerifiers newVerifier(assetName, verifier);

    if (setNewRestrictedVerifierToRemove.count(newVerifier))
        setNewRestrictedVerifierToRemove.erase(newVerifier);

    // VerifyDB replays multiple historical blocks through one cache.
    // Unlike a normal block cache, an older value may still be present.
    if (fVerifyDBHistoricalReplay)
        setNewRestrictedVerifierToAdd.erase(newVerifier);

    setNewRestrictedVerifierToAdd.insert(newVerifier);

    return true;
}

//! Changes Memory Only
bool CAssetsCache::RemoveRestrictedVerifier(const std::string& assetName, const std::string& verifier, const bool fUndoingReissue)
{
    CAssetCacheRestrictedVerifiers newVerifier(assetName, verifier);
    newVerifier.fUndoingRessiue = fUndoingReissue;

    if (setNewRestrictedVerifierToAdd.count(newVerifier))
        setNewRestrictedVerifierToAdd.erase(newVerifier);

    if (fVerifyDBHistoricalReplay)
        setNewRestrictedVerifierToRemove.erase(newVerifier);

    setNewRestrictedVerifierToRemove.insert(newVerifier);

    return true;
}

bool CAssetsCache::DumpCacheToDatabase()
{
    try {
        bool dirty = false;
        std::string message;

        // Remove new assets from the database
        for (auto newAsset : setNewAssetsToRemove) {
            passetsCache->Erase(newAsset.asset.strName);
            if (!passetsdb->EraseAssetData(newAsset.asset.strName)) {
                dirty = true;
                message = "_Failed Erasing New Asset Data from database";
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }

            if (!prestricteddb->EraseVerifier(newAsset.asset.strName)) {
                dirty = true;
                message = "_Failed Erasing verifier of new asset removal data from database";
            }

            if (fAssetIndex) {
                if (!passetsdb->EraseAssetAddressQuantity(newAsset.asset.strName, newAsset.address)) {
                    dirty = true;
                    message = "_Failed Erasing Address Balance from database";
                }

                if (!passetsdb->EraseAddressAssetQuantity(newAsset.address, newAsset.asset.strName)) {
                    dirty = true;
                    message = "_Failed Erasing New Asset Address Balance from AddressAsset database";
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        // Add the new assets to the database
        for (auto newAsset : setNewAssetsToAdd) {
            passetsCache->Put(newAsset.asset.strName, CDatabasedAssetData(newAsset.asset, newAsset.blockHeight, newAsset.blockHash));
            if (!passetsdb->WriteAssetData(newAsset.asset, newAsset.blockHeight, newAsset.blockHash)) {
                dirty = true;
                message = "_Failed Writing New Asset Data to database";
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }

            if (fAssetIndex) {
                if (!passetsdb->WriteAssetAddressQuantity(newAsset.asset.strName, newAsset.address,
                                                          newAsset.asset.nAmount)) {
                    dirty = true;
                    message = "_Failed Writing Address Balance to database";
                }

                if (!passetsdb->WriteAddressAssetQuantity(newAsset.address, newAsset.asset.strName,
                                                          newAsset.asset.nAmount)) {
                    dirty = true;
                    message = "_Failed Writing Address Balance to database";
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        if (fAssetIndex) {
            // Remove the new owners from database
            for (auto ownerAsset : setNewOwnerAssetsToRemove) {
                if (!passetsdb->EraseAssetAddressQuantity(ownerAsset.assetName, ownerAsset.address)) {
                    dirty = true;
                    message = "_Failed Erasing Owner Address Balance from database";
                }

                if (!passetsdb->EraseAddressAssetQuantity(ownerAsset.address, ownerAsset.assetName)) {
                    dirty = true;
                    message = "_Failed Erasing New Owner Address Balance from AddressAsset database";
                }

                if (dirty) {
                    return error("%s : %s", __func__, message);
                }
            }

            // Add the new owners to database
            for (auto ownerAsset : setNewOwnerAssetsToAdd) {
                auto pair = std::make_pair(ownerAsset.assetName, ownerAsset.address);
                if (mapAssetsAddressAmount.count(pair) && mapAssetsAddressAmount.at(pair) > 0) {
                    if (!passetsdb->WriteAssetAddressQuantity(ownerAsset.assetName, ownerAsset.address,
                                                              mapAssetsAddressAmount.at(pair))) {
                        dirty = true;
                        message = "_Failed Writing Owner Address Balance to database";
                    }

                    if (!passetsdb->WriteAddressAssetQuantity(ownerAsset.address, ownerAsset.assetName,
                                                              mapAssetsAddressAmount.at(pair))) {
                        dirty = true;
                        message = "_Failed Writing Address Balance to database";
                    }

                    if (dirty) {
                        return error("%s : %s", __func__, message);
                    }
                }
            }

            // Undo the transfering by updating the balances in the database

            for (auto undoTransfer : setNewTransferAssetsToRemove) {
                auto pair = std::make_pair(undoTransfer.transfer.strName, undoTransfer.address);
                if (mapAssetsAddressAmount.count(pair)) {
                    if (mapAssetsAddressAmount.at(pair) == 0) {
                        if (!passetsdb->EraseAssetAddressQuantity(undoTransfer.transfer.strName,
                                                                  undoTransfer.address)) {
                            dirty = true;
                            message = "_Failed Erasing Address Quantity from database";
                        }

                        if (!passetsdb->EraseAddressAssetQuantity(undoTransfer.address,
                                                                  undoTransfer.transfer.strName)) {
                            dirty = true;
                            message = "_Failed Erasing UndoTransfer Address Balance from AddressAsset database";
                        }

                        if (dirty) {
                            return error("%s : %s", __func__, message);
                        }
                    } else {
                        if (!passetsdb->WriteAssetAddressQuantity(undoTransfer.transfer.strName,
                                                                  undoTransfer.address,
                                                                  mapAssetsAddressAmount.at(pair))) {
                            dirty = true;
                            message = "_Failed Writing updated Address Quantity to database when undoing transfers";
                        }

                        if (!passetsdb->WriteAddressAssetQuantity(undoTransfer.address,
                                                                  undoTransfer.transfer.strName,
                                                                  mapAssetsAddressAmount.at(pair))) {
                            dirty = true;
                            message = "_Failed Writing Address Balance to database";
                        }

                        if (dirty) {
                            return error("%s : %s", __func__, message);
                        }
                    }
                }
            }


            // Save the new transfers by updating the quantity in the database
            for (auto newTransfer : setNewTransferAssetsToAdd) {
                auto pair = std::make_pair(newTransfer.transfer.strName, newTransfer.address);
                // During init and reindex it disconnects and verifies blocks, can create a state where vNewTransfer will contain transfers that have already been spent. So if they aren't in the map, we can skip them.
                if (mapAssetsAddressAmount.count(pair)) {
                    if (!passetsdb->WriteAssetAddressQuantity(newTransfer.transfer.strName, newTransfer.address,
                                                              mapAssetsAddressAmount.at(pair))) {
                        dirty = true;
                        message = "_Failed Writing new address quantity to database";
                    }

                    if (!passetsdb->WriteAddressAssetQuantity(newTransfer.address, newTransfer.transfer.strName,
                                                              mapAssetsAddressAmount.at(pair))) {
                        dirty = true;
                        message = "_Failed Writing Address Balance to database";
                    }

                    if (dirty) {
                        return error("%s : %s", __func__, message);
                    }
                }
            }
        }

        for (auto newReissue : setNewReissueToAdd) {
            auto reissue_name = newReissue.reissue.strName;
            auto pair = make_pair(reissue_name, newReissue.address);
            if (mapReissuedAssetData.count(reissue_name)) {
                if(!passetsdb->WriteAssetData(mapReissuedAssetData.at(reissue_name), newReissue.blockHeight, newReissue.blockHash)) {
                    dirty = true;
                    message = "_Failed Writing reissue asset data to database";
                }

                if (dirty) {
                    return error("%s : %s", __func__, message);
                }

                passetsCache->Erase(reissue_name);

                if (fAssetIndex) {

                    if (mapAssetsAddressAmount.count(pair) && mapAssetsAddressAmount.at(pair) > 0) {
                        if (!passetsdb->WriteAssetAddressQuantity(pair.first, pair.second,
                                                                  mapAssetsAddressAmount.at(pair))) {
                            dirty = true;
                            message = "_Failed Writing reissue asset quantity to the address quantity database";
                        }

                        if (!passetsdb->WriteAddressAssetQuantity(pair.second, pair.first,
                                                                  mapAssetsAddressAmount.at(pair))) {
                            dirty = true;
                            message = "_Failed Writing Address Balance to database";
                        }

                        if (dirty) {
                            return error("%s, %s", __func__, message);
                        }
                    }
                }
            }
        }

        for (auto undoReissue : setNewReissueToRemove) {
            // In the case the the issue and reissue are both being removed
            // we can skip this call because the removal of the issue should remove all data pertaining the to asset
            // Fixes the issue where the reissue data will write over the removed asset meta data that was removed above
            CNewAsset asset(undoReissue.reissue.strName, 0);
            CAssetCacheNewAsset testNewAssetCache(asset, "", 0 , uint256());
            if (setNewAssetsToRemove.count(testNewAssetCache)) {
                continue;
            }

            auto reissue_name = undoReissue.reissue.strName;
            if (mapReissuedAssetData.count(reissue_name)) {
                if(!passetsdb->WriteAssetData(mapReissuedAssetData.at(reissue_name), undoReissue.blockHeight, undoReissue.blockHash)) {
                    dirty = true;
                    message = "_Failed Writing undo reissue asset data to database";
                }

                if (fAssetIndex) {
                    auto pair = make_pair(undoReissue.reissue.strName, undoReissue.address);
                    if (mapAssetsAddressAmount.count(pair)) {
                        if (mapAssetsAddressAmount.at(pair) == 0) {
                            if (!passetsdb->EraseAssetAddressQuantity(reissue_name, undoReissue.address)) {
                                dirty = true;
                                message = "_Failed Erasing Address Balance from database";
                            }

                            if (!passetsdb->EraseAddressAssetQuantity(undoReissue.address, reissue_name)) {
                                dirty = true;
                                message = "_Failed Erasing UndoReissue Balance from AddressAsset database";
                            }
                        } else {
                            if (!passetsdb->WriteAssetAddressQuantity(reissue_name, undoReissue.address,
                                                                      mapAssetsAddressAmount.at(pair))) {
                                dirty = true;
                                message = "_Failed Writing the undo of reissue of asset from database";
                            }

                            if (!passetsdb->WriteAddressAssetQuantity(undoReissue.address, reissue_name,
                                                                      mapAssetsAddressAmount.at(pair))) {
                                dirty = true;
                                message = "_Failed Writing Address Balance to database";
                            }
                        }
                    }
                }

                if (dirty) {
                    return error("%s : %s", __func__, message);
                }

                passetsCache->Erase(reissue_name);
            }
        }

        // Add new verifier strings for restricted assets
        for (auto newVerifier : setNewRestrictedVerifierToAdd) {
            auto assetName = newVerifier.assetName;
            if (!prestricteddb->WriteVerifier(assetName, newVerifier.verifier)) {
                dirty = true;
                message = "_Failed Writing restricted verifier to database";
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }

            passetsVerifierCache->Erase(assetName);
        }

        // Undo verifier string for restricted assets
        for (auto undoVerifiers : setNewRestrictedVerifierToRemove) {
            auto assetName = undoVerifiers.assetName;

            // If we are undoing a reissue, we need to save back the old verifier string to database
            if (undoVerifiers.fUndoingRessiue) {
                if (!prestricteddb->WriteVerifier(assetName, undoVerifiers.verifier)) {
                    dirty = true;
                    message = "_Failed Writing undo restricted verifer to database";
                }
            } else {
                if (!prestricteddb->EraseVerifier(assetName)) {
                    dirty = true;
                    message = "_Failed Writing undo restricted verifer to database";
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }

            passetsVerifierCache->Erase(assetName);
        }

        // Add the new qualifier commands to the database
        for (auto newQualifierAddress : setNewQualifierAddressToAdd) {
            if (newQualifierAddress.type == QualifierType::REMOVE_QUALIFIER) {
                passetsQualifierCache->Erase(newQualifierAddress.GetHash().GetHex());
                if (!prestricteddb->EraseAddressQualifier(newQualifierAddress.address, newQualifierAddress.assetName)) {
                    dirty = true;
                    message = "_Failed Erasing address qualifier from database";
                }
                if (fAssetIndex && !dirty) {
                    if (!prestricteddb->EraseQualifierAddress(newQualifierAddress.address,
                                                              newQualifierAddress.assetName)) {
                        dirty = true;
                        message = "_Failed Erasing qualifier address from database";
                    }
                }
            } else if (newQualifierAddress.type == QualifierType::ADD_QUALIFIER) {
                passetsQualifierCache->Put(newQualifierAddress.GetHash().GetHex(), 1);
                if (!prestricteddb->WriteAddressQualifier(newQualifierAddress.address, newQualifierAddress.assetName))
                {
                    dirty = true;
                    message = "_Failed Writing address qualifier to database";
                }
                if (fAssetIndex & !dirty) {
                    if (!prestricteddb->WriteQualifierAddress(newQualifierAddress.address, newQualifierAddress.assetName))
                    {
                        dirty = true;
                        message = "_Failed Writing qualifier address to database";
                    }
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        // Undo the qualifier commands
        for (auto undoQualifierAddress : setNewQualifierAddressToRemove) {
            if (undoQualifierAddress.type == QualifierType::REMOVE_QUALIFIER) { // If we are undoing a removal, we write the data to database
                passetsQualifierCache->Put(undoQualifierAddress.GetHash().GetHex(), 1);
                if (!prestricteddb->WriteAddressQualifier(undoQualifierAddress.address, undoQualifierAddress.assetName)) {
                    dirty = true;
                    message = "_Failed undoing a removal of a address qualifier  from database";
                }
                if (fAssetIndex & !dirty) {
                    if (!prestricteddb->WriteQualifierAddress(undoQualifierAddress.address, undoQualifierAddress.assetName))
                    {
                        dirty = true;
                        message = "_Failed undoing a removal of a qualifier address from database";
                    }
                }
            } else if (undoQualifierAddress.type == QualifierType::ADD_QUALIFIER) { // If we are undoing an addition, we remove the data from the database
                passetsQualifierCache->Erase(undoQualifierAddress.GetHash().GetHex());
                if (!prestricteddb->EraseAddressQualifier(undoQualifierAddress.address, undoQualifierAddress.assetName))
                {
                    dirty = true;
                    message = "_Failed undoing a addition of a address qualifier to database";
                }
                if (fAssetIndex && !dirty) {
                    if (!prestricteddb->EraseQualifierAddress(undoQualifierAddress.address,
                                                              undoQualifierAddress.assetName)) {
                        dirty = true;
                        message = "_Failed undoing a addition of a qualifier address from database";
                    }
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        // Add new restricted address commands
        for (auto newRestrictedAddress : setNewRestrictedAddressToAdd) {
            if (newRestrictedAddress.type == RestrictedType::UNFREEZE_ADDRESS) {
                passetsRestrictionCache->Erase(newRestrictedAddress.GetHash().GetHex());
                if (!prestricteddb->EraseRestrictedAddress(newRestrictedAddress.address, newRestrictedAddress.assetName)) {
                    dirty = true;
                    message = "_Failed Erasing restricted address from database";
                }
            } else if (newRestrictedAddress.type == RestrictedType::FREEZE_ADDRESS) {
                passetsRestrictionCache->Put(newRestrictedAddress.GetHash().GetHex(), 1);
                if (!prestricteddb->WriteRestrictedAddress(newRestrictedAddress.address, newRestrictedAddress.assetName))
                {
                    dirty = true;
                    message = "_Failed Writing restricted address to database";
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        // Undo the qualifier addresses from database
        for (auto undoRestrictedAddress : setNewRestrictedAddressToRemove) {
            if (undoRestrictedAddress.type == RestrictedType::UNFREEZE_ADDRESS) { // If we are undoing an unfreeze, we need to freeze the address
                passetsRestrictionCache->Put(undoRestrictedAddress.GetHash().GetHex(), 1);
                if (!prestricteddb->WriteRestrictedAddress(undoRestrictedAddress.address, undoRestrictedAddress.assetName)) {
                    dirty = true;
                    message = "_Failed undoing a removal of a restricted address from database";
                }
            } else if (undoRestrictedAddress.type == RestrictedType::FREEZE_ADDRESS) { // If we are undoing a freeze, we need to unfreeze the address
                passetsRestrictionCache->Erase(undoRestrictedAddress.GetHash().GetHex());
                if (!prestricteddb->EraseRestrictedAddress(undoRestrictedAddress.address, undoRestrictedAddress.assetName))
                {
                    dirty = true;
                    message = "_Failed undoing a addition of a restricted address to database";
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        // Add new global restriction commands
        for (auto newGlobalRestriction : setNewRestrictedGlobalToAdd) {
            if (newGlobalRestriction.type == RestrictedType::GLOBAL_UNFREEZE) {
                passetsGlobalRestrictionCache->Erase(newGlobalRestriction.assetName);
                if (!prestricteddb->EraseGlobalRestriction(newGlobalRestriction.assetName)) {
                    dirty = true;
                    message = "_Failed Erasing global restriction from database";
                }
            } else if (newGlobalRestriction.type == RestrictedType::GLOBAL_FREEZE) {
                passetsGlobalRestrictionCache->Put(newGlobalRestriction.assetName, 1);
                if (!prestricteddb->WriteGlobalRestriction(newGlobalRestriction.assetName))
                {
                    dirty = true;
                    message = "_Failed Writing global restriction to database";
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        // Undo the global restriction commands
        for (auto undoGlobalRestriction : setNewRestrictedGlobalToRemove) {
            if (undoGlobalRestriction.type == RestrictedType::GLOBAL_UNFREEZE) { // If we are undoing an global unfreeze, we need to write a global freeze
                passetsGlobalRestrictionCache->Put(undoGlobalRestriction.assetName, 1);
                if (!prestricteddb->WriteGlobalRestriction(undoGlobalRestriction.assetName)) {
                    dirty = true;
                    message = "_Failed undoing a global unfreeze of a restricted asset from database";
                }
            } else if (undoGlobalRestriction.type == RestrictedType::GLOBAL_FREEZE) { // If we are undoing a global freeze, erase the freeze from the database
                passetsGlobalRestrictionCache->Erase(undoGlobalRestriction.assetName);
                if (!prestricteddb->EraseGlobalRestriction(undoGlobalRestriction.assetName))
                {
                    dirty = true;
                    message = "_Failed undoing a global freeze of a restricted asset to database";
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        if (fAssetIndex) {
            // Undo the asset spends by updating there balance in the database
            for (auto undoSpend : vUndoAssetAmount) {
                auto pair = std::make_pair(undoSpend.assetName, undoSpend.address);
                if (mapAssetsAddressAmount.count(pair)) {
                    if (!passetsdb->WriteAssetAddressQuantity(undoSpend.assetName, undoSpend.address,
                                                              mapAssetsAddressAmount.at(pair))) {
                        dirty = true;
                        message = "_Failed Writing updated Address Quantity to database when undoing spends";
                    }

                    if (!passetsdb->WriteAddressAssetQuantity(undoSpend.address, undoSpend.assetName,
                                                              mapAssetsAddressAmount.at(pair))) {
                        dirty = true;
                        message = "_Failed Writing Address Balance to database";
                    }

                    if (dirty) {
                        return error("%s : %s", __func__, message);
                    }
                }
            }


            // Save the assets that have been spent by erasing the quantity in the database
            for (auto spentAsset : vSpentAssets) {
                auto pair = make_pair(spentAsset.assetName, spentAsset.address);
                if (mapAssetsAddressAmount.count(pair)) {
                    if (mapAssetsAddressAmount.at(pair) == 0) {
                        if (!passetsdb->EraseAssetAddressQuantity(spentAsset.assetName, spentAsset.address)) {
                            dirty = true;
                            message = "_Failed Erasing a Spent Asset, from database";
                        }

                        if (!passetsdb->EraseAddressAssetQuantity(spentAsset.address, spentAsset.assetName)) {
                            dirty = true;
                            message = "_Failed Erasing a Spent Asset from AddressAsset database";
                        }

                        if (dirty) {
                            return error("%s : %s", __func__, message);
                        }
                    } else {
                        if (!passetsdb->WriteAssetAddressQuantity(spentAsset.assetName, spentAsset.address,
                                                                  mapAssetsAddressAmount.at(pair))) {
                            dirty = true;
                            message = "_Failed Erasing a Spent Asset, from database";
                        }

                        if (!passetsdb->WriteAddressAssetQuantity(spentAsset.address, spentAsset.assetName,
                                                                  mapAssetsAddressAmount.at(pair))) {
                            dirty = true;
                            message = "_Failed Writing Address Balance to database";
                        }

                        if (dirty) {
                            return error("%s : %s", __func__, message);
                        }
                    }
                }
            }
        }

        ClearDirtyCache();

        return true;
    } catch (const std::runtime_error& e) {
        return error("%s : %s ", __func__, std::string("System error while flushing assets: ") + e.what());
    }
}

CAssetsCache* CAssetsCache::GetParentCache() const
{
    return pVerifyDBPreBlockCache ? pVerifyDBPreBlockCache : ::passets;
}

// Merge this block's changes into its parent cache. Normal validation uses
// the global cache; VerifyDB uses a private historical parent.
bool CAssetsCache::Flush()
{
    // VerifyDB reconnects into a private historical parent, never the live
    // asset cache. Normal block connection still uses the global cache.
    CAssetsCache* passets = GetParentCache();

    if (!passets)
        return error("%s: Couldn't find passets pointer while trying to flush assets cache", __func__);

    try {
        for (auto &item : setNewAssetsToAdd) {
            if (passets->setNewAssetsToRemove.count(item))
                passets->setNewAssetsToRemove.erase(item);
            passets->setNewAssetsToAdd.insert(item);
        }

        for (auto &item : setNewAssetsToRemove) {
            if (passets->setNewAssetsToAdd.count(item))
                passets->setNewAssetsToAdd.erase(item);
            passets->setNewAssetsToRemove.insert(item);
        }

        for (auto &item : mapAssetsAddressAmount)
            passets->mapAssetsAddressAmount[item.first] = item.second;

        for (auto &item : mapReissuedAssetData)
            passets->mapReissuedAssetData[item.first] = item.second;

        for (auto &item : setNewOwnerAssetsToAdd) {
            if (passets->setNewOwnerAssetsToRemove.count(item))
                passets->setNewOwnerAssetsToRemove.erase(item);
            passets->setNewOwnerAssetsToAdd.insert(item);
        }

        for (auto &item : setNewOwnerAssetsToRemove) {
            if (passets->setNewOwnerAssetsToAdd.count(item))
                passets->setNewOwnerAssetsToAdd.erase(item);
            passets->setNewOwnerAssetsToRemove.insert(item);
        }

        for (auto &item : setNewReissueToAdd) {
            if (passets->setNewReissueToRemove.count(item))
                passets->setNewReissueToRemove.erase(item);
            passets->setNewReissueToAdd.insert(item);
        }

        for (auto &item : setNewReissueToRemove) {
            if (passets->setNewReissueToAdd.count(item))
                passets->setNewReissueToAdd.erase(item);
            passets->setNewReissueToRemove.insert(item);
        }

        for (auto &item : setNewTransferAssetsToAdd) {
            if (passets->setNewTransferAssetsToRemove.count(item))
                passets->setNewTransferAssetsToRemove.erase(item);
            passets->setNewTransferAssetsToAdd.insert(item);
        }

        for (auto &item : setNewTransferAssetsToRemove) {
            if (passets->setNewTransferAssetsToAdd.count(item))
                passets->setNewTransferAssetsToAdd.erase(item);
            passets->setNewTransferAssetsToRemove.insert(item);
        }

        for (auto &item : vSpentAssets) {
            passets->vSpentAssets.emplace_back(item);
        }

        for (auto &item : vUndoAssetAmount) {
            passets->vUndoAssetAmount.emplace_back(item);
        }

        for(auto &item : setNewQualifierAddressToAdd) {
            if (passets->setNewQualifierAddressToRemove.count(item)) {
                passets->setNewQualifierAddressToRemove.erase(item);
            }

            if (passets->setNewQualifierAddressToAdd.count(item)) {
                passets->setNewQualifierAddressToAdd.erase(item);
            }

            passets->setNewQualifierAddressToAdd.insert(item);
        }

        for(auto &item : setNewQualifierAddressToRemove) {
            if (passets->setNewQualifierAddressToAdd.count(item)) {
                passets->setNewQualifierAddressToAdd.erase(item);
            }

            if (passets->setNewQualifierAddressToRemove.count(item)) {
                passets->setNewQualifierAddressToRemove.erase(item);
            }

            passets->setNewQualifierAddressToRemove.insert(item);
        }

        for(auto &item : setNewRestrictedAddressToAdd) {
            if (passets->setNewRestrictedAddressToRemove.count(item)) {
                passets->setNewRestrictedAddressToRemove.erase(item);
            }

            if (passets->setNewRestrictedAddressToAdd.count(item)) {
                passets->setNewRestrictedAddressToAdd.erase(item);
            }

            passets->setNewRestrictedAddressToAdd.insert(item);
        }

        for(auto &item : setNewRestrictedAddressToRemove) {
            if (passets->setNewRestrictedAddressToAdd.count(item)) {
                passets->setNewRestrictedAddressToAdd.erase(item);
            }

            if (passets->setNewRestrictedAddressToRemove.count(item)) {
                passets->setNewRestrictedAddressToRemove.erase(item);
            }

            passets->setNewRestrictedAddressToRemove.insert(item);
        }

        for(auto &item : setNewRestrictedGlobalToAdd) {
            if (passets->setNewRestrictedGlobalToRemove.count(item)) {
                passets->setNewRestrictedGlobalToRemove.erase(item);
            }

            if (passets->setNewRestrictedGlobalToAdd.count(item)) {
                passets->setNewRestrictedGlobalToAdd.erase(item);
            }

            passets->setNewRestrictedGlobalToAdd.insert(item);
        }

        for(auto &item : setNewRestrictedGlobalToRemove) {
            if (passets->setNewRestrictedGlobalToAdd.count(item)) {
                passets->setNewRestrictedGlobalToAdd.erase(item);
            }

            if (passets->setNewRestrictedGlobalToRemove.count(item)) {
                passets->setNewRestrictedGlobalToRemove.erase(item);
            }

            passets->setNewRestrictedGlobalToRemove.insert(item);
        }

        for (auto &item : setNewRestrictedVerifierToAdd) {
            if (passets->setNewRestrictedVerifierToRemove.count(item)) {
                passets->setNewRestrictedVerifierToRemove.erase(item);
            }

            if (passets->setNewRestrictedVerifierToAdd.count(item)) {
                passets->setNewRestrictedVerifierToAdd.erase(item);
            }

            passets->setNewRestrictedVerifierToAdd.insert(item);
        }

        for (auto &item : setNewRestrictedVerifierToRemove) {
            if (passets->setNewRestrictedVerifierToAdd.count(item)) {
                passets->setNewRestrictedVerifierToAdd.erase(item);
            }

            if (passets->setNewRestrictedVerifierToRemove.count(item)) {
                passets->setNewRestrictedVerifierToRemove.erase(item);
            }

            passets->setNewRestrictedVerifierToRemove.insert(item);
        }

        for (auto &item : mapRootQualifierAddressesAdd) {
            for (auto asset : item.second) {
                passets->mapRootQualifierAddressesRemove[item.first].erase(asset);
                passets->mapRootQualifierAddressesAdd[item.first].insert(asset);
            }
        }

        for (auto &item : mapRootQualifierAddressesRemove) {
            for (auto asset : item.second) {
                passets->mapRootQualifierAddressesAdd[item.first].erase(asset);
                passets->mapRootQualifierAddressesRemove[item.first].insert(asset);
            }
        }

        return true;

    } catch (const std::runtime_error& e) {
        return error("%s : %s ", __func__, std::string("System error while flushing assets: ") + e.what());
    }
}

//! Get the amount of memory the cache is using
size_t CAssetsCache::DynamicMemoryUsage() const
{
    // TODO make sure this is accurate
    return memusage::DynamicUsage(mapAssetsAddressAmount) + memusage::DynamicUsage(mapReissuedAssetData);
}

//! Get an estimated size of the cache in bytes that will be needed inorder to save to database
size_t CAssetsCache::GetCacheSize() const
{
    // COutPoint: 32 bytes
    // CNewAsset: Max 80 bytes
    // CAssetTransfer: Asset Name, CAmount ( 40 bytes)
    // CReissueAsset: Max 80 bytes
    // CAmount: 8 bytes
    // Asset Name: Max 32 bytes
    // Address: 40 bytes
    // Block hash: 32 bytes
    // CTxOut: CAmount + CScript (105 + 8 = 113 bytes)

    size_t size = 0;

    size += (32 + 40 + 8) * vUndoAssetAmount.size(); // Asset Name, Address, CAmount

    size += (40 + 40 + 32) * setNewTransferAssetsToRemove.size(); // CAssetTrasnfer, Address, COutPoint
    size += (40 + 40 + 32) * setNewTransferAssetsToAdd.size(); // CAssetTrasnfer, Address, COutPoint

    size += 72 * setNewOwnerAssetsToAdd.size(); // Asset Name, Address
    size += 72 * setNewOwnerAssetsToRemove.size(); // Asset Name, Address

    size += (32 + 40 + 8) * vSpentAssets.size(); // Asset Name, Address, CAmount

    size += (80 + 40 + 32 + sizeof(int)) * setNewAssetsToAdd.size(); // CNewAsset, Address, Block hash, int
    size += (80 + 40 + 32 + sizeof(int)) * setNewAssetsToRemove.size(); // CNewAsset, Address, Block hash, int

    size += (80 + 40 + 32 + 32 + sizeof(int)) * setNewReissueToAdd.size(); // CReissueAsset, Address, COutPoint, Block hash, int
    size += (80 + 40 + 32 + 32 + sizeof(int)) * setNewReissueToRemove.size(); // CReissueAsset, Address, COutPoint, Block hash, int

    // TODO add the qualfier, and restricted sets into this calculation

    return size;
}

//! Get an estimated size of the cache in bytes that will be needed inorder to save to database
size_t CAssetsCache::GetCacheSizeV2() const
{
    // COutPoint: 32 bytes
    // CNewAsset: Max 80 bytes
    // CAssetTransfer: Asset Name, CAmount ( 40 bytes)
    // CReissueAsset: Max 80 bytes
    // CAmount: 8 bytes
    // Asset Name: Max 32 bytes
    // Address: 40 bytes
    // Block hash: 32 bytes
    // CTxOut: CAmount + CScript (105 + 8 = 113 bytes)

    size_t size = 0;
    size += memusage::DynamicUsage(vUndoAssetAmount);
    size += memusage::DynamicUsage(setNewTransferAssetsToRemove);
    size += memusage::DynamicUsage(setNewTransferAssetsToAdd);
    size += memusage::DynamicUsage(setNewOwnerAssetsToAdd);
    size += memusage::DynamicUsage(setNewOwnerAssetsToRemove);
    size += memusage::DynamicUsage(vSpentAssets);
    size += memusage::DynamicUsage(setNewAssetsToAdd);
    size += memusage::DynamicUsage(setNewAssetsToRemove);
    size += memusage::DynamicUsage(setNewReissueToAdd);
    size += memusage::DynamicUsage(setNewReissueToRemove);

    return size;
}

bool CheckIssueBurnTx(const CTxOut& txOut, const AssetType& type, const int numberIssued)
{
    if (type == AssetType::REISSUE || type == AssetType::VOTE || type == AssetType::OWNER || type == AssetType::INVALID)
        return false;

    CAmount burnAmount = 0;
    std::string burnAddress = "";

    // Get the burn address and amount for the type of asset
    burnAmount = GetBurnAmount(type);
    burnAddress = GetBurnAddress(type);

    // If issuing multiple (unique) assets need to burn for each
    burnAmount *= numberIssued;

    // Check if script satisfies the burn amount
    if (!(txOut.nValue == burnAmount))
        return false;

    // Extract the destination
    CTxDestination destination;
    if (!ExtractDestination(txOut.scriptPubKey, destination))
        return false;

    // Verify destination is valid
    if (!IsValidDestination(destination))
        return false;

    // Check destination address is the burn address
    auto strDestination = EncodeDestination(destination);
    if (!(strDestination == burnAddress))
        return false;

    return true;
}

bool CheckIssueBurnTx(const CTxOut& txOut, const AssetType& type)
{
    return CheckIssueBurnTx(txOut, type, 1);
}

bool CheckReissueBurnTx(const CTxOut& txOut)
{
    // Check the first transaction and verify that the correct RVN Amount
    if (txOut.nValue != GetReissueAssetBurnAmount())
        return false;

    // Extract the destination
    CTxDestination destination;
    if (!ExtractDestination(txOut.scriptPubKey, destination))
        return false;

    // Verify destination is valid
    if (!IsValidDestination(destination))
        return false;

    // Check destination address is the correct burn address
    if (EncodeDestination(destination) != GetParams().ReissueAssetBurnAddress())
        return false;

    return true;
}

bool CheckIssueDataTx(const CTxOut& txOut)
{
    // Verify 'rvnq' is in the transaction
    CScript scriptPubKey = txOut.scriptPubKey;

    int nStartingIndex = 0;
    return IsScriptNewAsset(scriptPubKey, nStartingIndex);
}

bool CheckReissueDataTx(const CTxOut& txOut)
{
    // Verify 'rvnr' is in the transaction
    CScript scriptPubKey = txOut.scriptPubKey;

    return IsScriptReissueAsset(scriptPubKey);
}

bool CheckIssueMineableDataTx(const CTxOut& txOut)
{
    return IsScriptIssueMineableAsset(txOut.scriptPubKey);
}

bool CheckReissueMineableDataTx(const CTxOut& txOut)
{
    return IsScriptReissueMineableAsset(txOut.scriptPubKey);
}

bool CheckOwnerDataTx(const CTxOut& txOut)
{
    // Verify 'rvnq' is in the transaction
    CScript scriptPubKey = txOut.scriptPubKey;

    return IsScriptOwnerAsset(scriptPubKey);
}

bool CheckTransferOwnerTx(const CTxOut& txOut)
{
    // Verify 'rvnq' is in the transaction
    CScript scriptPubKey = txOut.scriptPubKey;

    return IsScriptTransferAsset(scriptPubKey);
}

bool IsScriptNewAsset(const CScript& scriptPubKey)
{
    int index = 0;
    return IsScriptNewAsset(scriptPubKey, index);
}

bool IsScriptNewAsset(const CScript& scriptPubKey, int& nStartingIndex)
{
    int nType = 0;
    bool fIsOwner =false;
    if (scriptPubKey.IsAssetScript(nType, fIsOwner, nStartingIndex)) {
        return nType == TX_NEW_ASSET && !fIsOwner;
    }
    return false;
}

bool IsScriptNewUniqueAsset(const CScript& scriptPubKey)
{
    int index = 0;
    return IsScriptNewUniqueAsset(scriptPubKey, index);
}

bool IsScriptNewUniqueAsset(const CScript &scriptPubKey, int &nStartingIndex)
{
    int nType = 0;
    bool fIsOwner = false;
    if (!scriptPubKey.IsAssetScript(nType, fIsOwner, nStartingIndex))
        return false;

    CNewAsset asset;
    std::string address;
    if (!AssetFromScript(scriptPubKey, asset, address))
        return false;

    AssetType assetType;
    if (!IsAssetNameValid(asset.strName, assetType))
        return false;

    return AssetType::UNIQUE == assetType;
}

bool IsScriptNewMsgChannelAsset(const CScript& scriptPubKey)
{
    int index = 0;
    return IsScriptNewMsgChannelAsset(scriptPubKey, index);
}

bool IsScriptNewMsgChannelAsset(const CScript &scriptPubKey, int &nStartingIndex)
{
    int nType = 0;
    bool fIsOwner = false;
    if (!scriptPubKey.IsAssetScript(nType, fIsOwner, nStartingIndex))
        return false;

    CNewAsset asset;
    std::string address;
    if (!AssetFromScript(scriptPubKey, asset, address))
        return false;

    AssetType assetType;
    if (!IsAssetNameValid(asset.strName, assetType))
        return false;

    return AssetType::MSGCHANNEL == assetType;
}

bool IsScriptOwnerAsset(const CScript& scriptPubKey)
{

    int index = 0;
    return IsScriptOwnerAsset(scriptPubKey, index);
}

bool IsScriptOwnerAsset(const CScript& scriptPubKey, int& nStartingIndex)
{
    int nType = 0;
    bool fIsOwner =false;
    if (scriptPubKey.IsAssetScript(nType, fIsOwner, nStartingIndex)) {
        return nType == TX_NEW_ASSET && fIsOwner;
    }

    return false;
}

bool IsScriptReissueAsset(const CScript& scriptPubKey)
{
    int index = 0;
    return IsScriptReissueAsset(scriptPubKey, index);
}

bool IsScriptReissueAsset(const CScript& scriptPubKey, int& nStartingIndex)
{
    int nType = 0;
    bool fIsOwner =false;
    if (scriptPubKey.IsAssetScript(nType, fIsOwner, nStartingIndex)) {
        return nType == TX_REISSUE_ASSET;
    }

    return false;
}

bool IsScriptIssueMineableAsset(const CScript& scriptPubKey)
{
    int nType = 0;
    bool fIsOwner = false;
    int nStartingIndex = 0;
    if (scriptPubKey.IsAssetScript(nType, fIsOwner, nStartingIndex))
        return nType == TX_ISSUE_MINEABLE;
    return false;
}

bool IsScriptReissueMineableAsset(const CScript& scriptPubKey)
{
    int nType = 0;
    bool fIsOwner = false;
    int nStartingIndex = 0;
    if (scriptPubKey.IsAssetScript(nType, fIsOwner, nStartingIndex))
        return nType == TX_REISSUE_MINEABLE;
    return false;
}

bool IsScriptTransferAsset(const CScript& scriptPubKey)
{
    int index = 0;
    return IsScriptTransferAsset(scriptPubKey, index);
}

bool IsScriptTransferAsset(const CScript& scriptPubKey, int& nStartingIndex)
{
    int nType = 0;
    bool fIsOwner = false;
    if (scriptPubKey.IsAssetScript(nType, fIsOwner, nStartingIndex)) {
        return nType == TX_TRANSFER_ASSET;
    }

    return false;
}

bool IsScriptNewQualifierAsset(const CScript& scriptPubKey)
{
    int index = 0;
    return IsScriptNewQualifierAsset(scriptPubKey, index);
}

bool IsScriptNewQualifierAsset(const CScript &scriptPubKey, int &nStartingIndex)
{
    int nType = 0;
    bool fIsOwner = false;
    if (!scriptPubKey.IsAssetScript(nType, fIsOwner, nStartingIndex))
        return false;

    CNewAsset asset;
    std::string address;
    if (!AssetFromScript(scriptPubKey, asset, address))
        return false;

    AssetType assetType;
    if (!IsAssetNameValid(asset.strName, assetType))
        return false;

    return AssetType::QUALIFIER == assetType || AssetType::SUB_QUALIFIER == assetType;
}

bool IsScriptNewRestrictedAsset(const CScript& scriptPubKey)
{
    int index = 0;
    return IsScriptNewRestrictedAsset(scriptPubKey, index);
}

bool IsScriptNewRestrictedAsset(const CScript &scriptPubKey, int &nStartingIndex)
{
    int nType = 0;
    bool fIsOwner = false;
    if (!scriptPubKey.IsAssetScript(nType, fIsOwner, nStartingIndex))
        return false;

    CNewAsset asset;
    std::string address;
    if (!AssetFromScript(scriptPubKey, asset, address))
        return false;

    AssetType assetType;
    if (!IsAssetNameValid(asset.strName, assetType))
        return false;

    return AssetType::RESTRICTED == assetType;
}


//! Returns a boolean on if the asset exists
bool CAssetsCache::CheckIfAssetExists(const std::string& name, bool fForceDuplicateCheck)
{
    CAssetsCache* passets = GetParentCache();
    // If we are reindexing, we don't know if an asset exists when accepting blocks
    if (fReindex) {
        return true;
    }

    // Create objects that will be used to check the dirty cache
    CNewAsset asset;
    asset.strName = name;
    CAssetCacheNewAsset cachedAsset(asset, "", 0, uint256());

    // Check the dirty caches first and see if it was recently added or removed
    if (setNewAssetsToRemove.count(cachedAsset)) {
        return false;
    }

    if (setNewAssetsToAdd.count(cachedAsset)) {
        if (fForceDuplicateCheck) {
            return true;
        }
        else {
            LogPrintf("%s : Found asset %s in setNewAssetsToAdd but force duplicate check wasn't true\n", __func__, name);
        }
    }

    // A replayed block can re-add an asset removed from its historical parent.
    if (passets->setNewAssetsToRemove.count(cachedAsset)) {
        return false;
    }

    if (passets->setNewAssetsToAdd.count(cachedAsset)) {
        if (fForceDuplicateCheck) {
            return true;
        }
        else {
            LogPrintf("%s : Found asset %s in setNewAssetsToAdd but force duplicate check wasn't true\n", __func__, name);
        }
    }

    // Check the cache, if it doesn't exist in the cache. Try and read it from database
    if (passetsCache) {
        if (passetsCache->Exists(name)) {
            if (fForceDuplicateCheck) {
                return true;
            }
            else {
                LogPrintf("%s : Found asset %s in passetsCache but force duplicate check wasn't true\n", __func__, name);
            }
        } else {
            if (passetsdb) {
                CNewAsset readAsset;
                int nHeight;
                uint256 hash;
                if (passetsdb->ReadAssetData(name, readAsset, nHeight, hash)) {
                    passetsCache->Put(readAsset.strName, CDatabasedAssetData(readAsset, nHeight, hash));
                    if (fForceDuplicateCheck) {
                        return true;
                    }
                    else {
                        LogPrintf("%s : Found asset %s in passetsdb but force duplicate check wasn't true\n", __func__, name);
                    }
                }
            }
        }
    }
    return false;
}

bool CAssetsCache::GetAssetMetaDataIfExists(const std::string &name, CNewAsset &asset)
{
    int height;
    uint256 hash;
    return GetAssetMetaDataIfExists(name, asset, height, hash);
}

bool CAssetsCache::GetAssetMetaDataIfExists(const std::string &name, CNewAsset &asset, int& nHeight, uint256& blockHash)
{
    CAssetsCache* passets = GetParentCache();
    // Reissued data hasn't been saved to disk yet. It changes the amount and terms, but
    // the height and block are still those of the original issue.
    const CNewAsset* pReissued = nullptr;
    if (mapReissuedAssetData.count(name))
        pReissued = &mapReissuedAssetData.at(name);
    else if (passets->mapReissuedAssetData.count(name))
        pReissued = &passets->mapReissuedAssetData.at(name);
    if (pReissued) {
        CNewAsset original;
        nHeight = 0;
        blockHash.SetNull();
        // A reissue only exists on top of its issue. When a disconnect removed
        // the issue, the cached reissue data must not keep the asset alive.
        if (!GetIssuedAssetMetaData(name, original, nHeight, blockHash))
            return false;
        asset = *pReissued;
        return true;
    }
    return GetIssuedAssetMetaData(name, asset, nHeight, blockHash);
}

bool CAssetsCache::GetIssuedAssetMetaData(const std::string &name, CNewAsset &asset, int& nHeight, uint256& blockHash)
{
    CAssetsCache* passets = GetParentCache();

    // Create objects that will be used to check the dirty cache
    CNewAsset tempAsset;
    tempAsset.strName = name;
    CAssetCacheNewAsset cachedAsset(tempAsset, "", 0, uint256());

    // Check the dirty caches first and see if it was recently added or removed
    if (setNewAssetsToRemove.count(cachedAsset)) {
        LogPrintf("%s : Found in new assets to Remove - Returning False\n", __func__);
        return false;
    }

    auto setIterator = setNewAssetsToAdd.find(cachedAsset);
    if (setIterator != setNewAssetsToAdd.end()) {
        asset = setIterator->asset;
        nHeight = setIterator->blockHeight;
        blockHash = setIterator->blockHash;
        return true;
    }

    // Local additions represent the block being replayed and override older
    // removals retained by the historical parent cache.
    if (passets->setNewAssetsToRemove.count(cachedAsset)) {
        LogPrintf("%s : Found in new assets to Remove - Returning False\n", __func__);
        return false;
    }

    setIterator = passets->setNewAssetsToAdd.find(cachedAsset);
    if (setIterator != passets->setNewAssetsToAdd.end()) {
        asset = setIterator->asset;
        nHeight = setIterator->blockHeight;
        blockHash = setIterator->blockHash;
        return true;
    }

    // Check the cache, if it doesn't exist in the cache. Try and read it from database
    if (passetsCache) {
        if (passetsCache->Exists(name)) {
            CDatabasedAssetData data;
            data = passetsCache->Get(name);
            asset = data.asset;
            nHeight = data.nHeight;
            blockHash = data.blockHash;
            return true;
        }
    }

    if (passetsdb && passetsCache) {
        CNewAsset readAsset;
        int height;
        uint256 hash;
        if (passetsdb->ReadAssetData(name, readAsset, height, hash)) {
            asset = readAsset;
            nHeight = height;
            blockHash = hash;
            passetsCache->Put(readAsset.strName, CDatabasedAssetData(readAsset, height, hash));
            return true;
        }
    }

    LogPrintf("%s : Didn't find asset meta data anywhere. Returning False\n", __func__);
    return false;
}

bool GetAssetInfoFromScript(const CScript& scriptPubKey, std::string& strName, CAmount& nAmount)
{
    CAssetOutputEntry data;
    if(!GetAssetData(scriptPubKey, data))
        return false;

    strName = data.assetName;
    nAmount = data.nAmount;

    return true;
}

bool GetAssetInfoFromCoin(const Coin& coin, std::string& strName, CAmount& nAmount)
{
    return GetAssetInfoFromScript(coin.out.scriptPubKey, strName, nAmount);
}

bool GetAssetData(const CScript& script, CAssetOutputEntry& data, const TxAssetDeploymentContext* pAssetContext)
{
    // Placeholder strings that will get set if you successfully get the transfer or asset from the script
    std::string address = "";
    std::string assetName = "";

    int nType = 0;
    bool fIsOwner = false;
    if (!script.IsAssetScript(nType, fIsOwner)) {
        return false;
    }

    txnouttype type = txnouttype(nType);

    // Get the New Asset or Transfer Asset from the scriptPubKey
    if (type == TX_NEW_ASSET && !fIsOwner) {
        CNewAsset asset;
        if (AssetFromScript(script, asset, address)) {
            data.type = TX_NEW_ASSET;
            data.nAmount = asset.nAmount;
            data.destination = DecodeDestination(address);
            data.assetName = asset.strName;
            return true;
        } else if (MsgChannelAssetFromScript(script, asset, address)) {
            data.type = TX_NEW_ASSET;
            data.nAmount = asset.nAmount;
            data.destination = DecodeDestination(address);
            data.assetName = asset.strName;
        } else if (QualifierAssetFromScript(script, asset, address)) {
            data.type = TX_NEW_ASSET;
            data.nAmount = asset.nAmount;
            data.destination = DecodeDestination(address);
            data.assetName = asset.strName;
        } else if (RestrictedAssetFromScript(script, asset, address)) {
            data.type = TX_NEW_ASSET;
            data.nAmount = asset.nAmount;
            data.destination = DecodeDestination(address);
            data.assetName = asset.strName;
        }
    } else if (type == TX_TRANSFER_ASSET) {
        CAssetTransfer transfer;
        if (TransferAssetFromScript(script, transfer, address, pAssetContext ? pAssetContext->fTransferScriptsSizeDeployed : AreTransferScriptsSizeDeployed())) {
            data.type = TX_TRANSFER_ASSET;
            data.nAmount = transfer.nAmount;
            data.destination = DecodeDestination(address);
            data.assetName = transfer.strName;
            data.message = transfer.message;
            data.expireTime = transfer.nExpireTime;
            return true;
        } else {
            LogPrintf("Failed to get transfer from script\n");
        }
    } else if (type == TX_NEW_ASSET && fIsOwner) {
        if (OwnerAssetFromScript(script, assetName, address)) {
            data.type = TX_NEW_ASSET;
            data.nAmount = OWNER_ASSET_AMOUNT;
            data.destination = DecodeDestination(address);
            data.assetName = assetName;
            return true;
        }
    } else if (type == TX_REISSUE_ASSET) {
        CReissueAsset reissue;
        if (ReissueAssetFromScript(script, reissue, address)) {
            data.type = TX_REISSUE_ASSET;
            data.nAmount = reissue.nAmount;
            data.destination = DecodeDestination(address);
            data.assetName = reissue.strName;
            return true;
        }
    }

    return false;
}

bool GetPQAssetProgram(const CScript& script, uint256& program)
{
    int nVersion = 0;
    return GetPQAssetProgramVersion(script, program, nVersion);
}

bool GetPQAssetProgramVersion(const CScript& script, uint256& program, int& nVersion)
{
    // Protected asset forms (RIP-25):
    //   OP_1 OP_1 <h160> DROP DROP ... <P>  held at a PQ key (witness v2), version 2
    //   OP_1 OP_3 <h160> DROP DROP ... <S>  held at a PQ script (witness v3), version 3
    //   OP_1 OP_4 <h160> DROP DROP ... <A>  held by a P2AH (witness v4), version 4
    // The classical P2PKH prefix with the trailing tag is version 0.
    nVersion = 0;
    if (script.size() < 26 + 1 + 4 + 32 || script[25] != OP_RVN_ASSET)
        return false;

    const bool classicalPrefix =
        script[0] == OP_DUP && script[1] == OP_HASH160 && script[2] == 20 &&
        script[23] == OP_EQUALVERIFY && script[24] == OP_CHECKSIG;
    const bool pqOnlyPrefix =
        script[0] == OP_1 && (script[1] == OP_1 || script[1] == OP_3 || script[1] == OP_4) &&
        script[2] == 20 && script[23] == OP_DROP && script[24] == OP_DROP;
    if (!classicalPrefix && !pqOnlyPrefix)
        return false;
    if (pqOnlyPrefix)
        nVersion = script[1] == OP_1 ? 2 : (script[1] == OP_3 ? 3 : 4);

    size_t payloadStart = 27;
    size_t payloadSize = script[26];
    if (script[26] == OP_PUSHDATA1) {
        if (script.size() < 28)
            return false;
        payloadSize = script[27];
        payloadStart = 28;
        if (payloadSize < OP_PUSHDATA1)
            return false;
    } else if (payloadSize == 0 || payloadSize >= OP_PUSHDATA1) {
        return false;
    }

    if (payloadSize < 4 || payloadStart + payloadSize + 32 != script.size())
        return false;
    if (script[payloadStart] != RVN_R || script[payloadStart + 1] != RVN_V ||
        script[payloadStart + 2] != RVN_N)
        return false;

    int type = 0;
    bool isOwner = false;
    if (!script.IsAssetScript(type, isOwner))
        return false;

    const unsigned char marker = script[payloadStart + 3];
    std::vector<unsigned char> bytes(script.begin() + payloadStart + 4,
                                     script.begin() + payloadStart + payloadSize);
    CDataStream stream(bytes, SER_NETWORK, PROTOCOL_VERSION);
    try {
        if (marker == RVN_T && type == TX_TRANSFER_ASSET) {
            CDataStream shape(bytes, SER_NETWORK, PROTOCOL_VERSION);
            std::string name;
            CAmount amount;
            shape >> name;
            shape >> amount;
            // With a message, legacy deserialization would consume the first
            // eight program bytes as expiry unless that field is explicit.
            if (!shape.empty() &&
                (shape.size() != 42 ||
                 (shape[0] != IPFS_SHA2_256 && shape[0] != TXID_NOTIFIER) ||
                 shape[1] != IPFS_SHA2_256_LEN)) {
                return false;
            }
            CAssetTransfer transfer;
            stream >> transfer;
        } else if (marker == RVN_Q && type == TX_NEW_ASSET && !isOwner) {
            CNewAsset asset;
            stream >> asset;
        } else if (marker == RVN_O && type == TX_NEW_ASSET && isOwner) {
            std::string ownerName;
            stream >> ownerName;
        } else if (marker == RVN_R && type == TX_REISSUE_ASSET) {
            CReissueAsset asset;
            stream >> asset;
        } else {
            return false;
        }
    } catch (const std::exception&) {
        return false;
    }
    if (!stream.empty())
        return false;

    std::copy(script.end() - 32, script.end(), program.begin());
    if (pqOnlyPrefix) {
        const uint160 addressHash = Hash160(program.begin(), program.end());
        if (!std::equal(addressHash.begin(), addressHash.end(), script.begin() + 3))
            return false;
    }
    return true;
}

bool IsPQOnlyAssetScript(const CScript& script, uint256& program)
{
    return script.size() >= 26 && script[0] == OP_1 &&
        GetPQAssetProgram(script, program);
}

std::string EncodeContextualAssetDestination(const CScript& script,
                                             int originHeight, int pqAssetActivationHeight)
{
    CTxDestination destination;
    if (!ExtractDestination(script, destination))
        return std::string();

    if (pqAssetActivationHeight >= 0 &&
        (originHeight < 0 || originHeight >= pqAssetActivationHeight)) {
        const CKeyID* classicalKey = boost::get<CKeyID>(&destination);
        uint256 program;
        int nHolderVersion = 0;
        if (!classicalKey || !GetPQAssetProgramVersion(script, program, nHolderVersion))
            return std::string();
        if (nHolderVersion == 3 || nHolderVersion == 4)
            return EncodeProtectedAssetDestination(nHolderVersion, program);
        return EncodePQAssetDestination(*classicalKey, program);
    }
    return EncodeDestination(destination);
}

bool BuildPQAssetTaggedScript(const CScript& legacyScript, const uint256& program, CScript& taggedScript)
{
    // The legacy asset indexer requires the P2PKH envelope and a single,
    // minimally encoded asset payload followed by OP_DROP.
    if (legacyScript.size() < 32 ||
        legacyScript[0] != OP_DUP || legacyScript[1] != OP_HASH160 ||
        legacyScript[2] != 20 || legacyScript[23] != OP_EQUALVERIFY ||
        legacyScript[24] != OP_CHECKSIG || legacyScript[25] != OP_RVN_ASSET ||
        legacyScript.back() != OP_DROP) {
        return false;
    }

    size_t payloadStart = 27;
    size_t payloadSize = legacyScript[26];
    if (legacyScript[26] == OP_PUSHDATA1) {
        payloadStart = 28;
        payloadSize = legacyScript[27];
        if (payloadSize < OP_PUSHDATA1)
            return false;
    } else if (payloadSize == 0 || payloadSize >= OP_PUSHDATA1) {
        return false;
    }
    if (payloadSize < 4 || payloadStart + payloadSize + 1 != legacyScript.size())
        return false;

    const TxAssetDeploymentContext parserContext{true, false, false, true, true, true};
    CAssetOutputEntry before;
    if (!GetAssetData(legacyScript, before, &parserContext))
        return false;

    std::vector<unsigned char> payload(legacyScript.begin() + payloadStart,
                                       legacyScript.begin() + payloadStart + payloadSize);
    if (payload[0] != RVN_R || payload[1] != RVN_V || payload[2] != RVN_N)
        return false;

    int type = 0;
    bool isOwner = false;
    if (!legacyScript.IsAssetScript(type, isOwner))
        return false;
    const std::vector<unsigned char> assetBytes(payload.begin() + 4, payload.end());
    CDataStream stream(assetBytes, SER_NETWORK, PROTOCOL_VERSION);
    CDataStream canonical(SER_NETWORK, PROTOCOL_VERSION);
    bool needsZeroExpiry = false;
    try {
        if (payload[3] == RVN_T && type == TX_TRANSFER_ASSET) {
            CAssetTransfer transfer;
            stream >> transfer;
            canonical << transfer;
            needsZeroExpiry = !transfer.message.empty() && transfer.nExpireTime == 0;
        } else if (payload[3] == RVN_Q && type == TX_NEW_ASSET && !isOwner) {
            CNewAsset asset;
            stream >> asset;
            canonical << asset;
        } else if (payload[3] == RVN_O && type == TX_NEW_ASSET && isOwner) {
            std::string ownerName;
            stream >> ownerName;
            canonical << ownerName;
        } else if (payload[3] == RVN_R && type == TX_REISSUE_ASSET) {
            CReissueAsset reissue;
            stream >> reissue;
            canonical << reissue;
        } else {
            return false;
        }
    } catch (const std::exception&) {
        return false;
    }
    if (!stream.empty() || canonical.size() != assetBytes.size() ||
        !std::equal(canonical.begin(), canonical.end(), assetBytes.begin(),
                    [](char actual, unsigned char expected) {
                        return static_cast<unsigned char>(actual) == expected;
                    }))
        return false;

    // The legacy serializer omits a zero expiry, but tagged transfers
    // with a message need it to keep the program outside that field.
    if (needsZeroExpiry)
        payload.insert(payload.end(), sizeof(int64_t), 0);

    CScript candidate;
    candidate.insert(candidate.end(), legacyScript.begin(), legacyScript.begin() + 25);
    candidate << OP_RVN_ASSET << payload;
    const std::vector<unsigned char> programBytes = ToByteVector(program);
    candidate.insert(candidate.end(), programBytes.begin(), programBytes.end());

    uint256 parsedProgram;
    CAssetOutputEntry after;
    if (!GetPQAssetProgram(candidate, parsedProgram) || parsedProgram != program ||
        !GetAssetData(candidate, after, &parserContext) ||
        before.type != after.type || before.assetName != after.assetName ||
        before.nAmount != after.nAmount || before.destination != after.destination ||
        (before.type == TX_TRANSFER_ASSET &&
         (before.message != after.message || before.expireTime != after.expireTime)))
        return false;

    taggedScript = std::move(candidate);
    return true;
}

bool BuildPQOnlyAssetScript(const CScript& legacyScript, const uint256& program, CScript& pqOnlyScript, int nVersion)
{
    // nVersion selects the holder: 2 = PQ key (OP_1 OP_1), 3 = PQ script
    // (OP_1 OP_3), 4 = P2AH (OP_1 OP_4). The program is the witness program
    // of that holder: SHA256 of the ML-DSA key, of the witness script, or of
    // the P2AH preimage.
    if (nVersion != 2 && nVersion != 3 && nVersion != 4)
        return false;
    CScript tagged;
    if (!BuildPQAssetTaggedScript(legacyScript, program, tagged))
        return false;

    const uint160 addressHash = Hash160(program.begin(), program.end());
    const opcodetype holder = nVersion == 2 ? OP_1 : (nVersion == 3 ? OP_3 : OP_4);
    CScript candidate = CScript() << OP_1 << holder
        << ToByteVector(addressHash) << OP_DROP << OP_DROP;
    if (candidate.size() != 25)
        return false;
    candidate.insert(candidate.end(), tagged.begin() + 25, tagged.end());

    uint256 parsedProgram;
    int nParsedVersion = 0;
    if (!GetPQAssetProgramVersion(candidate, parsedProgram, nParsedVersion) ||
        parsedProgram != program || nParsedVersion != nVersion)
        return false;
    pqOnlyScript = std::move(candidate);
    return true;
}

#ifdef ENABLE_WALLET
isminetype GetRestrictedAddressOwnership(const CWallet& wallet, const std::string& address)
{
    const CTxDestination destination = DecodeDestination(address);
    const isminetype mine = IsMine(wallet, destination);
    if (mine == ISMINE_SPENDABLE)
        return mine;

    const CKeyID* assetID = boost::get<CKeyID>(&destination);
    if (!assetID)
        return mine;
    for (const std::string& descriptor : wallet.GetOwnedPQAssetDestinations()) {
        CKeyID ownedID;
        uint256 program;
        if (DecodePQOnlyAssetDestination(descriptor, ownedID, program) &&
            ownedID == *assetID)
            return ISMINE_SPENDABLE;
    }
    return mine;
}

void GetAllAdministrativeAssets(CWallet *pwallet, std::vector<std::string> &names, int nMinConf)
{
    if(!pwallet)
        return;

    GetAllMyAssets(pwallet, names, nMinConf, true, true);
}

void GetAllMyAssets(CWallet* pwallet, std::vector<std::string>& names, int nMinConf, bool fIncludeAdministrator, bool fOnlyAdministrator)
{
    if(!pwallet)
        return;

    std::map<std::string, std::vector<COutput> > mapAssets;
    pwallet->AvailableAssets(mapAssets, true, nullptr, 1, MAX_MONEY, MAX_MONEY, 0, nMinConf); // Set the mincof, set the rest to the defaults

    for (auto item : mapAssets) {
        bool isOwner = IsAssetNameAnOwner(item.first);

        if (isOwner) {
            if (fOnlyAdministrator || fIncludeAdministrator)
                names.emplace_back(item.first);
        } else {
            if (fOnlyAdministrator)
                continue;
            names.emplace_back(item.first);
        }
    }
}
#endif

CAmount GetIssueAssetBurnAmount()
{
    return GetParams().IssueAssetBurnAmount();
}

CAmount GetReissueAssetBurnAmount()
{
    return GetParams().ReissueAssetBurnAmount();
}

CAmount GetIssueSubAssetBurnAmount()
{
    return GetParams().IssueSubAssetBurnAmount();
}

CAmount GetIssueUniqueAssetBurnAmount()
{
    return GetParams().IssueUniqueAssetBurnAmount();
}

CAmount GetIssueMsgChannelAssetBurnAmount()
{
    return GetParams().IssueMsgChannelAssetBurnAmount();
}

CAmount GetIssueQualifierAssetBurnAmount()
{
    return GetParams().IssueQualifierAssetBurnAmount();
}

CAmount GetIssueSubQualifierAssetBurnAmount()
{
    return GetParams().IssueSubQualifierAssetBurnAmount();
}

CAmount GetIssueRestrictedAssetBurnAmount()
{
    return GetParams().IssueRestrictedAssetBurnAmount();
}

CAmount GetAddNullQualifierTagBurnAmount()
{
    return GetParams().AddNullQualifierTagBurnAmount();
}

CAmount GetBurnAmount(const int nType)
{
    return GetBurnAmount((AssetType(nType)));
}

CAmount GetBurnAmount(const AssetType type)
{
    switch (type) {
        case AssetType::ROOT:
            return GetIssueAssetBurnAmount();
        case AssetType::SUB:
            return GetIssueSubAssetBurnAmount();
        case AssetType::MSGCHANNEL:
            return GetIssueMsgChannelAssetBurnAmount();
        case AssetType::OWNER:
            return 0;
        case AssetType::UNIQUE:
            return GetIssueUniqueAssetBurnAmount();
        case AssetType::VOTE:
            return 0;
        case AssetType::REISSUE:
            return GetReissueAssetBurnAmount();
        case AssetType::QUALIFIER:
            return GetIssueQualifierAssetBurnAmount();
        case AssetType::SUB_QUALIFIER:
            return GetIssueSubQualifierAssetBurnAmount();
        case AssetType::RESTRICTED:
            return GetIssueRestrictedAssetBurnAmount();
        case AssetType::NULL_ADD_QUALIFIER:
            return GetAddNullQualifierTagBurnAmount();
        default:
            return 0;
    }
}

std::string GetBurnAddress(const int nType)
{
    return GetBurnAddress((AssetType(nType)));
}

std::string GetBurnAddress(const AssetType type)
{
    switch (type) {
        case AssetType::ROOT:
            return GetParams().IssueAssetBurnAddress();
        case AssetType::SUB:
            return GetParams().IssueSubAssetBurnAddress();
        case AssetType::MSGCHANNEL:
            return GetParams().IssueMsgChannelAssetBurnAddress();
        case AssetType::OWNER:
            return "";
        case AssetType::UNIQUE:
            return GetParams().IssueUniqueAssetBurnAddress();
        case AssetType::VOTE:
            return "";
        case AssetType::REISSUE:
            return GetParams().ReissueAssetBurnAddress();
        case AssetType::QUALIFIER:
            return GetParams().IssueQualifierAssetBurnAddress();
        case AssetType::SUB_QUALIFIER:
            return GetParams().IssueSubQualifierAssetBurnAddress();
        case AssetType::RESTRICTED:
            return GetParams().IssueRestrictedAssetBurnAddress();
        case AssetType::NULL_ADD_QUALIFIER:
            return GetParams().AddNullQualifierTagBurnAddress();
        default:
            return "";
    }
}

//! This will get the amount that an address for a certain asset contains from the database if they cache doesn't already have it
bool GetBestAssetAddressAmount(CAssetsCache& cache, const std::string& assetName, const std::string& address)
{
    if (fAssetIndex) {
        CAssetsCache* parent = cache.GetParentCache();
        auto pair = make_pair(assetName, address);

        // If the caches map has the pair, return true because the map already contains the best dirty amount
        if (cache.mapAssetsAddressAmount.count(pair))
            return true;

        // If the caches map has the pair, return true because the map already contains the best dirty amount
        if (parent->mapAssetsAddressAmount.count(pair)) {
            cache.mapAssetsAddressAmount[pair] = parent->mapAssetsAddressAmount.at(pair);
            return true;
        }

        // If the database contains the assets address amount, insert it into the database and return true
        CAmount nDBAmount;
        if (passetsdb->ReadAssetAddressQuantity(pair.first, pair.second, nDBAmount)) {
            cache.mapAssetsAddressAmount.insert(make_pair(pair, nDBAmount));
            return true;
        }
    }

    // The amount wasn't found return false
    return false;
}

#ifdef ENABLE_WALLET
//! sets _balances_ with the total quantity of each owned asset
bool GetAllMyAssetBalances(CWallet* pwallet, std::map<std::string, std::vector<COutput> >& outputs, std::map<std::string, CAmount>& amounts, const int confirmations, const std::string& prefix) {

    // Return false if no wallet was found to compute asset balances
    if (!pwallet)
        return false;

    // Get the map of assetnames to outputs
    pwallet->AvailableAssets(outputs, true, nullptr, 1, MAX_MONEY, MAX_MONEY, 0, confirmations);

    // Loop through all pairs of Asset Name -> vector<COutput>
    for (const auto& pair : outputs) {
        if (prefix.empty() || pair.first.find(prefix) == 0) { // Check for prefix
            CAmount balance = 0;
            for (auto txout : pair.second) { // Compute balance of asset by summing all Available Outputs
                CAssetOutputEntry data;
                if (GetAssetData(txout.tx->tx->vout[txout.i].scriptPubKey, data))
                    balance += data.nAmount;
            }
            amounts.insert(std::make_pair(pair.first, balance));
        }
    }

    return true;
}

bool GetMyAssetBalance(CWallet* pwallet, const std::string& name, CAmount& balance, const int& confirmations) {

    // Return false if no wallet was found to compute asset balances
    if (!pwallet)
        return false;

    // Get the map of assetnames to outputs
    std::map<std::string, std::vector<COutput> > outputs;
    pwallet->AvailableAssets(outputs, true, nullptr, 1, MAX_MONEY, MAX_MONEY, 0, confirmations);

    // Loop through all pairs of Asset Name -> vector<COutput>
    if (outputs.count(name)) {
        auto& ref = outputs.at(name);
        for (const auto& txout : ref) {
            CAssetOutputEntry data;
            if (GetAssetData(txout.tx->tx->vout[txout.i].scriptPubKey, data)) {
                balance += data.nAmount;
            }
        }
    }

    return true;
}
#endif

// 46 char base58 --> 34 char KAW compatible
std::string DecodeAssetData(std::string encoded)
{
    if (encoded.size() == 46) {
        std::vector<unsigned char> b;
        DecodeBase58(encoded, b);
        return std::string(b.begin(), b.end());
    }

    else if (encoded.size() == 64 && IsHex(encoded)) {
        std::vector<unsigned char> vec = ParseHex(encoded);
        return std::string(vec.begin(), vec.end());
    }

    return "";

};

std::string EncodeAssetData(std::string decoded)
{
    if (decoded.size() == 34) {
        return EncodeIPFS(decoded);
    }
    else if (decoded.size() == 32){
        return HexStr(decoded);
    }

    return "";
}

// 46 char base58 --> 34 char KAW compatible
std::string DecodeIPFS(std::string encoded)
{
    std::vector<unsigned char> b;
    DecodeBase58(encoded, b);
    return std::string(b.begin(), b.end());
};

// 34 char KAW compatible --> 46 char base58
std::string EncodeIPFS(std::string decoded){
    std::vector<char> charData(decoded.begin(), decoded.end());
    std::vector<unsigned char> unsignedCharData;
    for (char c : charData)
        unsignedCharData.push_back(static_cast<unsigned char>(c));
    return EncodeBase58(unsignedCharData);
};

//! Prefer the reject reason, but keep debug-only messages visible to the user.
std::string GetAssetTransactionErrorMessage(const CValidationState& state)
{
    const std::string rejectReason = state.GetRejectReason();
    return rejectReason.empty() ? FormatStateMessage(state) : rejectReason;
}

#ifdef ENABLE_WALLET
namespace {

bool CheckSupportedAssetAddress(const std::string& address, std::pair<int, std::string>& error)
{
    const CTxDestination destination = DecodeDestination(address);
    if (!IsValidDestination(destination)) {
        error = std::make_pair(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Raven address: ") + address);
        return false;
    }
    if (!IsSupportedAssetDestination(destination)) {
        error = std::make_pair(
            RPC_INVALID_ADDRESS_OR_KEY,
            "Ravencoin asset outputs require a legacy P2PKH address; RIP-25 witness-v2 destinations protect native RVN only");
        return false;
    }
    return true;
}

bool SelectSupportedAssetChangeAddress(CWallet* pwallet, CCoinControl& coinControl,
                                       CReserveKey& reservekey, const std::string& nativeChangeAddress,
                                       std::string& assetChangeAddress, std::pair<int, std::string>& error)
{
    if (!boost::get<CNoDestination>(&coinControl.assetDestChange)) {
        assetChangeAddress = EncodeDestination(coinControl.assetDestChange);
        return CheckSupportedAssetAddress(assetChangeAddress, error);
    }

    const CTxDestination nativeChangeDestination = DecodeDestination(nativeChangeAddress);
    if (IsSupportedAssetDestination(nativeChangeDestination)) {
        assetChangeAddress = nativeChangeAddress;
        return true;
    }

    CKeyID keyID;
    std::string failReason;
    if (!pwallet->CreateNewChangeAddress(reservekey, keyID, failReason)) {
        error = std::make_pair(RPC_WALLET_KEYPOOL_RAN_OUT, failReason);
        return false;
    }

    coinControl.assetDestChange = keyID;
    assetChangeAddress = EncodeDestination(keyID);
    return true;
}

bool SelectProtectedAssetReturn(CWallet* pwallet, const std::string& authorityName,
                                CTxDestination& destination, uint256& program,
                                std::pair<int, std::string>& error,
                                CCoinControl* coinControl = nullptr,
                                int* pHolderVersion = nullptr)
{
    LOCK2(cs_main, pwallet->cs_wallet);
    const int activationHeight = GetPQAssetActivationHeightForPrev(
        chainActive.Tip(), GetParams().GetConsensus());
    std::map<std::string, std::vector<COutput>> available;
    pwallet->AvailableAssets(available);
    std::vector<COutput> nativeCoins;
    pwallet->AvailableCoins(nativeCoins, true, coinControl);
    std::vector<COutPoint> selectedAssets;
    if (coinControl && coinControl->HasAssetSelected()) {
        coinControl->ListSelectedAssets(selectedAssets);
        if (selectedAssets.size() != 1) {
            error = std::make_pair(RPC_WALLET_ERROR,
                "Active PQ authority operation requires exactly one selected authority input");
            return false;
        }
    }

    bool hasProtectedAuthority = false;
    const auto ownerCoins = available.find(authorityName);
    if (ownerCoins != available.end()) {
        for (const COutput& output : ownerCoins->second) {
            const COutPoint outpoint(output.tx->GetHash(), output.i);
            if (!selectedAssets.empty() && selectedAssets.front() != outpoint)
                continue;
            // fSpendable already means the wallet can satisfy a v3 script holder.
            int nHolderVersion = 0;
            if (!output.fSpendable ||
                !GetPQAssetProgramVersion(output.tx->tx->vout[output.i].scriptPubKey, program, nHolderVersion) ||
                nHolderVersion == 4 ||
                (nHolderVersion != 3 && !pwallet->HavePQKey(program)))
                continue;
            const int nAnchorVersion = nHolderVersion == 3 ? 3 : 2;
            CAssetOutputEntry authority;
            if (!GetAssetData(output.tx->tx->vout[output.i].scriptPubKey, authority) ||
                authority.assetName != authorityName ||
                !IsSupportedAssetDestination(authority.destination))
                continue;
            hasProtectedAuthority = true;
            const CBlockIndex* originBlock = nullptr;
            const int depth = output.tx->GetDepthInMainChain(originBlock);
            const bool historical = depth > 0 && originBlock &&
                originBlock->nHeight < activationHeight;
            const bool hasAnchor = std::any_of(nativeCoins.begin(), nativeCoins.end(),
                [&](const COutput& coin) {
                    if (!coin.fSpendable)
                        return false;
                    int version = -1;
                    std::vector<unsigned char> witnessProgram;
                    return coin.tx->tx->vout[coin.i].scriptPubKey.IsWitnessProgram(version, witnessProgram) &&
                           version == nAnchorVersion && witnessProgram.size() == 32 &&
                           std::equal(witnessProgram.begin(), witnessProgram.end(), program.begin());
                });
            if (!historical && !hasAnchor)
                continue;
            destination = authority.destination;
            if (pHolderVersion)
                *pHolderVersion = nAnchorVersion;
            if (coinControl) {
                coinControl->SelectAsset(outpoint);
                coinControl->fRequireSelectedAssetInputs = true;
            }
            return true;
        }
    }
    error = hasProtectedAuthority
        ? std::make_pair(RPC_WALLET_ERROR,
            "Active PQ authority operation requires a funded matching PQ anchor")
        : std::make_pair(RPC_WALLET_ERROR,
            "Active PQ asset operation requires an owned protected authority asset; migrate the legacy authority first");
    return false;
}

} // namespace

bool GetWalletProtectedAssetReturnDescriptor(CWallet* pwallet, const std::string& authorityName,
                                             std::string& descriptor, std::pair<int, std::string>& error)
{
    CTxDestination destination;
    uint256 program;
    int nHolderVersion = 2;
    if (!SelectProtectedAssetReturn(pwallet, authorityName, destination, program, error, nullptr, &nHolderVersion))
        return false;
    if (nHolderVersion == 3) {
        descriptor = EncodeProtectedAssetDestination(3, program);
        return !descriptor.empty();
    }
    const CKeyID* classicalKey = boost::get<CKeyID>(&destination);
    if (!classicalKey) {
        error = std::make_pair(RPC_WALLET_ERROR, "Protected authority has no canonical P2PKH destination");
        return false;
    }
    descriptor = EncodePQAssetDestination(*classicalKey, program);
    return true;
}

bool CreateAssetTransaction(CWallet* pwallet, CCoinControl& coinControl, const CNewAsset& asset, const std::string& address, std::pair<int, std::string>& error, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRequired, std::string* verifier_string)
{
    std::vector<CNewAsset> assets;
    assets.push_back(asset);
    return CreateAssetTransaction(pwallet, coinControl, assets, address, error, wtxNew, reservekey, nFeeRequired, verifier_string);
}

bool CreateAssetTransaction(CWallet* pwallet, CCoinControl& coinControl, const std::vector<CNewAsset> assets, const std::string& address, std::pair<int, std::string>& error, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRequired, std::string* verifier_string)
{
    std::string change_address = EncodeDestination(coinControl.destChange);

    bool pqAssetsActive;
    {
        LOCK(cs_main);
        const int activationHeight = GetPQAssetActivationHeightForPrev(chainActive.Tip(), GetParams().GetConsensus());
        pqAssetsActive = activationHeight >= 0 && chainActive.Height() + 1 >= activationHeight;
    }

    auto currentActiveAssetCache = GetCurrentAssetCache();
    // Validate the assets data
    std::string strError;
    for (auto asset : assets) {
        if (!ContextualCheckNewAsset(currentActiveAssetCache, asset, strError)) {
            error = std::make_pair(RPC_INVALID_PARAMETER, strError);
            return false;
        }
    }

    CTxDestination assetDestination = DecodeDestination(address);
    if (pqAssetsActive) {
        CKeyID classicalKey;
        uint256 program;
        int nHolderVersion = 2;
        if (!DecodeProtectedAssetDestination(address, classicalKey, program, nHolderVersion)) {
            error = std::make_pair(RPC_INVALID_ADDRESS_OR_KEY,
                "Active PQ asset issuance requires a canonical PQ-only asset destination");
            return false;
        }
        assetDestination = classicalKey;
        coinControl.pqAssetDestinationProgram = program;
        coinControl.pqAssetDestinationVersion = nHolderVersion;
    } else if (!CheckSupportedAssetAddress(address, error)) {
        return false;
    }

    if (!change_address.empty()) {
        CTxDestination destination = DecodeDestination(change_address);
        if (!IsValidDestination(destination)) {
            error = std::make_pair(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Raven address: ") + change_address);
            return false;
        }
    } else if (!pqAssetsActive) {
        // no coin control: send change to newly generated address
        CKeyID keyID;
        std::string strFailReason;
        if (!pwallet->CreateNewChangeAddress(reservekey, keyID, strFailReason)) {
            error = std::make_pair(RPC_WALLET_KEYPOOL_RAN_OUT, strFailReason);
            return false;
        }

        change_address = EncodeDestination(keyID);
        coinControl.destChange = DecodeDestination(change_address);
    }

    AssetType assetType;
    std::string parentName;
    for (auto asset : assets) {
        if (!IsAssetNameValid(asset.strName, assetType)) {
            error = std::make_pair(RPC_INVALID_PARAMETER, "Asset name not valid");
            return false;
        }
        if (assets.size() > 1 && assetType != AssetType::UNIQUE) {
            error = std::make_pair(RPC_INVALID_PARAMETER, "Only unique assets can be issued in bulk.");
            return false;
        }
        std::string parent = GetParentName(asset.strName);
        if (parentName.empty())
            parentName = parent;
        if (parentName != parent) {
            error = std::make_pair(RPC_INVALID_PARAMETER, "All assets must have the same parent.");
            return false;
        }
    }

    std::string asset_change_address = change_address;
    uint256 protectedParentProgram;
    int nParentVersion = 2;
    const bool needsAssetChange = assetType == AssetType::SUB || assetType == AssetType::UNIQUE ||
                                  assetType == AssetType::MSGCHANNEL || assetType == AssetType::SUB_QUALIFIER ||
                                  assetType == AssetType::RESTRICTED;
    const bool protectedAuthorityReturn = pqAssetsActive &&
        (assetType == AssetType::SUB || assetType == AssetType::UNIQUE ||
         assetType == AssetType::MSGCHANNEL || assetType == AssetType::RESTRICTED ||
         assetType == AssetType::SUB_QUALIFIER);
    if (protectedAuthorityReturn) {
        CTxDestination parentDestination;
        const std::string authorityName = assetType == AssetType::SUB_QUALIFIER
            ? parentName
            : (assetType == AssetType::RESTRICTED ? parentName.substr(1) : parentName) + OWNER_TAG;
        if (!SelectProtectedAssetReturn(pwallet, authorityName,
                                        parentDestination, protectedParentProgram,
                                        error, &coinControl, &nParentVersion))
            return false;
        asset_change_address = EncodeDestination(parentDestination);
        coinControl.assetDestChange = parentDestination;
        coinControl.pqAssetChangeProgram = protectedParentProgram;
        coinControl.pqAssetChangeVersion = nParentVersion;
    } else if (needsAssetChange &&
        !SelectSupportedAssetChangeAddress(pwallet, coinControl, reservekey, change_address, asset_change_address, error)) {
        return false;
    }

    // Assign the correct burn amount and the correct burn address depending on the type of asset issuance that is happening
    CAmount burnAmount = GetBurnAmount(assetType) * assets.size();
    CScript scriptPubKey = GetScriptForDestination(DecodeDestination(GetBurnAddress(assetType)));

    CAmount curBalance = pwallet->GetBalance();

    // Check to make sure the wallet has the RVN required by the burnAmount
    if (curBalance < burnAmount) {
        error = std::make_pair(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds");
        return false;
    }

    if (pwallet->GetBroadcastTransactions() && !g_connman) {
        error = std::make_pair(RPC_CLIENT_P2P_DISABLED, "Error: Peer-to-peer functionality missing or disabled");
        return false;
    }

    LOCK2(cs_main, pwallet->cs_wallet);

    // Create and send the transaction
    std::string strTxError;
    std::vector<CRecipient> vecSend;
    int nChangePosRet = -1;
    bool fSubtractFeeFromAmount = false;

    CRecipient recipient = {scriptPubKey, burnAmount, fSubtractFeeFromAmount};
    vecSend.push_back(recipient);

    // If the asset is a subasset or unique asset. We need to send the ownertoken change back to ourselfs
    if (assetType == AssetType::SUB || assetType == AssetType::UNIQUE || assetType == AssetType::MSGCHANNEL) {
        // Get the script for the destination address for the assets
        CScript scriptTransferOwnerAsset = GetScriptForDestination(DecodeDestination(asset_change_address));

        CAssetTransfer assetTransfer(parentName + OWNER_TAG, OWNER_ASSET_AMOUNT);
        assetTransfer.ConstructTransaction(scriptTransferOwnerAsset);
        if (protectedAuthorityReturn) {
            CScript pqOnly;
            if (!BuildPQOnlyAssetScript(scriptTransferOwnerAsset,
                                        protectedParentProgram, pqOnly, nParentVersion)) {
                error = std::make_pair(RPC_WALLET_ERROR,
                    "Could not construct protected parent owner-token return");
                return false;
            }
            scriptTransferOwnerAsset = std::move(pqOnly);
        }
        CRecipient rec = {scriptTransferOwnerAsset, 0, fSubtractFeeFromAmount};
        vecSend.push_back(rec);
    }

    // If the asset is a sub qualifier. We need to send the token parent change back to ourselfs
    if (assetType == AssetType::SUB_QUALIFIER) {
        // Get the script for the destination address for the assets
        CScript scriptTransferQualifierAsset = GetScriptForDestination(DecodeDestination(asset_change_address));

        CAssetTransfer assetTransfer(parentName, OWNER_ASSET_AMOUNT);
        assetTransfer.ConstructTransaction(scriptTransferQualifierAsset);
        if (protectedAuthorityReturn) {
            CScript pqOnly;
            if (!BuildPQOnlyAssetScript(scriptTransferQualifierAsset,
                                        protectedParentProgram, pqOnly, nParentVersion)) {
                error = std::make_pair(RPC_WALLET_ERROR,
                    "Could not construct protected parent qualifier return");
                return false;
            }
            scriptTransferQualifierAsset = std::move(pqOnly);
        }
        CRecipient rec = {scriptTransferQualifierAsset, 0, fSubtractFeeFromAmount};
        vecSend.push_back(rec);
    }

    // Get the owner outpoints if this is a subasset or unique asset
    if (assetType == AssetType::SUB || assetType == AssetType::UNIQUE || assetType == AssetType::MSGCHANNEL) {
        // Verify that this wallet is the owner for the asset, and get the owner asset outpoint
        for (auto asset : assets) {
            if (!VerifyWalletHasAsset(pwallet, parentName + OWNER_TAG, error)) {
                return false;
            }
        }
    }

    // Get the owner outpoints if this is a sub_qualifier asset
    if (assetType == AssetType::SUB_QUALIFIER) {
        // Verify that this wallet is the owner for the asset, and get the owner asset outpoint
        for (auto asset : assets) {
            if (!VerifyWalletHasAsset(pwallet, parentName, error)) {
                return false;
            }
        }
    }

    if (assetType == AssetType::RESTRICTED) {
        // Restricted assets require the ROOT! token to be sent with the issuance
        CScript scriptTransferOwnerAsset = GetScriptForDestination(DecodeDestination(asset_change_address));

        // Create a transaction that sends the ROOT owner token (e.g. $TOKEN requires TOKEN!)
        std::string strStripped = parentName.substr(1, parentName.size() - 1);

        // Verify that this wallet is the owner for the asset, and get the owner asset outpoint
        if (!VerifyWalletHasAsset(pwallet, strStripped + OWNER_TAG, error)) {
            return false;
        }

        CAssetTransfer assetTransfer(strStripped + OWNER_TAG, OWNER_ASSET_AMOUNT);
        assetTransfer.ConstructTransaction(scriptTransferOwnerAsset);
        if (protectedAuthorityReturn) {
            CScript pqOnly;
            if (!BuildPQOnlyAssetScript(scriptTransferOwnerAsset,
                                        protectedParentProgram, pqOnly, nParentVersion)) {
                error = std::make_pair(RPC_WALLET_ERROR,
                    "Could not construct protected restricted owner-token return");
                return false;
            }
            scriptTransferOwnerAsset = std::move(pqOnly);
        }

        CRecipient ownerRec = {scriptTransferOwnerAsset, 0, fSubtractFeeFromAmount};
        vecSend.push_back(ownerRec);

        // Every restricted asset issuance must have a verifier string
        if (!verifier_string) {
            error = std::make_pair(RPC_INVALID_PARAMETER, "Error: Verifier string not found");
            return false;
        }

        // Create the asset null data transaction that will get added to the issue transaction
        CScript verifierScript;
        CNullAssetTxVerifierString verifier(*verifier_string);
        verifier.ConstructTransaction(verifierScript);

        CRecipient rec = {verifierScript, 0, false};
        vecSend.push_back(rec);
    }

    if (!pwallet->CreateTransactionWithAssets(vecSend, wtxNew, reservekey, nFeeRequired, nChangePosRet, strTxError, coinControl, assets, assetDestination, assetType)) {
        if (!fSubtractFeeFromAmount && burnAmount + nFeeRequired > curBalance)
            strTxError = strprintf("Error: This transaction requires a transaction fee of at least %s", FormatMoney(nFeeRequired));
        error = std::make_pair(RPC_WALLET_ERROR, strTxError);
        return false;
    }
    return true;
}

bool CreateReissueAssetTransaction(CWallet* pwallet, CCoinControl& coinControl, const CReissueAsset& reissueAsset, const std::string& address, std::pair<int, std::string>& error, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRequired, std::string* verifier_string)
{
    bool pqAssetsActive;
    {
        LOCK(cs_main);
        const int activationHeight = GetPQAssetActivationHeightForPrev(chainActive.Tip(), GetParams().GetConsensus());
        pqAssetsActive = activationHeight >= 0 && chainActive.Height() + 1 >= activationHeight;
    }

    // Create transaction variables
    std::string strTxError;
    std::vector<CRecipient> vecSend;
    int nChangePosRet = -1;
    bool fSubtractFeeFromAmount = false;

    // Create asset variables
    std::string asset_name = reissueAsset.strName;
    std::string change_address = EncodeDestination(coinControl.destChange);

    // Get the asset type
    AssetType asset_type = AssetType::INVALID;
    IsAssetNameValid(asset_name, asset_type);

    CTxDestination assetDestination = DecodeDestination(address);
    if (pqAssetsActive) {
        CKeyID classicalKey;
        uint256 program;
        int nHolderVersion = 2;
        if (!DecodeProtectedAssetDestination(address, classicalKey, program, nHolderVersion)) {
            error = std::make_pair(RPC_INVALID_ADDRESS_OR_KEY,
                "Active PQ reissue requires a canonical PQ-only asset destination");
            return false;
        }
        assetDestination = classicalKey;
        coinControl.pqAssetDestinationProgram = program;
        coinControl.pqAssetDestinationVersion = nHolderVersion;
    } else if (!CheckSupportedAssetAddress(address, error)) {
        return false;
    }

    // Build the change address
    if (!change_address.empty()) {
        CTxDestination destination = DecodeDestination(change_address);
        if (!IsValidDestination(destination)) {
            error = std::make_pair(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Raven address: ") + change_address);
            return false;
        }
    } else if (!pqAssetsActive) {
        CKeyID keyID;
        std::string strFailReason;
        if (!pwallet->CreateNewChangeAddress(reservekey, keyID, strFailReason)) {
            error = std::make_pair(RPC_WALLET_KEYPOOL_RAN_OUT, strFailReason);
            return false;
        }

        change_address = EncodeDestination(keyID);
        coinControl.destChange = DecodeDestination(change_address);
    }

    std::string asset_change_address;
    if (!pqAssetsActive &&
        !SelectSupportedAssetChangeAddress(
            pwallet, coinControl, reservekey, change_address, asset_change_address, error)) {
        return false;
    }

    // Check the assets name
    if (!IsAssetNameValid(asset_name)) {
        error = std::make_pair(RPC_INVALID_PARAMS, std::string("Invalid asset name: ") + asset_name);
        return false;
    }

    // Check to make sure this isn't an owner token
    if (IsAssetNameAnOwner(asset_name)) {
        error = std::make_pair(RPC_INVALID_PARAMS, std::string("Owner Assets are not able to be reissued"));
        return false;
    }

    // passets and passetsCache need to be initialized
    auto currentActiveAssetCache = GetCurrentAssetCache();
    if (!currentActiveAssetCache) {
        error = std::make_pair(RPC_DATABASE_ERROR, std::string("passets isn't initialized"));
        return false;
    }

    // Fail if the asset cache isn't initialized
    if (!passetsCache) {
        error = std::make_pair(RPC_DATABASE_ERROR,
                               std::string("passetsCache isn't initialized"));
        return false;
    }

    // Check to make sure that the reissue asset data is valid
    std::string strError;
    if (!ContextualCheckReissueAsset(currentActiveAssetCache, reissueAsset, strError)) {
        error = std::make_pair(RPC_VERIFY_ERROR,
                               std::string("Failed to create reissue asset object. Error: ") + strError);
        return false;
    }

    // strip of the first character of the asset name, this is used for restricted assets only
    std::string stripped_asset_name = asset_name.substr(1, asset_name.size() - 1);

    // If we are reissuing a restricted asset, check to see if we have the root owner token $TOKEN check for TOKEN!
    if (asset_type == AssetType::RESTRICTED) {
        // Verify that this wallet is the owner for the asset, and get the owner asset outpoint
        if (!VerifyWalletHasAsset(pwallet, stripped_asset_name + OWNER_TAG, error)) {
            return false;
        }
    } else {
        // Verify that this wallet is the owner for the asset, and get the owner asset outpoint
        if (!VerifyWalletHasAsset(pwallet, asset_name + OWNER_TAG, error)) {
            return false;
        }
    }

    // Check the wallet balance
    CAmount curBalance = pwallet->GetBalance();

    // Get the current burn amount for issuing an asset
    CAmount burnAmount = GetReissueAssetBurnAmount();

    // Check to make sure the wallet has the RVN required by the burnAmount
    if (curBalance < burnAmount) {
        error = std::make_pair(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds");
        return false;
    }

    if (pwallet->GetBroadcastTransactions() && !g_connman) {
        error = std::make_pair(RPC_CLIENT_P2P_DISABLED, "Error: Peer-to-peer functionality missing or disabled");
        return false;
    }

    // Return the owner token to a wallet-owned protected key, independent of
    // the reissue destination, so reissuing cannot transfer administration.
    const std::string ownerName =
        (asset_type == AssetType::RESTRICTED ? stripped_asset_name : asset_name) + OWNER_TAG;
    CTxDestination ownerReturnDestination = DecodeDestination(asset_change_address);
    uint256 ownerReturnProgram;
    int nOwnerReturnVersion = 2;
    if (pqAssetsActive &&
        !SelectProtectedAssetReturn(pwallet, ownerName, ownerReturnDestination,
                                    ownerReturnProgram, error, &coinControl, &nOwnerReturnVersion))
        return false;
    CScript scriptTransferOwnerAsset = GetScriptForDestination(ownerReturnDestination);
    CAssetTransfer ownerTransfer(ownerName, OWNER_ASSET_AMOUNT);
    ownerTransfer.ConstructTransaction(scriptTransferOwnerAsset);
    if (pqAssetsActive) {
        CScript pqOnly;
        if (!BuildPQOnlyAssetScript(scriptTransferOwnerAsset,
                                    ownerReturnProgram, pqOnly, nOwnerReturnVersion)) {
            error = std::make_pair(RPC_WALLET_ERROR,
                "Could not construct protected owner-token return");
            return false;
        }
        scriptTransferOwnerAsset = std::move(pqOnly);
    }

    if (asset_type == AssetType::RESTRICTED) {
        // If we are changing the verifier string, check to make sure the new address meets the new verifier string rules
        if (verifier_string) {
            if (reissueAsset.nAmount > 0) {
                std::string strError = "";
                ErrorReport report;
                if (!ContextualCheckVerifierString(passets, *verifier_string,
                                                   EncodeDestination(assetDestination), strError, &report)) {
                    error = std::make_pair(RPC_INVALID_PARAMETER, strError);
                    return false;
                }
            } else {
                // If we aren't adding any assets but we are changing the verifier string, Check to make sure the verifier string parses correctly
                std::string strError = "";
                if (!ContextualCheckVerifierString(passets, *verifier_string, "", strError)) {
                    error = std::make_pair(RPC_INVALID_PARAMETER, strError);
                    return false;
                }
            }
        } else {
            // If the user is reissuing more assets, and they aren't changing the verifier string, check it against the current verifier string
            if (reissueAsset.nAmount > 0) {
                CNullAssetTxVerifierString verifier;
                if (!passets->GetAssetVerifierStringIfExists(reissueAsset.strName, verifier)) {
                    error = std::make_pair(RPC_DATABASE_ERROR, "Failed to get the assets cache pointer");
                    return false;
                }

                std::string strError = "";
                if (!ContextualCheckVerifierString(passets, verifier.verifier_string,
                                                   EncodeDestination(assetDestination), strError)) {
                    error = std::make_pair(RPC_INVALID_PARAMETER, strError);
                    return false;
                }
            }
        }

        // Every restricted asset issuance must have a verifier string
        if (verifier_string) {
            // Create the asset null data transaction that will get added to the issue transaction
            CScript verifierScript;
            CNullAssetTxVerifierString verifier(*verifier_string);
            verifier.ConstructTransaction(verifierScript);

            CRecipient rec = {verifierScript, 0, false};
            vecSend.push_back(rec);
        }
    }

    // Get the script for the burn address
    CScript scriptPubKeyBurn = GetScriptForDestination(DecodeDestination(GetParams().ReissueAssetBurnAddress()));

    // Create and send the transaction
    CRecipient recipient = {scriptPubKeyBurn, burnAmount, fSubtractFeeFromAmount};
    CRecipient recipient2 = {scriptTransferOwnerAsset, 0, fSubtractFeeFromAmount};
    vecSend.push_back(recipient);
    vecSend.push_back(recipient2);
    if (!pwallet->CreateTransactionWithReissueAsset(vecSend, wtxNew, reservekey, nFeeRequired, nChangePosRet, strTxError, coinControl, reissueAsset, assetDestination)) {
        if (!fSubtractFeeFromAmount && burnAmount + nFeeRequired > curBalance)
            strTxError = strprintf("Error: This transaction requires a transaction fee of at least %s", FormatMoney(nFeeRequired));
        error = std::make_pair(RPC_WALLET_ERROR, strTxError);
        return false;
    }
    return true;
}


// nullAssetTxData -> Use this for freeze/unfreeze an address or adding a qualifier to an address
// nullGlobalRestrictionData -> Use this to globally freeze/unfreeze a restricted asset.
bool CreateTransferAssetTransaction(CWallet* pwallet, const CCoinControl& coinControl, const std::vector< std::pair<CAssetTransfer, std::string> >vTransfers, const std::string& changeAddress, std::pair<int, std::string>& error, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRequired, std::vector<std::pair<CNullAssetTxData, std::string> >* nullAssetTxData, std::vector<CNullAssetTxData>* nullGlobalRestrictionData)
{
    bool pqAssetsActive;
    {
        LOCK(cs_main);
        const int activationHeight = GetPQAssetActivationHeightForPrev(chainActive.Tip(), GetParams().GetConsensus());
        pqAssetsActive = activationHeight >= 0 && chainActive.Height() + 1 >= activationHeight;
    }

    // Initialize Values for transaction
    std::string strTxError;
    std::vector<CRecipient> vecSend;
    int nChangePosRet = -1;
    bool fSubtractFeeFromAmount = false;
    CCoinControl selectedCoinControl = coinControl;

    if (!boost::get<CNoDestination>(&coinControl.assetDestChange) &&
        !IsSupportedAssetDestination(coinControl.assetDestChange)) {
        error = std::make_pair(
            RPC_INVALID_ADDRESS_OR_KEY,
            "Ravencoin asset change requires a legacy P2PKH address; RIP-25 witness-v2 destinations protect native RVN only");
        return false;
    }

    // Check for a balance before processing transfers
    CAmount curBalance = pwallet->GetBalance();
    if (curBalance == 0) {
        error = std::make_pair(RPC_WALLET_INSUFFICIENT_FUNDS, std::string("This wallet doesn't contain any RVN, transfering an asset requires a network fee"));
        return false;
    }

    // Check for peers and connections
    if (pwallet->GetBroadcastTransactions() && !g_connman) {
        error = std::make_pair(RPC_CLIENT_P2P_DISABLED, "Error: Peer-to-peer functionality missing or disabled");
        return false;
    }

    // Loop through all transfers and create scriptpubkeys for them
    for (auto transfer : vTransfers) {
        std::string address = transfer.second;
        std::string asset_name = transfer.first.strName;
        std::string message = transfer.first.message;
        CAmount nAmount = transfer.first.nAmount;
        int64_t expireTime = transfer.first.nExpireTime;

        CTxDestination assetDestination = DecodeDestination(address);
        uint256 pqProgram;
        int nHolderVersion = 2;
        if (pqAssetsActive) {
            CKeyID classicalKey;
            if (!DecodeProtectedAssetDestination(address, classicalKey, pqProgram, nHolderVersion)) {
                error = std::make_pair(RPC_INVALID_ADDRESS_OR_KEY,
                    "Active PQ asset transfer requires a canonical PQ-only asset destination");
                return false;
            }
            assetDestination = classicalKey;
        } else if (!CheckSupportedAssetAddress(address, error)) {
            return false;
        }
        const std::string classicalAddress = EncodeDestination(assetDestination);
        auto currentActiveAssetCache = GetCurrentAssetCache();
        if (!currentActiveAssetCache) {
            error = std::make_pair(RPC_DATABASE_ERROR, std::string("passets isn't initialized"));
            return false;
        }

        if (!VerifyWalletHasAsset(pwallet, asset_name, error)) // Sets error if it fails
            return false;

        // If it is an ownership transfer, make a quick check to make sure the amount is 1
        if (IsAssetNameAnOwner(asset_name)) {
            if (nAmount != OWNER_ASSET_AMOUNT) {
                error = std::make_pair(RPC_INVALID_PARAMS, std::string(
                        _("When transferring an 'Ownership Asset' the amount must always be 1. Please try again with the amount of 1")));
                return false;
            }
        }

        // If the asset is a restricted asset, check the verifier script
        if(IsAssetNameAnRestricted(asset_name)) {
            std::string strError = "";

            // Check for global restriction
            if (passets->CheckForGlobalRestriction(transfer.first.strName, true)) {
                error = std::make_pair(RPC_INVALID_PARAMETER, _("Unable to transfer restricted asset, this restricted asset has been globally frozen"));
                return false;
            }

            if (!transfer.first.ContextualCheckAgainstVerifyString(
                    passets, nHolderVersion == 4 ? address : classicalAddress, strError)) {
                error = std::make_pair(RPC_INVALID_PARAMETER, strError);
                return false;
            }

            if (!coinControl.assetDestChange.empty()) {
                std::string change_address = EncodeDestination(coinControl.assetDestChange);
                // If this is a transfer of a restricted asset, check the destination address against the verifier string
                CNullAssetTxVerifierString verifier;
                if (!passets->GetAssetVerifierStringIfExists(asset_name, verifier)) {
                    error = std::make_pair(RPC_DATABASE_ERROR, _("Unable to get restricted assets verifier string. Database out of sync. Reindex required"));
                    return false;
                }

                if (!ContextualCheckVerifierString(passets, verifier.verifier_string, change_address, strError)) {
                    error = std::make_pair(RPC_DATABASE_ERROR, std::string(_("Change address can not be sent to because it doesn't have the correct qualifier tags ") + strError));
                    return false;
                }
            }
        }

        // Get the script for the burn address
        CScript scriptPubKey = GetScriptForDestination(assetDestination);

        // Update the scriptPubKey with the transfer asset information
        CAssetTransfer assetTransfer(asset_name, nAmount, message, expireTime);
        assetTransfer.ConstructTransaction(scriptPubKey);
        if (pqAssetsActive) {
            CScript pqOnly;
            if (!BuildPQOnlyAssetScript(scriptPubKey, pqProgram, pqOnly, nHolderVersion)) {
                error = std::make_pair(RPC_TRANSACTION_ERROR,
                    "Could not construct a canonical PQ asset transfer output");
                return false;
            }
            scriptPubKey = std::move(pqOnly);
        }

        CRecipient recipient = {scriptPubKey, 0, fSubtractFeeFromAmount};
        vecSend.push_back(recipient);
    }

    // If assetTxData is not nullptr, the user wants to add some OP_RVN_ASSET data transactions into the transaction
    if (nullAssetTxData) {
        std::string strError = "";
        int nAddTagCount = 0;
        for (auto pair : *nullAssetTxData) {

            const CTxDestination nullDestination = DecodeDestination(pair.second);
            if (!IsValidDestination(nullDestination)) {
                error = std::make_pair(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Raven address: ") + pair.second);
                return false;
            }
            if (!IsSupportedNullAssetDestination(nullDestination)) {
                error = std::make_pair(
                    RPC_INVALID_ADDRESS_OR_KEY,
                    "Ravencoin asset tag and freeze operations do not support RIP-25 witness-v2 destinations");
                return false;
            }

            if (IsAssetNameAQualifier(pair.first.asset_name)) {
                if (!VerifyQualifierChange(*passets, pair.first, pair.second, strError)) {
                    error = std::make_pair(RPC_INVALID_REQUEST, strError);
                    return false;
                }
                if (pair.first.flag == (int)QualifierType::ADD_QUALIFIER)
                    nAddTagCount++;
            } else if (IsAssetNameAnRestricted(pair.first.asset_name)) {
                if (!VerifyRestrictedAddressChange(*passets, pair.first, pair.second, strError)) {
                    error = std::make_pair(RPC_INVALID_REQUEST, strError);
                    return false;
                }
            }

            CScript dataScript = GetScriptForNullAssetDataDestination(nullDestination);
            pair.first.ConstructTransaction(dataScript);

            CRecipient recipient = {dataScript, 0, false};
            vecSend.push_back(recipient);
        }

        // Add the burn recipient for adding tags to addresses
        if (nAddTagCount) {
            CScript addTagBurnScript = GetScriptForDestination(DecodeDestination(GetBurnAddress(AssetType::NULL_ADD_QUALIFIER)));
            CRecipient addTagBurnRecipient = {addTagBurnScript, GetBurnAmount(AssetType::NULL_ADD_QUALIFIER) * nAddTagCount, false};
            vecSend.push_back(addTagBurnRecipient);
        }
    }

    // nullGlobalRestiotionData, the user wants to add OP_RVN_ASSET OP_RVN_ASSET OP_RVN_ASSETS data transaction to the transaction
    if (nullGlobalRestrictionData) {
        std::string strError = "";
        for (auto dataObject : *nullGlobalRestrictionData) {

            if (!VerifyGlobalRestrictedChange(*passets, dataObject, strError)) {
                error = std::make_pair(RPC_INVALID_REQUEST, strError);
                return false;
            }

            CScript dataScript;
            dataObject.ConstructGlobalRestrictionTransaction(dataScript);
            CRecipient recipient = {dataScript, 0, false};
            vecSend.push_back(recipient);
        }
    }

    // Administrative commands spend one protected authority outpoint. Pin
    // that outpoint to a funded matching native PQ anchor before coin selection.
    if (pqAssetsActive && (nullAssetTxData || nullGlobalRestrictionData)) {
        if (vTransfers.size() != 1) {
            error = std::make_pair(RPC_INVALID_PARAMETER,
                "Active PQ administrative operation requires one authority transfer");
            return false;
        }
        CTxDestination authorityDestination;
        uint256 authorityProgram;
        if (!SelectProtectedAssetReturn(pwallet, vTransfers.front().first.strName,
                                        authorityDestination, authorityProgram,
                                        error, &selectedCoinControl))
            return false;
    }

    // Create and send the transaction
    if (!pwallet->CreateTransactionWithTransferAsset(vecSend, wtxNew, reservekey, nFeeRequired, nChangePosRet, strTxError, selectedCoinControl)) {
        if (!fSubtractFeeFromAmount && nFeeRequired > curBalance) {
            error = std::make_pair(RPC_WALLET_ERROR, strprintf("Error: This transaction requires a transaction fee of at least %s", FormatMoney(nFeeRequired)));
            return false;
        }
        error = std::make_pair(RPC_TRANSACTION_ERROR, strTxError);
        return false;
    }
    return true;
}

bool SendAssetTransaction(CWallet* pwallet, CWalletTx& transaction, CReserveKey& reserveKey, std::pair<int, std::string>& error, std::string& txid)
{
    CValidationState state;
    if (!pwallet->CommitTransaction(transaction, reserveKey, g_connman.get(), state)) {
        error = std::make_pair(RPC_WALLET_ERROR, strprintf("Error: The transaction was rejected! Reason given: %s", GetAssetTransactionErrorMessage(state)));
        return false;
    }

    txid = transaction.GetHash().GetHex();
    return true;
}

bool VerifyWalletHasAsset(CWallet* pwallet, const std::string& asset_name, std::pair<int, std::string>& pairError)
{
    if (!pwallet) {
        pairError = std::make_pair(RPC_WALLET_ERROR, strprintf("Wallet not found. Can't verify if it contains: %s", asset_name));
        return false;
    }

    std::vector<COutput> vCoins;
    std::map<std::string, std::vector<COutput> > mapAssetCoins;
    pwallet->AvailableAssets(mapAssetCoins);

    if (mapAssetCoins.count(asset_name))
        return true;

    pairError = std::make_pair(RPC_INVALID_REQUEST, strprintf("Wallet doesn't have asset: %s", asset_name));
    return false;
}

#endif

// Return true if the amount is valid with the units passed in
bool CheckAmountWithUnits(const CAmount& nAmount, const int8_t nUnits)
{
    return nAmount % int64_t(pow(10, (MAX_UNIT - nUnits))) == 0;
}

bool CheckEncoded(const std::string& hash, std::string& strError, const TxAssetDeploymentContext* pAssetContext) {
    std::string encodedStr = EncodeAssetData(hash);
    if (encodedStr.substr(0, 2) == "Qm" && encodedStr.size() == 46) {
        return true;
    }

    if (pAssetContext ? pAssetContext->fMessagesDeployed : AreMessagesDeployed()) {
        if (IsHex(encodedStr) && encodedStr.length() == 64) {
            return true;
        }
    }

    strError = _("Invalid parameter: ipfs_hash is not valid, or txid hash is not the right length");

    return false;
}

void GetTxOutAssetTypes(const std::vector<CTxOut>& vout, int& issues, int& reissues, int& transfers, int& owners)
{
    for (auto out: vout) {
        int type;
        bool fIsOwner;
        if (out.scriptPubKey.IsAssetScript(type, fIsOwner)) {
            if (type == TX_NEW_ASSET && !fIsOwner)
                issues++;
            else if (type == TX_NEW_ASSET && fIsOwner)
                owners++;
            else if (type == TX_TRANSFER_ASSET)
                transfers++;
            else if (type == TX_REISSUE_ASSET)
                reissues++;
        }
    }
}

bool CheckMineableTransactionShape(const CTransaction& tx, std::string& strError)
{
    int nMineable = 0;
    for (const auto& out : tx.vout) {
        if (IsScriptIssueMineableAsset(out.scriptPubKey) || IsScriptReissueMineableAsset(out.scriptPubKey))
            nMineable++;
    }
    if (nMineable == 0)
        return true;
    if (nMineable > 1) {
        strError = "bad-txns-mineable-multiple-data-outputs";
        return false;
    }

    int nIssues = 0, nReissues = 0, nTransfers = 0, nOwners = 0;
    GetTxOutAssetTypes(tx.vout, nIssues, nReissues, nTransfers, nOwners);
    if (nIssues > 0 || nReissues > 0 || nOwners > 0) {
        strError = "bad-txns-mineable-mixed-asset-operation";
        return false;
    }
    return true;
}

bool ParseAssetScript(CScript scriptPubKey, uint160 &hashBytes, std::string &assetName, CAmount &assetAmount, const TxAssetDeploymentContext* pAssetContext) {
    int nType;
    bool fIsOwner;
    int _nStartingPoint;
    std::string _strAddress;
    bool isAsset = false;
    if (scriptPubKey.IsAssetScript(nType, fIsOwner, _nStartingPoint)) {
        if (nType == TX_NEW_ASSET) {
            if (fIsOwner) {
                if (OwnerAssetFromScript(scriptPubKey, assetName, _strAddress)) {
                    assetAmount = OWNER_ASSET_AMOUNT;
                    isAsset = true;
                } else {
                    LogPrintf("%s : Couldn't get new owner asset from script: %s", __func__, HexStr(scriptPubKey));
                }
            } else {
                CNewAsset asset;
                if (AssetFromScript(scriptPubKey, asset, _strAddress)) {
                    assetName = asset.strName;
                    assetAmount = asset.nAmount;
                    isAsset = true;
                } else {
                    LogPrintf("%s : Couldn't get new asset from script: %s", __func__, HexStr(scriptPubKey));
                }
            }
        } else if (nType == TX_REISSUE_ASSET) {
            CReissueAsset asset;
            if (ReissueAssetFromScript(scriptPubKey, asset, _strAddress)) {
                assetName = asset.strName;
                assetAmount = asset.nAmount;
                isAsset = true;
            } else {
                LogPrintf("%s : Couldn't get reissue asset from script: %s", __func__, HexStr(scriptPubKey));
            }
        } else if (nType == TX_TRANSFER_ASSET) {
            CAssetTransfer asset;
            if (TransferAssetFromScript(scriptPubKey, asset, _strAddress, pAssetContext ? pAssetContext->fTransferScriptsSizeDeployed : AreTransferScriptsSizeDeployed())) {
                assetName = asset.strName;
                assetAmount = asset.nAmount;
                isAsset = true;
            } else {
                LogPrintf("%s : Couldn't get transfer asset from script: %s", __func__, HexStr(scriptPubKey));
            }
        } else {
            LogPrintf("%s : Unsupported asset type: %s", __func__, nType);
        }
    } else {
//        LogPrintf("%s : Found no asset in script: %s", __func__, HexStr(scriptPubKey));
    }
    if (isAsset) {
//        LogPrintf("%s : Found assets in script at address %s : %s (%s)", __func__, _strAddress, assetName, assetAmount);
        hashBytes = uint160(std::vector <unsigned char>(scriptPubKey.begin()+3, scriptPubKey.begin()+23));
        return true;
    }
    return false;
}

CNullAssetTxData::CNullAssetTxData(const std::string &strAssetname, const int8_t &nFlag)
{
    SetNull();
    this->asset_name = strAssetname;
    this->flag = nFlag;
}

bool CNullAssetTxData::IsValid(std::string &strError, CAssetsCache &assetCache, bool fForceCheckPrimaryAssetExists) const
{
    AssetType type;
    if (!IsAssetNameValid(asset_name, type)) {
        strError = _("Asset name is not valid");
        return false;
    }

    if (type != AssetType::QUALIFIER && type != AssetType::SUB_QUALIFIER && type != AssetType::RESTRICTED) {
        strError = _("Asset must be a qualifier, sub qualifier, or a restricted asset");
        return false;
    }

    if (flag != 0 && flag != 1) {
        strError = _("Flag must be 1 or 0");
        return false;
    }

    if (fForceCheckPrimaryAssetExists) {
        if (!assetCache.CheckIfAssetExists(asset_name)) {
            strError = _("Asset doesn't exist: ") + asset_name;
            return false;
        }
    }

    return true;
}

void CNullAssetTxData::ConstructTransaction(CScript &script) const
{
    CDataStream ssAssetTxData(SER_NETWORK, PROTOCOL_VERSION);
    ssAssetTxData << *this;

    std::vector<unsigned char> vchMessage;
    vchMessage.insert(vchMessage.end(), ssAssetTxData.begin(), ssAssetTxData.end());
    script << ToByteVector(vchMessage);
}

void CNullAssetTxData::ConstructGlobalRestrictionTransaction(CScript &script) const
{
    CDataStream ssAssetTxData(SER_NETWORK, PROTOCOL_VERSION);
    ssAssetTxData << *this;

    std::vector<unsigned char> vchMessage;
    vchMessage.insert(vchMessage.end(), ssAssetTxData.begin(), ssAssetTxData.end());
    script << OP_RVN_ASSET << OP_RESERVED << OP_RESERVED << ToByteVector(vchMessage);
}

CNullAssetTxVerifierString::CNullAssetTxVerifierString(const std::string &verifier)
{
    SetNull();
    this->verifier_string = verifier;
}

void CNullAssetTxVerifierString::ConstructTransaction(CScript &script) const
{
    CDataStream ssAssetTxData(SER_NETWORK, PROTOCOL_VERSION);
    ssAssetTxData << *this;

    std::vector<unsigned char> vchMessage;
    vchMessage.insert(vchMessage.end(), ssAssetTxData.begin(), ssAssetTxData.end());
    script << OP_RVN_ASSET << OP_RESERVED << ToByteVector(vchMessage);
}

bool CAssetsCache::GetAssetVerifierStringIfExists(const std::string &name, CNullAssetTxVerifierString& verifierString, bool fSkipTempCache)
{

    if (fSkipTempCache && pVerifyDBPreBlockCache)
        return pVerifyDBPreBlockCache->GetAssetVerifierStringIfExists(name, verifierString);

    CAssetsCache* passets = GetParentCache();

    /** There are circumstances where a blocks transactions could be changing an assets verifier string, While at the
     * same time a transaction is added to the same block that is trying to transfer the assets who verifier string is
     * changing.
     * Depending on the ordering of these two transactions. The verifier string used to verify the validity of the
     * transaction could be different.
     * To fix this all restricted asset transfer validation checks will use only the latest connect block tips caches
     * and databases to validate it. This allows for asset transfers and verify string change transactions to be added in the same block
     * without failing validation
    **/

    // Create objects that will be used to check the dirty cache
    CAssetCacheRestrictedVerifiers tempCacheVerifier {name, ""};

    auto setIterator = setNewRestrictedVerifierToRemove.find(tempCacheVerifier);
    // Check the dirty caches first and see if it was recently added or removed
    if (!fSkipTempCache && setIterator != setNewRestrictedVerifierToRemove.end()) {
        if (setIterator->fUndoingRessiue) {
            verifierString.verifier_string = setIterator->verifier;
            return true;
        }
        return false;
    }

    setIterator = setNewRestrictedVerifierToAdd.find(tempCacheVerifier);
    if (fVerifyDBHistoricalReplay && !fSkipTempCache && setIterator != setNewRestrictedVerifierToAdd.end()) {
        verifierString.verifier_string = setIterator->verifier;
        return true;
    }

    setIterator = passets->setNewRestrictedVerifierToRemove.find(tempCacheVerifier);
    // Check the dirty caches first and see if it was recently added or removed
    if (setIterator != passets->setNewRestrictedVerifierToRemove.end()) {
        if (setIterator->fUndoingRessiue) {
            verifierString.verifier_string = setIterator->verifier;
            return true;
        }
        return false;
    }

    setIterator = setNewRestrictedVerifierToAdd.find(tempCacheVerifier);
    if (!fSkipTempCache && setIterator != setNewRestrictedVerifierToAdd.end()) {
        verifierString.verifier_string = setIterator->verifier;
        return true;
    }

    setIterator = passets->setNewRestrictedVerifierToAdd.find(tempCacheVerifier);
    if (setIterator != passets->setNewRestrictedVerifierToAdd.end()) {
        verifierString.verifier_string = setIterator->verifier;
        return true;
    }

    // Check the cache, if it doesn't exist in the cache. Try and read it from database
    if (passetsVerifierCache) {
        if (passetsVerifierCache->Exists(name)) {
            verifierString = passetsVerifierCache->Get(name);
            return true;
        }
    }

    if (prestricteddb) {
        std::string verifier;
        if (prestricteddb->ReadVerifier(name, verifier)) {
            verifierString.verifier_string = verifier;
            if (passetsVerifierCache)
                passetsVerifierCache->Put(name, verifierString);
            return true;
        }
    }

    return false;
}

bool CAssetsCache::CheckForAddressQualifierExact(const std::string& qualifierName, const std::string& address,
                                                  bool skipTempCache)
{
    CAssetsCache* passets = GetParentCache();
    CAssetCacheQualifierAddress key(qualifierName, address, QualifierType::ADD_QUALIFIER);
    auto it = setNewQualifierAddressToRemove.find(key);
    if (!skipTempCache && it != setNewQualifierAddressToRemove.end())
        return it->type == QualifierType::REMOVE_QUALIFIER;

    // VerifyDB's reconstructed state is local and must override the live tip.
    it = setNewQualifierAddressToAdd.find(key);
    if (fVerifyDBHistoricalReplay && !skipTempCache && it != setNewQualifierAddressToAdd.end())
        return it->type == QualifierType::ADD_QUALIFIER;

    it = passets->setNewQualifierAddressToRemove.find(key);
    if (it != passets->setNewQualifierAddressToRemove.end())
        return it->type == QualifierType::REMOVE_QUALIFIER;

    it = setNewQualifierAddressToAdd.find(key);
    if (!skipTempCache && it != setNewQualifierAddressToAdd.end())
        return it->type == QualifierType::ADD_QUALIFIER;

    it = passets->setNewQualifierAddressToAdd.find(key);
    if (it != passets->setNewQualifierAddressToAdd.end())
        return it->type == QualifierType::ADD_QUALIFIER;

    if (passetsQualifierCache && passetsQualifierCache->Exists(key.GetHash().GetHex()))
        return true;

    if (prestricteddb && prestricteddb->ReadAddressQualifier(address, qualifierName)) {
        if (passetsQualifierCache)
            passetsQualifierCache->Put(key.GetHash().GetHex(), 1);
        return true;
    }

    return false;
}

bool CAssetsCache::CheckForAddressQualifier(const std::string &qualifier_name, const std::string& address, bool fSkipTempCache)
{
    if (fSkipTempCache && pVerifyDBPreBlockCache)
        return pVerifyDBPreBlockCache->CheckForAddressQualifier(qualifier_name, address);

    CAssetsCache* passets = GetParentCache();

    // Restricted transfers deliberately skip changes made within their own
    // block. The historical parent retains that rule during VerifyDB.
    if (CheckForAddressQualifierExact(qualifier_name, address, fSkipTempCache))
        return true;
    if (IsAssetNameASubQualifier(qualifier_name))
        return false;

    // A root qualifier is true if any active subqualifier is present. The
    // database can contain a subtag that a dirty cache has since removed, so
    // each candidate must be checked against the exact-tag overlay.
    const CAssetCacheRootQualifierChecker rootKey(qualifier_name, address);
    auto local = mapRootQualifierAddressesAdd.find(rootKey);
    if (!fSkipTempCache && local != mapRootQualifierAddressesAdd.end()) {
        for (const auto& subQualifier : local->second) {
            if (CheckForAddressQualifierExact(subQualifier, address, fSkipTempCache))
                return true;
        }
    }
    auto global = passets->mapRootQualifierAddressesAdd.find(rootKey);
    if (global != passets->mapRootQualifierAddressesAdd.end()) {
        for (const auto& subQualifier : global->second) {
            if (CheckForAddressQualifierExact(subQualifier, address, fSkipTempCache))
                return true;
        }
    }

    return prestricteddb && prestricteddb->AnyAddressSubQualifier(
        address, qualifier_name, [&](const std::string& subQualifier) {
            return CheckForAddressQualifierExact(subQualifier, address, fSkipTempCache);
        });
}


bool CAssetsCache::CheckForAssetSpendRestriction(const std::string& name, const CTxDestination& destination,
                                                 bool assetAuthActive)
{
    // RIP-25 P2AH identities are 32 bytes (witness v4) and have no 20-byte
    // legacy twin, so restrictions are checked on the exact destination.
    return CheckForAddressRestriction(name, EncodeDestination(destination), true);
}

bool CAssetsCache::CheckForAddressRestriction(const std::string &restricted_name, const std::string& address, bool fSkipTempCache)
{
    if (fSkipTempCache && pVerifyDBPreBlockCache)
        return pVerifyDBPreBlockCache->CheckForAddressRestriction(restricted_name, address);

    CAssetsCache* passets = GetParentCache();

    /** There are circumstances where a blocks transactions could be removing or adding a restriction to an address,
     * While at the same time a transaction is added to the same block that is trying to transfer from that address.
     * Depending on the ordering of these two transactions. The address restriction database used to verify the validity of the
     * transactions could be different.
     * To fix this all restricted asset transfer validation checks will use only the latest connect block tips caches
     * and databases to validate it. This allows for asset transfers and address restriction transactions to be added in the same block
     * without failing validation
    **/

    // Create cache object that will be used to check the dirty caches (type, doesn't matter in this search)
    CAssetCacheRestrictedAddress cachedRestrictedAddress(restricted_name, address, RestrictedType::FREEZE_ADDRESS);

    // Check the dirty caches first and see if it was recently added or removed
    auto setIterator = setNewRestrictedAddressToRemove.find(cachedRestrictedAddress);
    if (!fSkipTempCache && setIterator != setNewRestrictedAddressToRemove.end()) {
        // Undoing a unfreeze, means that we are adding back a freeze
        return setIterator->type == RestrictedType::UNFREEZE_ADDRESS;
    }

    setIterator = setNewRestrictedAddressToAdd.find(cachedRestrictedAddress);
    if (fVerifyDBHistoricalReplay && !fSkipTempCache && setIterator != setNewRestrictedAddressToAdd.end())
        return setIterator->type == RestrictedType::FREEZE_ADDRESS;

    setIterator = passets->setNewRestrictedAddressToRemove.find(cachedRestrictedAddress);
    if (setIterator != passets->setNewRestrictedAddressToRemove.end()) {
        // Undoing a unfreeze, means that we are adding back a freeze
        return setIterator->type == RestrictedType::UNFREEZE_ADDRESS;
    }

    setIterator = setNewRestrictedAddressToAdd.find(cachedRestrictedAddress);
    if (!fSkipTempCache && setIterator != setNewRestrictedAddressToAdd.end()) {
        // Return true if we are freezing the address
        return setIterator->type == RestrictedType::FREEZE_ADDRESS;
    }

    setIterator = passets->setNewRestrictedAddressToAdd.find(cachedRestrictedAddress);
    if (setIterator != passets->setNewRestrictedAddressToAdd.end()) {
        // Return true if we are freezing the address
        return setIterator->type == RestrictedType::FREEZE_ADDRESS;
    }

    // Check the cache, if it doesn't exist in the cache. Try and read it from database
    if (passetsRestrictionCache) {
        if (passetsRestrictionCache->Exists(cachedRestrictedAddress.GetHash().GetHex())) {
            return true;
        }
    }

    if (prestricteddb) {
        if (prestricteddb->ReadRestrictedAddress(address, restricted_name)) {
            if (passetsRestrictionCache) {
                passetsRestrictionCache->Put(cachedRestrictedAddress.GetHash().GetHex(), 1);
            }
            return true;
        }
    }

    return false;
}

bool CAssetsCache::CheckForGlobalRestriction(const std::string &restricted_name, bool fSkipTempCache)
{
    if (fSkipTempCache && pVerifyDBPreBlockCache)
        return pVerifyDBPreBlockCache->CheckForGlobalRestriction(restricted_name);

    CAssetsCache* passets = GetParentCache();

    /** There are circumstances where a blocks transactions could be freezing all asset transfers. While at
     * the same time a transaction is added to the same block that is trying to transfer the same asset that is being
     * frozen.
     * Depending on the ordering of these two transactions. The global restriction database used to verify the validity of the
     * transactions could be different.
     * To fix this all restricted asset transfer validation checks will use only the latest connect block tips caches
     * and databases to validate it. This allows for asset transfers and global restriction transactions to be added in the same block
     * without failing validation
    **/

    // Create cache object that will be used to check the dirty caches (type, doesn't matter in this search)
    CAssetCacheRestrictedGlobal cachedRestrictedGlobal(restricted_name, RestrictedType::GLOBAL_FREEZE);

    // Check the dirty caches first and see if it was recently added or removed
    auto setIterator = setNewRestrictedGlobalToRemove.find(cachedRestrictedGlobal);
    if (!fSkipTempCache && setIterator != setNewRestrictedGlobalToRemove.end()) {
        // Undoing a removal of a global unfreeze, means that is will become frozen
        return setIterator->type == RestrictedType::GLOBAL_UNFREEZE;
    }

    setIterator = setNewRestrictedGlobalToAdd.find(cachedRestrictedGlobal);
    if (fVerifyDBHistoricalReplay && !fSkipTempCache && setIterator != setNewRestrictedGlobalToAdd.end())
        return setIterator->type == RestrictedType::GLOBAL_FREEZE;

    setIterator = passets->setNewRestrictedGlobalToRemove.find(cachedRestrictedGlobal);
    if (setIterator != passets->setNewRestrictedGlobalToRemove.end()) {
        // Undoing a removal of a global unfreeze, means that is will become frozen
        return setIterator->type == RestrictedType::GLOBAL_UNFREEZE;
    }

    setIterator = setNewRestrictedGlobalToAdd.find(cachedRestrictedGlobal);
    if (!fSkipTempCache && setIterator != setNewRestrictedGlobalToAdd.end()) {
        // Return true if we are adding a freeze command
        return setIterator->type == RestrictedType::GLOBAL_FREEZE;
    }

    setIterator = passets->setNewRestrictedGlobalToAdd.find(cachedRestrictedGlobal);
    if (setIterator != passets->setNewRestrictedGlobalToAdd.end()) {
        // Return true if we are adding a freeze command
        return setIterator->type == RestrictedType::GLOBAL_FREEZE;
    }

    // Check the cache, if it doesn't exist in the cache. Try and read it from database
    if (passetsGlobalRestrictionCache) {
        if (passetsGlobalRestrictionCache->Exists(cachedRestrictedGlobal.assetName)) {
            return true;
        }
    }

    if (prestricteddb) {
        if (prestricteddb->ReadGlobalRestriction(restricted_name)) {
            if (passetsGlobalRestrictionCache)
                passetsGlobalRestrictionCache->Put(cachedRestrictedGlobal.assetName, 1);
            return true;
        }
    }

    return false;
}

void ExtractVerifierStringQualifiers(const std::string& verifier, std::set<std::string>& qualifiers)
{
    std::string s(verifier);

    std::regex regexSearch = std::regex(R"([A-Z0-9_.]+)");
    std::smatch match;

    while (std::regex_search(s,match,regexSearch)) {
        for (auto str : match)
            qualifiers.insert(str);
        s = match.suffix().str();
    }
}

std::string GetStrippedVerifierString(const std::string& verifier)
{
    // Remove all white spaces from the verifier string
    std::string str_without_whitespaces = LibBoolEE::removeWhitespaces(verifier);

    // Remove all '#' from the verifier string
    std::string str_without_qualifier_tags = LibBoolEE::removeCharacter(str_without_whitespaces, QUALIFIER_CHAR);

    return str_without_qualifier_tags;
}

bool CheckVerifierString(const std::string& verifier, std::set<std::string>& setFoundQualifiers, std::string& strError, ErrorReport* errorReport)
{
    // If verifier string is true, always return true
    if (verifier == "true") {
        return true;
    }

    // If verifier string is empty, return false
    if (verifier.empty()) {
        strError = _("Verifier string can not be empty. To default to true, use \"true\"");
        if (errorReport) {
            errorReport->type = ErrorReport::ErrorType::EmptyString;
            errorReport->strDevData = "bad-txns-null-verifier-empty";
        }
        return false;
    }

    // Remove all white spaces, and # from the string as this is how it will be stored in database, and in the script
    std::string strippedVerifier = GetStrippedVerifierString(verifier);

    // Check the stripped size to make sure it isn't over 80
    if (strippedVerifier.length() > 80){
        strError = _("Verifier string has length greater than 80 after whitespaces and '#' are removed");
        if (errorReport) {
            errorReport->type = ErrorReport::ErrorType::LengthToLarge;
            errorReport->strDevData = "bad-txns-null-verifier-length-greater-than-max-length";
            errorReport->vecUserData.emplace_back(strippedVerifier);
        }
        return false;
    }

    // Extract the qualifiers from the verifier string
    ExtractVerifierStringQualifiers(strippedVerifier, setFoundQualifiers);

    // Create an object that stores if an address contains a qualifier
    LibBoolEE::Vals vals;

    // If the check address is empty

    // set all qualifiers in the verifier to true
    for (auto qualifier : setFoundQualifiers) {

        std::string edited_qualifier;

        // Qualifer string was stripped above, so we need to add back the #
        edited_qualifier = QUALIFIER_CHAR + qualifier;

        if (!IsQualifierNameValid(edited_qualifier)) {
            strError = "bad-txns-null-verifier-invalid-asset-name-" + qualifier;
            if (errorReport) {
                errorReport->type = ErrorReport::ErrorType::InvalidQualifierName;
                errorReport->vecUserData.emplace_back(edited_qualifier);
                errorReport->strDevData = "bad-txns-null-verifier-invalid-asset-name-" + qualifier;
            }
            return false;
        }

        vals.insert(std::make_pair(qualifier, true));
    }

    try {
        LibBoolEE::resolve(verifier, vals, errorReport);
        return true;
    } catch (const std::runtime_error& run_error) {
        if (errorReport) {
            if (errorReport->type == ErrorReport::ErrorType::NotSetError) {
                errorReport->type = ErrorReport::ErrorType::InvalidSyntax;
                errorReport->vecUserData.emplace_back(run_error.what());
                errorReport->strDevData = "bad-txns-null-verifier-failed-syntax-check";
            }
        }
        strError = "bad-txns-null-verifier-failed-syntax-check";
        return error("%s : Verifier string failed to resolve. Please check string syntax - exception: %s\n", __func__, run_error.what());
    }
}

bool VerifyNullAssetDataFlag(const int& flag, std::string& strError)
{
    // Check the flag
    if (flag != 0 && flag != 1) {
        strError = "bad-txns-null-data-flag-must-be-0-or-1";
        return false;
    }

    return true;
}

bool VerifyQualifierChange(CAssetsCache& cache, const CNullAssetTxData& data, const std::string& address, std::string& strError)
{
    // Check the flag
    if (!VerifyNullAssetDataFlag(data.flag, strError))
        return false;

    // Check to make sure we only allow changes to the current status
    bool fHasQualifier = cache.CheckForAddressQualifier(data.asset_name, address, true);
    QualifierType type = data.flag ? QualifierType::ADD_QUALIFIER : QualifierType::REMOVE_QUALIFIER;
    if (type == QualifierType::ADD_QUALIFIER) {
        if (fHasQualifier) {
            strError = "bad-txns-null-data-add-qualifier-when-already-assigned";
            return false;
        }
    } else if (type == QualifierType::REMOVE_QUALIFIER) {
        if (!fHasQualifier) {
            strError = "bad-txns-null-data-removing-qualifier-when-not-assigned";
            return false;
        }
    }

    return true;
}

bool VerifyRestrictedAddressChange(CAssetsCache& cache, const CNullAssetTxData& data, const std::string& address, std::string& strError)
{
    // Check the flag
    if (!VerifyNullAssetDataFlag(data.flag, strError))
        return false;

    // Get the current status of the asset and the given address
    bool fIsFrozen = cache.CheckForAddressRestriction(data.asset_name, address, true);

    // Assign the type based on the data
    RestrictedType type = data.flag ? RestrictedType::FREEZE_ADDRESS : RestrictedType::UNFREEZE_ADDRESS;

    if (type == RestrictedType::FREEZE_ADDRESS) {
        if (fIsFrozen) {
            strError = "bad-txns-null-data-freeze-address-when-already-frozen";
            return false;
        }
    } else if (type == RestrictedType::UNFREEZE_ADDRESS) {
        if (!fIsFrozen) {
            strError = "bad-txns-null-data-unfreeze-address-when-not-frozen";
            return false;
        }
    }

    return true;
}

bool VerifyGlobalRestrictedChange(CAssetsCache& cache, const CNullAssetTxData& data, std::string& strError)
{
    // Check the flag
    if (!VerifyNullAssetDataFlag(data.flag, strError))
        return false;

    // Get the current status of the asset globally
    bool fIsGloballyFrozen = cache.CheckForGlobalRestriction(data.asset_name, true);

    // Assign the type based on the data
    RestrictedType type = data.flag ? RestrictedType::GLOBAL_FREEZE : RestrictedType::GLOBAL_UNFREEZE;

    if (type == RestrictedType::GLOBAL_FREEZE) {
        if (fIsGloballyFrozen) {
            strError = "bad-txns-null-data-global-freeze-when-already-frozen";
            return false;
        }
    } else if (type == RestrictedType::GLOBAL_UNFREEZE) {
        if (!fIsGloballyFrozen) {
            strError = "bad-txns-null-data-global-unfreeze-when-not-frozen";
            return false;
        }
    }

    return true;
}

////////////////


bool CheckVerifierAssetTxOut(const CTxOut& txout, std::string& strError)
{
    CNullAssetTxVerifierString verifier;
    if (!AssetNullVerifierDataFromScript(txout.scriptPubKey, verifier)) {
        strError = "bad-txns-null-verifier-data-serialization";
        return false;
    }

    // All restricted verifiers should have white spaces stripped from the data before it is added to a script
    if ((int)verifier.verifier_string.find_first_of(' ') != -1) {
        strError = "bad-txns-null-verifier-data-contained-whitespaces";
        return false;
    }

    // All restricted verifiers should have # stripped from that data before it is added to a script
    if ((int)verifier.verifier_string.find_first_of('#') != -1) {
        strError = "bad-txns-null-verifier-data-contained-qualifier-character-#";
        return false;
    }

    std::set<std::string> setFoundQualifiers;
    if (!CheckVerifierString(verifier.verifier_string, setFoundQualifiers, strError))
        return false;

    return true;
}
///////////////
bool ContextualCheckNullAssetTxOut(const CTxOut& txout, CAssetsCache* assetCache, std::string& strError, std::vector<std::pair<std::string, CNullAssetTxData>>* myNullAssetData, bool fAssetAuthDeployed)
{
    // Get the data from the script
    CNullAssetTxData data;
    std::string address;
    if (!AssetNullDataFromScript(txout.scriptPubKey, data, address)) {
        strError = "bad-txns-null-asset-data-serialization";
        return false;
    }

    if (NullAssetDataScriptUsesTypedDestination(txout.scriptPubKey) && !fAssetAuthDeployed) {
        strError = "bad-txns-null-asset-data-p2ah-before-assetauth-active";
        return false;
    }

    // Validate the tx data against the cache, and database
    if (assetCache) {
        if (IsAssetNameAQualifier(data.asset_name)) {
            if (!VerifyQualifierChange(*assetCache, data, address, strError)) {
                return false;
            }

        } else if (IsAssetNameAnRestricted(data.asset_name)) {
            if (!VerifyRestrictedAddressChange(*assetCache, data, address, strError))
                return false;
        } else {
            strError = "bad-txns-null-asset-data-on-non-restricted-or-qualifier-asset";
            return false;
        }
    }

    if (myNullAssetData)
        myNullAssetData->emplace_back(address, data);
    return true;
}

bool ContextualCheckGlobalAssetTxOut(const CTxOut& txout, CAssetsCache* assetCache, std::string& strError)
{
    // Get the data from the script
    CNullAssetTxData data;
    if (!GlobalAssetNullDataFromScript(txout.scriptPubKey, data)) {
        strError = "bad-txns-null-global-asset-data-serialization";
        return false;
    }

    // Validate the tx data against the cache, and database
    if (assetCache) {
        if (!VerifyGlobalRestrictedChange(*assetCache, data, strError))
            return false;
    }
    return true;
}

bool ContextualCheckVerifierAssetTxOut(const CTxOut& txout, CAssetsCache* assetCache, std::string& strError)
{
    CNullAssetTxVerifierString verifier;
    if (!AssetNullVerifierDataFromScript(txout.scriptPubKey, verifier)) {
        strError = "bad-txns-null-verifier-data-serialization";
        return false;
    }

    if (assetCache) {
        std::string strError = "";
        std::string address = "";
        std::string strVerifier = verifier.verifier_string;
        if (!ContextualCheckVerifierString(assetCache, strVerifier, address, strError))
            return false;
    }

    return true;
}

bool ContextualCheckVerifierString(CAssetsCache* cache, const std::string& verifier, const std::string& check_address, std::string& strError, ErrorReport* errorReport,
                                   bool assetAuthActive)
{
    // If verifier is set to true, return true
    if (verifier == "true")
        return true;

    // Check against the non contextual changes first
    std::set<std::string> setFoundQualifiers;
    if (!CheckVerifierString(verifier, setFoundQualifiers, strError, errorReport))
        return false;

    // Loop through each qualifier and make sure that the asset exists
    for(auto qualifier : setFoundQualifiers) {
        std::string search = QUALIFIER_CHAR + qualifier;
        if (!cache->CheckIfAssetExists(search, true)) {
            if (errorReport) {
                errorReport->type = ErrorReport::ErrorType::AssetDoesntExist;
                errorReport->vecUserData.emplace_back(search);
                errorReport->strDevData = "bad-txns-null-verifier-contains-non-issued-qualifier";
            }
            strError = "bad-txns-null-verifier-contains-non-issued-qualifier";
            return false;
        }
    }

    // If we got this far, and the check_address is empty. The CheckVerifyString method already did the syntax checks
    // No need to do any more checks, as it will fail because the check_address is empty
    if (check_address.empty())
        return true;

    // Create an object that stores if an address contains a qualifier
    LibBoolEE::Vals vals;

    // RIP-25 P2AH identities are 32 bytes and have no legacy spelling, so
    // qualifiers are checked on the exact address.
    for (auto qualifier : setFoundQualifiers) {
        std::string search = QUALIFIER_CHAR + qualifier;

        // Check to see if the address contains the qualifier
        const bool has_qualifier = cache->CheckForAddressQualifier(search, check_address, true);

        // Add the true or false value into the vals
        vals.insert(std::make_pair(qualifier, has_qualifier));
    }

    try {
        bool ret = LibBoolEE::resolve(verifier, vals, errorReport);
        if (!ret) {
            if (errorReport) {
                if (errorReport->type == ErrorReport::ErrorType::NotSetError) {
                    errorReport->type = ErrorReport::ErrorType::FailedToVerifyAgainstAddress;
                    errorReport->vecUserData.emplace_back(check_address);
                    errorReport->strDevData = "bad-txns-null-verifier-address-failed-verification";
                }
            }

            error("%s : The address %s failed to verify against: %s. Is null %d", __func__, check_address, verifier, errorReport ? 0 : 1);
            strError = "bad-txns-null-verifier-address-failed-verification";
        }
        return ret;

    } catch (const std::runtime_error& run_error) {

        if (errorReport) {
            if (errorReport->type == ErrorReport::ErrorType::NotSetError) {
                errorReport->type = ErrorReport::ErrorType::InvalidSyntax;
            }

            errorReport->vecUserData.emplace_back(run_error.what());
            errorReport->strDevData = "bad-txns-null-verifier-failed-contexual-syntax-check";
        }

        strError = "bad-txns-null-verifier-failed-contexual-syntax-check";
        return error("%s : Verifier string failed to resolve. Please check string syntax - exception: %s\n", __func__, run_error.what());
    }
}

bool ContextualCheckTransferAsset(CAssetsCache* assetCache, const CAssetTransfer& transfer, const std::string& address, std::string& strError, const TxAssetDeploymentContext* pAssetContext)
{
    strError = "";
    AssetType assetType;
    if (!IsAssetNameValid(transfer.strName, assetType)) {
        strError = "Invalid parameter: asset_name must only consist of valid characters and have a size between 3 and 30 characters. See help for more details.";
        return false;
    }

    if (transfer.nAmount <= 0) {
        strError = "Invalid parameter: asset amount can't be equal to or less than zero.";
        return false;
    }

    if (pAssetContext ? pAssetContext->fMessagesDeployed : AreMessagesDeployed()) {
        // This is for the current testnet6 only.
        if (transfer.nAmount <= 0) {
            strError = "Invalid parameter: asset amount can't be equal to or less than zero.";
            return false;
        }

        if (transfer.message.empty() && transfer.nExpireTime > 0) {
            strError = "Invalid parameter: asset transfer expiration time requires a message to be attached to the transfer";
            return false;
        }

        if (transfer.nExpireTime < 0) {
            strError = "Invalid parameter: expiration time must be a positive value";
            return false;
        }

        if (transfer.message.size() && !CheckEncoded(transfer.message, strError, pAssetContext)) {
            return false;
        }
    }

    // If the transfer is a message channel asset. Check to make sure that it is UNIQUE_ASSET_AMOUNT
    if (assetType == AssetType::MSGCHANNEL) {
        if (!(pAssetContext ? pAssetContext->fMessagesDeployed : AreMessagesDeployed())) {
            strError = "bad-txns-transfer-msgchannel-before-messaging-is-active";
            return false;
        }
    }

    if (assetType == AssetType::RESTRICTED) {
        if (!(pAssetContext ? pAssetContext->fRestrictedAssetsDeployed : AreRestrictedAssetsDeployed())) {
            strError = "bad-txns-transfer-restricted-before-it-is-active";
            return false;
        }

        if (assetCache) {
            if (assetCache->CheckForGlobalRestriction(transfer.strName, true)) {
                strError = "bad-txns-transfer-restricted-asset-that-is-globally-restricted";
                return false;
            }
        }


        if (!transfer.ContextualCheckAgainstVerifyString(assetCache, address, strError,
                pAssetContext ? pAssetContext->fAssetAuthDeployed : AreAssetAuthDeployed())) {
            error("%s : %s", __func__, strError);
            return false;
        }
    }

    // If the transfer is a qualifier channel asset.
    if (assetType == AssetType::QUALIFIER || assetType == AssetType::SUB_QUALIFIER) {
        if (!(pAssetContext ? pAssetContext->fRestrictedAssetsDeployed : AreRestrictedAssetsDeployed())) {
            strError = "bad-txns-transfer-qualifier-before-it-is-active";
            return false;
        }
    }
    return true;
}

bool CheckNewAsset(const CNewAsset& asset, std::string& strError)
{
    strError = "";

    AssetType assetType;
    if (!IsAssetNameValid(std::string(asset.strName), assetType)) {
        strError = _("Invalid parameter: asset_name must only consist of valid characters and have a size between 3 and 30 characters. See help for more details.");
        return false;
    }

    if (assetType == AssetType::UNIQUE || assetType == AssetType::MSGCHANNEL) {
        if (asset.units != UNIQUE_ASSET_UNITS) {
            strError = _("Invalid parameter: units must be ") + std::to_string(UNIQUE_ASSET_UNITS);
            return false;
        }
        if (asset.nAmount != UNIQUE_ASSET_AMOUNT) {
            strError = _("Invalid parameter: amount must be ") + std::to_string(UNIQUE_ASSET_AMOUNT);
            return false;
        }
        if (asset.nReissuable != 0) {
            strError = _("Invalid parameter: reissuable must be 0");
            return false;
        }
    }

    if (assetType == AssetType::QUALIFIER || assetType == AssetType::SUB_QUALIFIER) {
        if (asset.units != QUALIFIER_ASSET_UNITS) {
            strError = _("Invalid parameter: units must be ") + std::to_string(QUALIFIER_ASSET_UNITS);
            return false;
        }
        if (asset.nAmount < QUALIFIER_ASSET_MIN_AMOUNT || asset.nAmount > QUALIFIER_ASSET_MAX_AMOUNT) {
            strError = _("Invalid parameter: amount must be between ") + std::to_string(QUALIFIER_ASSET_MIN_AMOUNT) + " - " + std::to_string(QUALIFIER_ASSET_MAX_AMOUNT);
            return false;
        }
        if (asset.nReissuable != 0) {
            strError = _("Invalid parameter: reissuable must be 0");
            return false;
        }
    }

    if (IsAssetNameAnOwner(std::string(asset.strName))) {
        strError = _("Invalid parameters: asset_name can't have a '!' at the end of it. See help for more details.");
        return false;
    }

    if (asset.nAmount <= 0) {
        strError = _("Invalid parameter: asset amount can't be equal to or less than zero.");
        return false;
    }

    if (asset.nAmount > MAX_MONEY) {
        strError = _("Invalid parameter: asset amount greater than max money: ") + std::to_string(MAX_MONEY / COIN);
        return false;
    }

    if (asset.units < 0 || asset.units > 8) {
        strError = _("Invalid parameter: units must be between 0-8.");
        return false;
    }

    if (!CheckAmountWithUnits(asset.nAmount, asset.units)) {
        strError = _("Invalid parameter: amount must be divisible by the smaller unit assigned to the asset");
        return false;
    }

    if (asset.nReissuable != 0 && asset.nReissuable != 1) {
        strError = _("Invalid parameter: reissuable must be 0 or 1");
        return false;
    }

    if (asset.nHasIPFS != 0 && asset.nHasIPFS != 1) {
        strError = _("Invalid parameter: has_ipfs must be 0 or 1.");
        return false;
    }

    return true;
}

bool ContextualCheckNewAsset(CAssetsCache* assetCache, const CNewAsset& asset, std::string& strError, bool fCheckMempool, const TxAssetDeploymentContext* pAssetContext)
{
    if (!(pAssetContext ? pAssetContext->fAssetsDeployed : AreAssetsDeployed()) && !fUnitTest) {
        strError = "bad-txns-new-asset-when-assets-is-not-active";
        return false;
    }

    if (!CheckNewAsset(asset, strError))
        return false;

    // Check our current cache to see if the asset has been created yet
    if (assetCache->CheckIfAssetExists(asset.strName, true)) {
        strError = std::string(_("Invalid parameter: asset_name '")) + asset.strName + std::string(_("' has already been used"));
        return false;
    }

    // Check the mempool
    if (fCheckMempool) {
        if (mempool.mapAssetToHash.count(asset.strName)) {
            strError = _("Asset with this name is already in the mempool");
            return false;
        }
    }

    // Check the ipfs hash as it changes when messaging goes active
    if (asset.nHasIPFS && asset.strIPFSHash.size() != 34) {
        if (!(pAssetContext ? pAssetContext->fMessagesDeployed : AreMessagesDeployed())) {
            strError = _("Invalid parameter: ipfs_hash must be 46 characters. Txid must be valid 64 character hash");
            return false;
        } else {
            if (asset.strIPFSHash.size() != 32) {
                strError = _("Invalid parameter: ipfs_hash must be 46 characters. Txid must be valid 64 character hash");
                return false;
            }
        }
    }

    if (asset.nHasIPFS) {
        if (!CheckEncoded(asset.strIPFSHash, strError, pAssetContext))
            return false;
    }

    return true;
}

bool CheckReissueAsset(const CReissueAsset& asset, std::string& strError)
{
    strError = "";

    if (asset.nAmount < 0 || asset.nAmount >= MAX_MONEY) {
        strError = _("Unable to reissue asset: amount must be 0 or larger");
        return false;
    }

    if (asset.nUnits > MAX_UNIT || asset.nUnits < -1) {
        strError = _("Unable to reissue asset: unit must be between 8 and -1");
        return false;
    }

    /// -------- TESTNET ONLY ---------- ///
    // Testnet has a couple blocks that have invalid nReissue values before constriants were created
    bool fSkip = false;
    if (GetParams().NetworkIDString() == CBaseChainParams::TESTNET) {
        if (asset.strName == "GAMINGWEB" && asset.nReissuable == 109) {
            fSkip = true;
        } else if (asset.strName == "UINT8" && asset.nReissuable == -47) {
            fSkip = true;
        }
    }
    /// -------- TESTNET ONLY ---------- ///

    if (!fSkip && asset.nReissuable != 0 && asset.nReissuable != 1) {
        strError = _("Unable to reissue asset: reissuable must be 0 or 1");
        return false;
    }

    AssetType type;
    IsAssetNameValid(asset.strName, type);

    if (type == AssetType::RESTRICTED) {
        // TODO Add checks for restricted asset if we can come up with any
    }

    return true;
}

bool ContextualCheckReissueAsset(CAssetsCache* assetCache, const CReissueAsset& reissue_asset, std::string& strError, const CTransaction& tx, const TxAssetDeploymentContext* pAssetContext)
{
    // We are using this just to get the strAddress
    CReissueAsset reissue;
    std::string strAddress;
    if (!ReissueAssetFromTransaction(tx, reissue, strAddress)) {
        strError = "bad-txns-reissue-asset-contextual-check";
        return false;
    }

    // run non contextual checks
    if (!CheckReissueAsset(reissue_asset, strError))
        return false;

    // Check previous asset data with the reissuesd data
    CNewAsset prev_asset;
    if (!assetCache->GetAssetMetaDataIfExists(reissue_asset.strName, prev_asset)) {
        strError = _("Unable to reissue asset: asset_name '") + reissue_asset.strName + _("' doesn't exist in the database");
        return false;
    }

    if (!prev_asset.nReissuable) {
        // Check to make sure the asset can be reissued
        strError = _("Unable to reissue asset: reissuable is set to false");
        return false;
    }

    if (prev_asset.nAmount + reissue_asset.nAmount > MAX_MONEY) {
        strError = _("Unable to reissue asset: asset_name '") + reissue_asset.strName +
                   _("' the amount trying to reissue is to large");
        return false;
    }

    if (!CheckAmountWithUnits(reissue_asset.nAmount, prev_asset.units)) {
        strError = _("Unable to reissue asset: amount must be divisible by the smaller unit assigned to the asset");
        return false;
    }

    if (reissue_asset.nUnits < prev_asset.units && reissue_asset.nUnits != -1) {
        strError = _("Unable to reissue asset: unit must be larger than current unit selection");
        return false;
    }

    // Check the ipfs hash
    if (reissue_asset.strIPFSHash != "" && reissue_asset.strIPFSHash.size() != 34 && ((pAssetContext ? pAssetContext->fMessagesDeployed : AreMessagesDeployed()) && reissue_asset.strIPFSHash.size() != 32)) {
        strError = _("Invalid parameter: ipfs_hash must be 34 bytes, Txid must be 32 bytes");
        return false;
    }

    if (reissue_asset.strIPFSHash != "") {
        if (!CheckEncoded(reissue_asset.strIPFSHash, strError, pAssetContext))
            return false;
    }

    if (IsAssetNameAnRestricted(reissue_asset.strName)) {
        CNullAssetTxVerifierString new_verifier;
        bool fNotFound = false;

        // Try and get the verifier string if it was changed
        if (!tx.GetVerifierStringFromTx(new_verifier, strError, fNotFound)) {
            // If it return false for any other reason besides not being found, fail the transaction check
            if (!fNotFound) {
                return false;
            }
        }

        if (reissue_asset.nAmount > 0) {
            // If it wasn't found, get the current verifier and validate against it
            if (fNotFound) {
                CNullAssetTxVerifierString current_verifier;
                if (assetCache->GetAssetVerifierStringIfExists(reissue_asset.strName, current_verifier)) {
                    if (!ContextualCheckVerifierString(assetCache, current_verifier.verifier_string, AssetRestrictionAddressInTx(tx, strAddress, pAssetContext), strError, nullptr,
                            pAssetContext ? pAssetContext->fAssetAuthDeployed : AreAssetAuthDeployed()))
                        return false;
                } else {
                    // This should happen, but if it does. The wallet needs to shutdown,
                    // TODO, remove this after restricted assets have been tested in testnet for some time, and this hasn't happened yet. It this has happened. Investigation is required by the dev team
                    error("%s : failed to get verifier string from a restricted asset, this shouldn't happen, database is out of sync. Reindex required. Please report this is to development team asset name: %s, txhash : %s",__func__, reissue_asset.strName, tx.GetHash().GetHex());
                    strError = "failed to get verifier string from a restricted asset, database is out of sync. Reindex required. Please report this is to development team";
                    return false;
                }
            } else {
                if (!ContextualCheckVerifierString(assetCache, new_verifier.verifier_string, AssetRestrictionAddressInTx(tx, strAddress, pAssetContext), strError, nullptr,
                        pAssetContext ? pAssetContext->fAssetAuthDeployed : AreAssetAuthDeployed()))
                    return false;
            }
        }
    }


    return true;
}

bool ContextualCheckReissueAsset(CAssetsCache* assetCache, const CReissueAsset& reissue_asset, std::string& strError)
{
    // run non contextual checks
    if (!CheckReissueAsset(reissue_asset, strError))
        return false;

    // Check previous asset data with the reissuesd data
    if (assetCache) {
        CNewAsset prev_asset;
        if (!assetCache->GetAssetMetaDataIfExists(reissue_asset.strName, prev_asset)) {
            strError = _("Unable to reissue asset: asset_name '") + reissue_asset.strName +
                       _("' doesn't exist in the database");
            return false;
        }

        if (!prev_asset.nReissuable) {
            // Check to make sure the asset can be reissued
            strError = _("Unable to reissue asset: reissuable is set to false");
            return false;
        }

        if (prev_asset.nAmount + reissue_asset.nAmount > MAX_MONEY) {
            strError = _("Unable to reissue asset: asset_name '") + reissue_asset.strName +
                       _("' the amount trying to reissue is to large");
            return false;
        }

        if (!CheckAmountWithUnits(reissue_asset.nAmount, prev_asset.units)) {
            strError = _("Unable to reissue asset: amount must be divisible by the smaller unit assigned to the asset");
            return false;
        }

        if (reissue_asset.nUnits < prev_asset.units && reissue_asset.nUnits != -1) {
            strError = _("Unable to reissue asset: unit must be larger than current unit selection");
            return false;
        }
    }

    // Check the ipfs hash
    if (reissue_asset.strIPFSHash != "" && reissue_asset.strIPFSHash.size() != 34 && (AreMessagesDeployed() && reissue_asset.strIPFSHash.size() != 32)) {
        strError = _("Invalid parameter: ipfs_hash must be 34 bytes, Txid must be 32 bytes");
        return false;
    }

    if (reissue_asset.strIPFSHash != "") {
        if (!CheckEncoded(reissue_asset.strIPFSHash, strError))
            return false;
    }

    return true;
}

bool ContextualCheckUniqueAssetTx(CAssetsCache* assetCache, std::string& strError, const CTransaction& tx, const TxAssetDeploymentContext* pAssetContext)
{
    for (auto out : tx.vout)
    {
        if (IsScriptNewUniqueAsset(out.scriptPubKey))
        {
            CNewAsset asset;
            std::string strAddress;
            if (!AssetFromScript(out.scriptPubKey, asset, strAddress)) {
                strError = "bad-txns-issue-unique-serialization-failed";
                return false;
            }

            if (!ContextualCheckUniqueAsset(assetCache, asset, strError, pAssetContext))
                return false;
        }
    }

    return true;
}

bool ContextualCheckUniqueAsset(CAssetsCache* assetCache, const CNewAsset& unique_asset, std::string& strError, const TxAssetDeploymentContext* pAssetContext)
{
    if (!ContextualCheckNewAsset(assetCache, unique_asset, strError, false, pAssetContext))
        return false;

    return true;
}

std::string GetUserErrorString(const ErrorReport& report)
{
    switch (report.type) {
        case ErrorReport::ErrorType::NotSetError: return _("Error not set");
        case ErrorReport::ErrorType::InvalidQualifierName: return _("Invalid Qualifier Name: ") + report.vecUserData[0];
        case ErrorReport::ErrorType::EmptyString: return _("Verifier string is empty");
        case ErrorReport::ErrorType::LengthToLarge: return _("Length is to large. Please use a smaller length");
        case ErrorReport::ErrorType::InvalidSubExpressionFormula: return _("Invalid expressions in verifier string: ") + report.vecUserData[0];
        case ErrorReport::ErrorType::InvalidSyntax: return _("Invalid syntax: ") + report.vecUserData[0];
        case ErrorReport::ErrorType::AssetDoesntExist: return _("Asset doesn't exist: ") + report.vecUserData[0];
        case ErrorReport::ErrorType::FailedToVerifyAgainstAddress: return _("This address doesn't contain the correct tags to pass the verifier string check: ") + report.vecUserData[0];
        case ErrorReport::ErrorType::EmptySubExpression: return _("The verifier string has two operators without a tag between them");
        case ErrorReport::ErrorType::UnknownOperator: return _("The symbol: '") + report.vecUserData[0] + _("' is not a valid character in the expression: ") + report.vecUserData[1];
        case ErrorReport::ErrorType::ParenthesisParity: return _("Every '(' must have a corresponding ')' in the expression: ") + report.vecUserData[0];
        case ErrorReport::ErrorType::VariableNotFound: return _("Variable is not allow in the expression: '") + report.vecUserData[0] + "'";;
        default:
            return _("Error not set");
    }
}
