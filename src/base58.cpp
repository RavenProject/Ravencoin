// Copyright (c) 2014-2016 The Bitcoin Core developers
// Copyright (c) 2017-2019 The Raven Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "base58.h"
#include "bech32.h"

#include "hash.h"
#include "uint256.h"

#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <vector>
#include <string>
#include <boost/variant/apply_visitor.hpp>
#include <boost/variant/static_visitor.hpp>

/** All alphanumeric characters except for "0", "I", "O", and "l" */
static const char* pszBase58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

bool DecodeBase58(const char* psz, std::vector<unsigned char>& vch)
{
    // Skip leading spaces.
    while (*psz && isspace(*psz))
        psz++;
    // Skip and count leading '1's.
    int zeroes = 0;
    int length = 0;
    while (*psz == '1') {
        zeroes++;
        psz++;
    }
    // Allocate enough space in big-endian base256 representation.
    int size = strlen(psz) * 733 /1000 + 1; // log(58) / log(256), rounded up.
    std::vector<unsigned char> b256(size);
    // Process the characters.
    while (*psz && !isspace(*psz)) {
        // Decode base58 character
        const char* ch = strchr(pszBase58, *psz);
        if (ch == nullptr)
            return false;
        // Apply "b256 = b256 * 58 + ch".
        int carry = ch - pszBase58;
        int i = 0;
        for (std::vector<unsigned char>::reverse_iterator it = b256.rbegin(); (carry != 0 || i < length) && (it != b256.rend()); ++it, ++i) {
            carry += 58 * (*it);
            *it = carry % 256;
            carry /= 256;
        }
        assert(carry == 0);
        length = i;
        psz++;
    }
    // Skip trailing spaces.
    while (isspace(*psz))
        psz++;
    if (*psz != 0)
        return false;
    // Skip leading zeroes in b256.
    std::vector<unsigned char>::iterator it = b256.begin() + (size - length);
    while (it != b256.end() && *it == 0)
        it++;
    // Copy result into output vector.
    vch.reserve(zeroes + (b256.end() - it));
    vch.assign(zeroes, 0x00);
    while (it != b256.end())
        vch.push_back(*(it++));
    return true;
}

std::string EncodeBase58(const unsigned char* pbegin, const unsigned char* pend)
{
    // Skip & count leading zeroes.
    int zeroes = 0;
    int length = 0;
    while (pbegin != pend && *pbegin == 0) {
        pbegin++;
        zeroes++;
    }
    // Allocate enough space in big-endian base58 representation.
    int size = (pend - pbegin) * 138 / 100 + 1; // log(256) / log(58), rounded up.
    std::vector<unsigned char> b58(size);
    // Process the bytes.
    while (pbegin != pend) {
        int carry = *pbegin;
        int i = 0;
        // Apply "b58 = b58 * 256 + ch".
        for (std::vector<unsigned char>::reverse_iterator it = b58.rbegin(); (carry != 0 || i < length) && (it != b58.rend()); it++, i++) {
            carry += 256 * (*it);
            *it = carry % 58;
            carry /= 58;
        }

        assert(carry == 0);
        length = i;
        pbegin++;
    }
    // Skip leading zeroes in base58 result.
    std::vector<unsigned char>::iterator it = b58.begin() + (size - length);
    while (it != b58.end() && *it == 0)
        it++;
    // Translate the result into a string.
    std::string str;
    str.reserve(zeroes + (b58.end() - it));
    str.assign(zeroes, '1');
    while (it != b58.end())
        str += pszBase58[*(it++)];
    return str;
}

std::string EncodeBase58(const std::vector<unsigned char>& vch)
{
    return EncodeBase58(vch.data(), vch.data() + vch.size());
}

bool DecodeBase58(const std::string& str, std::vector<unsigned char>& vchRet)
{
    return DecodeBase58(str.c_str(), vchRet);
}

std::string EncodeBase58Check(const std::vector<unsigned char>& vchIn)
{
    // add 4-byte hash check to the end
    std::vector<unsigned char> vch(vchIn);
    uint256 hash = Hash(vch.begin(), vch.end());
    vch.insert(vch.end(), (unsigned char*)&hash, (unsigned char*)&hash + 4);
    return EncodeBase58(vch);
}

bool DecodeBase58Check(const char* psz, std::vector<unsigned char>& vchRet)
{
    if (!DecodeBase58(psz, vchRet) ||
        (vchRet.size() < 4)) {
        vchRet.clear();
        return false;
    }
    // re-calculate the checksum, ensure it matches the included 4-byte checksum
    uint256 hash = Hash(vchRet.begin(), vchRet.end() - 4);
    if (memcmp(&hash, &vchRet[vchRet.size() - 4], 4) != 0) {
        vchRet.clear();
        return false;
    }
    vchRet.resize(vchRet.size() - 4);
    return true;
}

bool DecodeBase58Check(const std::string& str, std::vector<unsigned char>& vchRet)
{
    return DecodeBase58Check(str.c_str(), vchRet);
}

CBase58Data::CBase58Data()
{
    vchVersion.clear();
    vchData.clear();
}

void CBase58Data::SetData(const std::vector<unsigned char>& vchVersionIn, const void* pdata, size_t nSize)
{
    vchVersion = vchVersionIn;
    vchData.resize(nSize);
    if (!vchData.empty())
        memcpy(vchData.data(), pdata, nSize);
}

void CBase58Data::SetData(const std::vector<unsigned char>& vchVersionIn, const unsigned char* pbegin, const unsigned char* pend)
{
    SetData(vchVersionIn, (void*)pbegin, pend - pbegin);
}

bool CBase58Data::SetString(const char* psz, unsigned int nVersionBytes)
{
    std::vector<unsigned char> vchTemp;
    bool rc58 = DecodeBase58Check(psz, vchTemp);
    if ((!rc58) || (vchTemp.size() < nVersionBytes)) {
        vchData.clear();
        vchVersion.clear();
        return false;
    }
    vchVersion.assign(vchTemp.begin(), vchTemp.begin() + nVersionBytes);
    vchData.resize(vchTemp.size() - nVersionBytes);
    if (!vchData.empty())
        memcpy(vchData.data(), vchTemp.data() + nVersionBytes, vchData.size());
    memory_cleanse(vchTemp.data(), vchTemp.size());
    return true;
}

bool CBase58Data::SetString(const std::string& str)
{
    return SetString(str.c_str());
}

std::string CBase58Data::ToString() const
{
    std::vector<unsigned char> vch = vchVersion;
    vch.insert(vch.end(), vchData.begin(), vchData.end());
    return EncodeBase58Check(vch);
}

int CBase58Data::CompareTo(const CBase58Data& b58) const
{
    if (vchVersion < b58.vchVersion)
        return -1;
    if (vchVersion > b58.vchVersion)
        return 1;
    if (vchData < b58.vchData)
        return -1;
    if (vchData > b58.vchData)
        return 1;
    return 0;
}

namespace
{

class CRavenAddressVisitor : public boost::static_visitor<bool>
{
private:
    CRavenAddress* addr;

public:
    explicit CRavenAddressVisitor(CRavenAddress* addrIn) : addr(addrIn) {}

    bool operator()(const CKeyID& id) const { return addr->Set(id); }
    bool operator()(const CScriptID& id) const { return addr->Set(id); }
    bool operator()(const CAssetAuthID& id) const { return false; } // P2AH uses bech32m (witness v4)
    bool operator()(const CNoDestination& no) const { return false; }
    bool operator()(const WitnessV2PQDestination&) const { return false; } // PQ uses bech32m, not base58
    bool operator()(const WitnessV3PQScriptDestination&) const { return false; } // bech32m as well
};

} // namespace

bool CRavenAddress::Set(const CKeyID& id)
{
    SetData(GetParams().Base58Prefix(CChainParams::PUBKEY_ADDRESS), &id, 20);
    return true;
}

bool CRavenAddress::Set(const CScriptID& id)
{
    SetData(GetParams().Base58Prefix(CChainParams::SCRIPT_ADDRESS), &id, 20);
    return true;
}

bool CRavenAddress::Set(const CAssetAuthID& id)
{
    // P2AH addresses are bech32m witness-v4 (32 bytes); base58 cannot carry them
    return false;
}

bool CRavenAddress::Set(const CTxDestination& dest)
{
    return boost::apply_visitor(CRavenAddressVisitor(this), dest);
}

bool CRavenAddress::IsValid() const
{
    return IsValid(GetParams());
}

bool CRavenAddress::IsValid(const CChainParams& params) const
{
    bool fCorrectSize = vchData.size() == 20;
    bool fKnownVersion = vchVersion == params.Base58Prefix(CChainParams::PUBKEY_ADDRESS) ||
                         vchVersion == params.Base58Prefix(CChainParams::SCRIPT_ADDRESS);
    return fCorrectSize && fKnownVersion;
}

CTxDestination CRavenAddress::Get() const
{
    if (!IsValid())
        return CNoDestination();
    uint160 id;
    memcpy(&id, vchData.data(), 20);
    if (vchVersion == GetParams().Base58Prefix(CChainParams::PUBKEY_ADDRESS))
        return CKeyID(id);
    else if (vchVersion == GetParams().Base58Prefix(CChainParams::SCRIPT_ADDRESS))
        return CScriptID(id);
    else
        return CNoDestination();
}

bool CRavenAddress::GetIndexKey(uint160& hashBytes, int& type) const
{
    if (!IsValid()) {
        return false;
    } else if (vchVersion == GetParams().Base58Prefix(CChainParams::PUBKEY_ADDRESS)) {
        memcpy(&hashBytes, &vchData[0], 20);
        type = 1;
        return true;
    } else if (vchVersion == GetParams().Base58Prefix(CChainParams::SCRIPT_ADDRESS)) {
        memcpy(&hashBytes, &vchData[0], 20);
        type = 2;
        return true;
    }

    return false;
}

void CRavenSecret::SetKey(const CKey& vchSecret)
{
    assert(vchSecret.IsValid());
    SetData(GetParams().Base58Prefix(CChainParams::SECRET_KEY), vchSecret.begin(), vchSecret.size());
    if (vchSecret.IsCompressed())
        vchData.push_back(1);
}

CKey CRavenSecret::GetKey()
{
    CKey ret;
    assert(vchData.size() >= 32);
    ret.Set(vchData.begin(), vchData.begin() + 32, vchData.size() > 32 && vchData[32] == 1);
    return ret;
}

bool CRavenSecret::IsValid() const
{
    bool fExpectedFormat = vchData.size() == 32 || (vchData.size() == 33 && vchData[32] == 1);
    bool fCorrectVersion = vchVersion == GetParams().Base58Prefix(CChainParams::SECRET_KEY);
    return fExpectedFormat && fCorrectVersion;
}

bool CRavenSecret::SetString(const char* pszSecret)
{
    return CBase58Data::SetString(pszSecret) && IsValid();
}

bool CRavenSecret::SetString(const std::string& strSecret)
{
    return SetString(strSecret.c_str());
}

namespace {
/** Convert from one power-of-2 number base to another. */
template<int frombits, int tobits, bool pad>
bool ConvertBits(std::vector<uint8_t>& out, const std::vector<uint8_t>& in) {
    static_assert(frombits > 0 && frombits <= 8 && tobits > 0 && tobits <= 8,
                  "ConvertBits requires byte-sized input and output groups");
    uint32_t acc = 0;
    int bits = 0;
    const uint32_t maxv = (1U << tobits) - 1U;
    const uint32_t max_acc = (1U << (frombits + tobits - 1)) - 1U;
    for (size_t i = 0; i < in.size(); ++i) {
        const uint32_t value = in[i];
        if (value >> frombits) return false;
        acc = ((acc << frombits) | value) & max_acc;
        bits += frombits;
        while (bits >= tobits) {
            bits -= tobits;
            out.push_back((acc >> bits) & maxv);
        }
    }
    if (pad) {
        if (bits) out.push_back((acc << (tobits - bits)) & maxv);
    } else if (bits >= frombits || ((acc << (tobits - bits)) & maxv)) {
        return false;
    }
    return true;
}
} // namespace

std::string EncodeDestination(const CTxDestination& dest)
{
    // Check for WitnessV2PQDestination first: uses bech32m
    if (const WitnessV2PQDestination* pqDest = boost::get<WitnessV2PQDestination>(&dest)) {
        std::vector<uint8_t> data8(pqDest->witnessProgram.begin(), pqDest->witnessProgram.end());
        std::vector<uint8_t> data5;
        data5.push_back(2); // witness version 2
        ConvertBits<8, 5, true>(data5, data8);
        return bech32::Encode(bech32::BECH32M, GetParams().Bech32PQHrp(), data5);
    }
    // RIP-25 P2AH: bech32m with witness version 4
    if (const CAssetAuthID* authDest = boost::get<CAssetAuthID>(&dest)) {
        std::vector<uint8_t> data8(authDest->begin(), authDest->end());
        std::vector<uint8_t> data5;
        data5.push_back(4); // witness version 4
        ConvertBits<8, 5, true>(data5, data8);
        return bech32::Encode(bech32::BECH32M, GetParams().Bech32PQHrp(), data5);
    }
    // RIP-25 witness v3 PQ script hash: bech32m with witness version 3
    if (const WitnessV3PQScriptDestination* scriptDest = boost::get<WitnessV3PQScriptDestination>(&dest)) {
        std::vector<uint8_t> data8(scriptDest->scriptHash.begin(), scriptDest->scriptHash.end());
        std::vector<uint8_t> data5;
        data5.push_back(3); // witness version 3
        ConvertBits<8, 5, true>(data5, data8);
        return bech32::Encode(bech32::BECH32M, GetParams().Bech32PQHrp(), data5);
    }

    CRavenAddress addr(dest);
    if (!addr.IsValid()) return "";
    return addr.ToString();
}

CTxDestination DecodeDestination(const std::string& str)
{
    // Try bech32m first (PQ witness v2 addresses)
    bech32::DecodeResult bech = bech32::Decode(str);
    if (bech.encoding == bech32::BECH32M && !bech.data.empty()) {
        // Check HRP matches current network
        if (bech.hrp == GetParams().Bech32PQHrp()) {
            int version = bech.data[0]; // witness version
            if (version == 2 || version == 3 || version == 4) {
                std::vector<uint8_t> data5(bech.data.begin() + 1, bech.data.end());
                std::vector<uint8_t> data8;
                if (ConvertBits<5, 8, false>(data8, data5) && data8.size() == 32) {
                    uint256 wp;
                    memcpy(wp.begin(), data8.data(), 32);
                    if (version == 2)
                        return WitnessV2PQDestination(wp);
                    if (version == 3)
                        return WitnessV3PQScriptDestination(wp);
                    return CAssetAuthID(wp);
                }
            }
        }
    }

    // Fall back to base58
    return CRavenAddress(str).Get();
}

std::string EncodePQAssetDestination(const CKeyID& classicalKey, const uint256& pqProgram)
{
    const std::string classicalAddress = EncodeDestination(classicalKey);
    const std::string pqAddress = EncodeDestination(WitnessV2PQDestination(pqProgram));
    if (classicalAddress.empty() || pqAddress.empty())
        return std::string();
    return classicalAddress + "|" + pqAddress;
}

bool DecodePQAssetDestination(const std::string& descriptor, CKeyID& classicalKey, uint256& pqProgram)
{
    const size_t separator = descriptor.find('|');
    if (separator == std::string::npos || separator == 0 ||
        separator + 1 == descriptor.size() ||
        descriptor.find('|', separator + 1) != std::string::npos)
        return false;

    const std::string classicalAddress = descriptor.substr(0, separator);
    const std::string pqAddress = descriptor.substr(separator + 1);
    const CTxDestination classicalDestination = DecodeDestination(classicalAddress);
    const CTxDestination pqDestination = DecodeDestination(pqAddress);
    const CKeyID* classical = boost::get<CKeyID>(&classicalDestination);
    const WitnessV2PQDestination* pq = boost::get<WitnessV2PQDestination>(&pqDestination);
    if (!classical || !pq || EncodeDestination(*classical) != classicalAddress ||
        EncodeDestination(*pq) != pqAddress)
        return false;

    classicalKey = *classical;
    pqProgram = pq->witnessProgram;
    return true;
}

bool DecodePQOnlyAssetDestination(const std::string& descriptor, CKeyID& assetID, uint256& pqProgram)
{
    if (!DecodePQAssetDestination(descriptor, assetID, pqProgram))
        return false;
    return assetID == CKeyID(Hash160(pqProgram.begin(), pqProgram.end()));
}

bool DecodeProtectedAssetDestination(const std::string& str, CKeyID& assetID, uint256& program, int& nVersion)
{
    // A bare P2AH address: the P2AH itself is the holder
    const CTxDestination bare = DecodeDestination(str);
    if (const CAssetAuthID* auth = boost::get<CAssetAuthID>(&bare)) {
        if (EncodeDestination(*auth) != str)
            return false;
        program = *auth;
        assetID = CKeyID(Hash160(program.begin(), program.end()));
        nVersion = 4;
        return true;
    }

    const size_t separator = str.find('|');
    if (separator == std::string::npos || separator == 0 || separator + 1 == str.size() ||
        str.find('|', separator + 1) != std::string::npos)
        return false;
    const std::string classicalAddress = str.substr(0, separator);
    const std::string holderAddress = str.substr(separator + 1);
    const CTxDestination classicalDestination = DecodeDestination(classicalAddress);
    const CTxDestination holderDestination = DecodeDestination(holderAddress);
    const CKeyID* classical = boost::get<CKeyID>(&classicalDestination);
    if (!classical || EncodeDestination(*classical) != classicalAddress ||
        EncodeDestination(holderDestination) != holderAddress)
        return false;
    if (const WitnessV2PQDestination* key = boost::get<WitnessV2PQDestination>(&holderDestination)) {
        program = key->witnessProgram;
        nVersion = 2;
    } else if (const WitnessV3PQScriptDestination* script = boost::get<WitnessV3PQScriptDestination>(&holderDestination)) {
        program = script->scriptHash;
        nVersion = 3;
    } else {
        return false;
    }
    if (*classical != CKeyID(Hash160(program.begin(), program.end())))
        return false;
    assetID = *classical;
    return true;
}

bool DecodeProtectedAssetDestination(const std::string& str, CKeyID& assetID, uint256& program)
{
    int nVersion = 0;
    return DecodeProtectedAssetDestination(str, assetID, program, nVersion);
}

std::string EncodeProtectedAssetDestination(int nVersion, const uint256& program)
{
    if (nVersion == 4)
        return EncodeDestination(CAssetAuthID(program));
    const std::string classicalAddress = EncodeDestination(CKeyID(Hash160(program.begin(), program.end())));
    std::string holder;
    if (nVersion == 2)
        holder = EncodeDestination(WitnessV2PQDestination(program));
    else if (nVersion == 3)
        holder = EncodeDestination(WitnessV3PQScriptDestination(program));
    if (classicalAddress.empty() || holder.empty())
        return std::string();
    return classicalAddress + "|" + holder;
}

bool IsValidDestinationString(const std::string& str, const CChainParams& params)
{
    // Check bech32m first
    bech32::DecodeResult bech = bech32::Decode(str);
    if (bech.encoding == bech32::BECH32M && !bech.data.empty()) {
        if (bech.hrp == params.Bech32PQHrp() && bech.data[0] >= 2 && bech.data[0] <= 4) {
            std::vector<uint8_t> data5(bech.data.begin() + 1, bech.data.end());
            std::vector<uint8_t> data8;
            return ConvertBits<5, 8, false>(data8, data5) && data8.size() == 32;
        }
    }
    return CRavenAddress(str).IsValid(params);
}

bool IsValidDestinationString(const std::string& str)
{
    return IsValidDestinationString(str, GetParams());
}
