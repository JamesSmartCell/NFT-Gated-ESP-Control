/**
 * P256 signature verification and address derivation for passkey support.
 */

#include "P256Crypto.h"
#include "WebAuthnBinding.h"
#include <Arduino.h>
#include <ctype.h>
#include "Util.h"
#include "Web3.h"
#include "Crypto.h"
#include "Trezor/nist256p1.h"
#include "Trezor/ecdsa.h"
#include "Trezor/sha3.h"
#include "mbedtls/sha256.h"
#include <string.h>
#include <vector>

// Use PERSONAL_MESSAGE_PREFIX from Crypto.h (Ethereum personal_sign prefix)

/**
 * Compute the digest that was signed (personal_sign format).
 * Exposed so main can try multiple recids.
 */
void P256PersonalMessageDigest(const std::string* message, uint8_t digest[32])
{
    std::string challengeStr = PERSONAL_MESSAGE_PREFIX;
    challengeStr += Util::toString((int)message->length());
    challengeStr += *message;
    Crypto::Keccak256((uint8_t*)challengeStr.c_str(), challengeStr.length(), digest);
}

std::string ECRecoverFromPersonalMessageP256(const std::string* signature, const std::string* message)
{
    uint8_t digest[32];
    std::string challengeStr = PERSONAL_MESSAGE_PREFIX;
    challengeStr += Util::toString((int)message->length());
    challengeStr += *message;
    Crypto::Keccak256((uint8_t*)challengeStr.c_str(), challengeStr.length(), digest);
    return ECRecoverFromHashP256(signature, digest);
}

std::string ECRecoverFromMessageP256_SHA256(const std::string* signature, const std::string* message)
{
    uint8_t digest[32];
    mbedtls_sha256((const unsigned char*)message->c_str(), message->length(), digest, 0);
    return ECRecoverFromHashP256(signature, digest);
}

std::string ECRecoverFromHashP256(const std::string* signature, const uint8_t* digest)
{
    // Signature: 65 bytes = r (32) + s (32) + recid (1)
    // Hex: 130 chars, optionally with 0x prefix
    const size_t sigLen = 65;
    const size_t hexLen = 130;

    if (signature->length() < hexLen) {
        return "";
    }

    const char* sigStr = signature->c_str();
    if (sigStr[0] == '0' && (sigStr[1] == 'x' || sigStr[1] == 'X')) {
        sigStr += 2;
    }

    uint8_t sigBytes[sigLen];
    Util::ConvertHexToBytes(sigBytes, sigStr, sigLen);

    // recid: last byte. For P256, typically 0-3
    int recid = sigBytes[64];
    if (recid > 26) recid -= 27;  // Handle Ethereum-style v (27/28)

    return ECRecoverFromHashP256WithRecid(sigBytes, digest, recid);
}

/**
 * Try recovery with a specific recid. Caller can loop recid 0-3 when wallet
 * sends wrong recid (webauthn-p256 doesn't provide it; wallet guesses 0).
 * sigBytes must be 65 bytes (r,s,recid); the recid byte is overwritten.
 */
std::string ECRecoverFromHashP256WithRecid(uint8_t* sigBytes, const uint8_t* digest, int recid)
{
    sigBytes[64] = (uint8_t)recid;
    uint8_t pubkey[65];
    int result = ecdsa_recover_pub_from_sig(&nist256p1, pubkey, sigBytes, digest, recid);
    if (result != 0) {
        return "";
    }
    return P256PublicKeyToAddress(pubkey);
}

/**
 * Try all recids 0-3 and return addresses that successfully recover.
 * Wallet sends recid 0 but webauthn-p256 may need 1, 2, or 3.
 */
std::vector<std::string> ECRecoverFromPersonalMessageP256AllRecids(const std::string* signature, const std::string* message, int onlyRecid)
{
    std::vector<std::string> addresses;
    const size_t sigLen = 65;
    const size_t hexLen = 130;

    if (signature->length() < hexLen) {
        return addresses;
    }

    const char* sigStr = signature->c_str();
    if (sigStr[0] == '0' && (sigStr[1] == 'x' || sigStr[1] == 'X')) {
        sigStr += 2;
    }

    uint8_t sigBytes[sigLen];
    Util::ConvertHexToBytes(sigBytes, sigStr, sigLen);

    uint8_t digest[32];
    P256PersonalMessageDigest(message, digest);

    for (int recid = (onlyRecid >= 0 && onlyRecid <= 3) ? onlyRecid : 0;
         recid <= ((onlyRecid >= 0 && onlyRecid <= 3) ? onlyRecid : 3); recid++) {
        std::string addr = ECRecoverFromHashP256WithRecid(sigBytes, digest, recid);
        if (!addr.empty()) {
            addresses.push_back(addr);
        }
    }
    return addresses;
}

#ifndef GARAGE_WEBAUTHN_RP_ID
#define GARAGE_WEBAUTHN_RP_ID "percolate.one" // SmartLayerWallet's RP ID on *.percolate.one
#endif

static bool hexToBytesStrict(const std::string* hex, uint8_t* out, size_t maxLen, size_t* outLen)
{
    const char* s = hex->c_str();
    size_t n = hex->length();
    if (n >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { s += 2; n -= 2; }
    if (n == 0 || (n & 1) || n / 2 > maxLen) return false;
    for (size_t i = 0; i < n; i++) {
        if (!isxdigit((unsigned char)s[i])) return false;
    }
    Util::ConvertHexToBytes(out, s, (int)(n / 2));
    *outLen = n / 2;
    return true;
}

/**
 * WebAuthn: rebuild what the passkey signed from the device's OWN challenge
 * (see WebAuthnBinding.h). The client sends sig, authData (hex), cdPre, cdPost;
 * never the challenge or a digest.
 */
std::vector<std::string> ECRecoverWebAuthnP256AllRecids(const std::string* signature,
                                                         const std::string* authDataHex,
                                                         const std::string* cdPre,
                                                         const std::string* cdPost,
                                                         const std::string* challenge,
                                                         int onlyRecid)
{
    std::vector<std::string> addresses;
    const size_t sigLen = 65;
    const size_t sigHexLen = 130;

    if (signature->length() < sigHexLen || challenge->empty()) {
        return addresses;
    }
    const char* sigStr = signature->c_str();
    if (sigStr[0] == '0' && (sigStr[1] == 'x' || sigStr[1] == 'X')) {
        sigStr += 2;
    }
    uint8_t sigBytes[sigLen];
    Util::ConvertHexToBytes(sigBytes, sigStr, sigLen);

    uint8_t authData[WAB_MAX_AUTH_DATA];
    size_t authDataLen = 0;
    if (!hexToBytesStrict(authDataHex, authData, sizeof(authData), &authDataLen)) {
        Serial.println("[P256] webauthn: bad authData hex");
        return addresses;
    }

    static const char* const rpIds[] = { GARAGE_WEBAUTHN_RP_ID };
    uint8_t digest[32];
    wab_result r = wab_digest(authData, authDataLen,
                              cdPre->c_str(), cdPre->length(),
                              cdPost->c_str(), cdPost->length(),
                              challenge->c_str(), challenge->length(),
                              rpIds, sizeof(rpIds) / sizeof(rpIds[0]), digest);
    if (r != WAB_OK) {
        Serial.printf("[P256] webauthn rejected: %s\n", wab_result_name(r));
        return addresses;
    }

    for (int recid = (onlyRecid >= 0 && onlyRecid <= 3) ? onlyRecid : 0;
         recid <= ((onlyRecid >= 0 && onlyRecid <= 3) ? onlyRecid : 3); recid++) {
        std::string addr = ECRecoverFromHashP256WithRecid(sigBytes, digest, recid);
        if (!addr.empty()) {
            addresses.push_back(addr);
        }
    }
    return addresses;
}

std::string P256PublicKeyToAddress(const uint8_t* publicKey65)
{
    if (publicKey65[0] != 0x04) {
        return "";
    }
    // keccak256(x || y) - 64 bytes
    uint8_t hashed[32];
    keccak_256(publicKey65 + 1, 64, hashed);
    // Address = last 20 bytes
    return Util::ConvertBytesToHex(hashed + 12, 20);
}
