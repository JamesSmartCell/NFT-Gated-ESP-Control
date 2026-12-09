#include "WebAuthnBinding.h"

#include <stdio.h>
#include <string.h>

#include "Trezor/sha3.h"

#ifdef WAB_HOST_TEST
#include "Trezor/sha2.h"
static void wab_sha256(const uint8_t *data, size_t len, uint8_t out[32]) { sha256_Raw(data, len, out); }
#else
#include "mbedtls/sha256.h"
static void wab_sha256(const uint8_t *data, size_t len, uint8_t out[32]) { mbedtls_sha256(data, len, out, 0); }
#endif

static const char CD_PRE_TAIL[] = "\"challenge\":\"";
static const char CD_TYPE[] = "\"type\":\"webauthn.get\"";

static size_t count_occurrences(const char *hay, size_t hayLen, const char *needle)
{
    size_t n = strlen(needle), count = 0;
    if (n == 0 || hayLen < n) return 0;
    for (size_t i = 0; i + n <= hayLen; i++) {
        if (memcmp(hay + i, needle, n) == 0) count++;
    }
    return count;
}

void wab_challenge_b64url(const char *challenge, size_t challengeLen, char out[WAB_CHALLENGE_B64_LEN + 1])
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    char prefix[48];
    int prefixLen = snprintf(prefix, sizeof(prefix), "\x19" "Ethereum Signed Message:\n%u", (unsigned)challengeLen);
    uint8_t msg[sizeof(prefix) + 128];
    uint8_t hash[32];
    size_t msgLen = 0;
    if (prefixLen < 0) prefixLen = 0;
    if (challengeLen > 128) challengeLen = 128; /* device challenges are ~20 chars */
    memcpy(msg, prefix, (size_t)prefixLen);
    msgLen = (size_t)prefixLen;
    memcpy(msg + msgLen, challenge, challengeLen);
    msgLen += challengeLen;
    keccak_256(msg, msgLen, hash);

    /* 32 bytes -> 43 base64url chars, no padding */
    size_t o = 0;
    for (size_t i = 0; i < 30; i += 3) {
        uint32_t v = ((uint32_t)hash[i] << 16) | ((uint32_t)hash[i + 1] << 8) | hash[i + 2];
        out[o++] = alphabet[(v >> 18) & 63];
        out[o++] = alphabet[(v >> 12) & 63];
        out[o++] = alphabet[(v >> 6) & 63];
        out[o++] = alphabet[v & 63];
    }
    {
        uint32_t v = ((uint32_t)hash[30] << 16) | ((uint32_t)hash[31] << 8);
        out[o++] = alphabet[(v >> 18) & 63];
        out[o++] = alphabet[(v >> 12) & 63];
        out[o++] = alphabet[(v >> 6) & 63];
    }
    out[o] = '\0';
}

wab_result wab_digest(const uint8_t *authData, size_t authDataLen,
                      const char *cdPre, size_t cdPreLen,
                      const char *cdPost, size_t cdPostLen,
                      const char *challenge, size_t challengeLen,
                      const char *const *rpIds, size_t rpIdCount,
                      uint8_t digest[32])
{
    static uint8_t clientData[WAB_MAX_CLIENT_DATA];
    uint8_t buf[WAB_MAX_AUTH_DATA + 32];
    uint8_t hash[32];
    char challengeB64[WAB_CHALLENGE_B64_LEN + 1];
    size_t tailLen = sizeof(CD_PRE_TAIL) - 1;

    if (!authData || !cdPre || !cdPost || !challenge || !rpIds || challengeLen == 0) return WAB_ERR_ARGS;
    if (authDataLen > WAB_MAX_AUTH_DATA) return WAB_ERR_ARGS;
    if (cdPreLen + WAB_CHALLENGE_B64_LEN + cdPostLen > WAB_MAX_CLIENT_DATA) return WAB_ERR_ARGS;
    if (authDataLen < 37) return WAB_ERR_AUTH_DATA;

    /* rpIdHash (first 32 bytes) must be SHA256 of an allowed RP ID */
    {
        int match = 0;
        for (size_t i = 0; i < rpIdCount && !match; i++) {
            if (!rpIds[i]) continue;
            wab_sha256((const uint8_t *)rpIds[i], strlen(rpIds[i]), hash);
            match = memcmp(hash, authData, 32) == 0;
        }
        if (!match) return WAB_ERR_RP_ID;
    }
    /* flags: UP (0x01) and UV (0x04) — the wallet asks for userVerification: required */
    if ((authData[32] & 0x05) != 0x05) return WAB_ERR_FLAGS;

    /* cdPre must end with "challenge":" (the only challenge key); cdPost starts with the closing quote */
    if (cdPreLen < tailLen || memcmp(cdPre + cdPreLen - tailLen, CD_PRE_TAIL, tailLen) != 0) return WAB_ERR_CLIENT_DATA;
    if (count_occurrences(cdPre, cdPreLen, "\"challenge\"") != 1) return WAB_ERR_CLIENT_DATA;
    if (cdPostLen < 2 || cdPost[0] != '"') return WAB_ERR_CLIENT_DATA;
    if (count_occurrences(cdPost, cdPostLen, "\"challenge\"") != 0) return WAB_ERR_CLIENT_DATA;
    if (cdPre[0] != '{' || cdPost[cdPostLen - 1] != '}') return WAB_ERR_CLIENT_DATA;

    /* clientDataJSON = cdPre + base64url(personal_sign hash of OUR challenge) + cdPost */
    wab_challenge_b64url(challenge, challengeLen, challengeB64);
    memcpy(clientData, cdPre, cdPreLen);
    memcpy(clientData + cdPreLen, challengeB64, WAB_CHALLENGE_B64_LEN);
    memcpy(clientData + cdPreLen + WAB_CHALLENGE_B64_LEN, cdPost, cdPostLen);
    size_t clientDataLen = cdPreLen + WAB_CHALLENGE_B64_LEN + cdPostLen;
    if (count_occurrences((const char *)clientData, clientDataLen, CD_TYPE) != 1) return WAB_ERR_TYPE;

    /* digest = SHA256(authenticatorData || SHA256(clientDataJSON)) */
    wab_sha256(clientData, clientDataLen, hash);
    memcpy(buf, authData, authDataLen);
    memcpy(buf + authDataLen, hash, 32);
    wab_sha256(buf, authDataLen + 32, digest);
    return WAB_OK;
}

const char *wab_result_name(wab_result r)
{
    switch (r) {
    case WAB_OK: return "ok";
    case WAB_ERR_ARGS: return "bad_args";
    case WAB_ERR_AUTH_DATA: return "bad_auth_data";
    case WAB_ERR_RP_ID: return "rp_id_mismatch";
    case WAB_ERR_FLAGS: return "user_verification_required";
    case WAB_ERR_CLIENT_DATA: return "bad_client_data";
    case WAB_ERR_TYPE: return "not_webauthn_get";
    }
    return "unknown";
}
