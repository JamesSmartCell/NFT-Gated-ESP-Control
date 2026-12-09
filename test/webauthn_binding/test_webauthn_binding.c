/*
 * Host test for src/WebAuthnBinding.c (plain C, no ESP32 needed).
 *   ./run.sh   (needs a C compiler and the Web3E Trezor sources; see run.sh)
 * Vectors come from gen-vectors.mjs: a real P-256 WebAuthn-style assertion made
 * with the same challenge encoding SmartLayerWallet uses.
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "WebAuthnBinding.h"
#include "Trezor/ecdsa.h"
#include "Trezor/nist256p1.h"
#include "Trezor/sha3.h"
#include "vectors.h"

/* Trezor rand.c on the device seeds from Arduino micros(); stub it on the host. */
unsigned long micros(void) { return 12345; }

static int failures = 0;
#define CHECK(cond, msg) do { if (!(cond)) { printf("FAIL: %s\n", msg); failures++; } else { printf("ok   %s\n", msg); } } while (0)

static void hex2bin(const char *hex, uint8_t *out, size_t *len)
{
    size_t n = strlen(hex) / 2;
    for (size_t i = 0; i < n; i++) sscanf(hex + 2 * i, "%2hhx", &out[i]);
    *len = n;
}

static void bin2hex(const uint8_t *b, size_t n, char *out)
{
    for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]);
}

/* Recover across recids like the firmware and report whether the expected address is among them. */
static int recovers_expected(const uint8_t digest[32])
{
    uint8_t sig[65];
    size_t n;
    hex2bin(V_SIG_HEX, sig, &n);
    for (int recid = 0; recid <= 3; recid++) {
        uint8_t pub[65];
        if (ecdsa_recover_pub_from_sig(&nist256p1, pub, sig, digest, recid) != 0) continue;
        uint8_t h[32];
        char hex[41];
        keccak_256(pub + 1, 64, h);
        bin2hex(h + 12, 20, hex);
        if (strcmp(hex, V_ADDR_HEX) == 0) return 1;
    }
    return 0;
}

static const char *const RP_IDS[] = { "percolate.one" };

static wab_result run(const char *challenge, const char *pre, const char *post, const uint8_t *ad, size_t adLen,
                      uint8_t digest[32])
{
    return wab_digest(ad, adLen, pre, strlen(pre), post, strlen(post), challenge, strlen(challenge), RP_IDS, 1, digest);
}

int main(void)
{
    uint8_t ad[64], digest[32];
    size_t adLen;
    char ch[WAB_CHALLENGE_B64_LEN + 1], hex[65];
    hex2bin(V_AUTH_DATA_HEX, ad, &adLen);

    wab_challenge_b64url(V_CHALLENGE, strlen(V_CHALLENGE), ch);
    CHECK(strcmp(ch, V_CH_B64) == 0, "challenge encoding = base64url(hashMessage(challenge)) like the wallet");

    CHECK(run(V_CHALLENGE, V_CD_PRE, V_CD_POST, ad, adLen, digest) == WAB_OK, "valid assertion accepted");
    bin2hex(digest, 32, hex);
    CHECK(strcmp(hex, V_DIGEST_HEX) == 0, "rebuilt digest equals the digest the browser signed");
    CHECK(recovers_expected(digest), "signature recovers the signer's key address");

    /* Replay: same sig/authData/clientData halves, device has moved on to a new challenge */
    CHECK(run("Apples-1234abcd", V_CD_PRE, V_CD_POST, ad, adLen, digest) == WAB_OK, "other challenge still builds a digest");
    CHECK(!recovers_expected(digest), "replayed signature does NOT recover the signer for a new challenge");

    {
        uint8_t bad[64];
        memcpy(bad, ad, adLen);
        bad[0] ^= 1;
        CHECK(run(V_CHALLENGE, V_CD_PRE, V_CD_POST, bad, adLen, digest) == WAB_ERR_RP_ID, "wrong rpIdHash rejected");
        memcpy(bad, ad, adLen);
        bad[32] = 0x01; /* UP only */
        CHECK(run(V_CHALLENGE, V_CD_PRE, V_CD_POST, bad, adLen, digest) == WAB_ERR_FLAGS, "missing UV rejected");
        CHECK(run(V_CHALLENGE, V_CD_PRE, V_CD_POST, ad, 20, digest) == WAB_ERR_AUTH_DATA, "short authData rejected");
    }
    CHECK(run(V_CHALLENGE, "{\"type\":\"webauthn.create\",\"challenge\":\"", V_CD_POST, ad, adLen, digest) == WAB_ERR_TYPE,
          "webauthn.create rejected");
    CHECK(run(V_CHALLENGE, "{\"type\":\"webauthn.get\",\"challenge\":\"x\",\"challenge\":\"", V_CD_POST, ad, adLen, digest) ==
              WAB_ERR_CLIENT_DATA,
          "second challenge key rejected");
    CHECK(run(V_CHALLENGE, "{\"type\":\"webauthn.get\",\"chall", V_CD_POST, ad, adLen, digest) == WAB_ERR_CLIENT_DATA,
          "cdPre not ending at the challenge rejected");
    CHECK(run(V_CHALLENGE, V_CD_PRE, "x\"}", ad, adLen, digest) == WAB_ERR_CLIENT_DATA, "cdPost without closing quote rejected");
    CHECK(run("", V_CD_PRE, V_CD_POST, ad, adLen, digest) == WAB_ERR_ARGS, "empty device challenge rejected");

    printf(failures ? "\n%d FAILED\n" : "\nall passed\n", failures);
    return failures ? 1 : 0;
}
