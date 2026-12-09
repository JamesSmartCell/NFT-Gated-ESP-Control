/**
 * WebAuthn challenge binding for the P-256 garage door APIs.
 *
 * The client never sends the challenge or a digest. It sends the passkey
 * signature, the authenticatorData and the clientDataJSON split around the
 * challenge value (cdPre ends with "challenge":"  and cdPost starts with the
 * closing quote). The device rebuilds the challenge from its OWN
 * currentChallenge exactly as SmartLayerWallet passes it to
 * navigator.credentials.get():
 *
 *   challengeBytes = keccak256("\x19Ethereum Signed Message:\n" + len + currentChallenge)
 *   challengeB64   = base64url(challengeBytes)            (43 chars, no padding)
 *   clientDataJSON = cdPre + challengeB64 + cdPost
 *   digest         = SHA256(authenticatorData || SHA256(clientDataJSON))
 *
 * A signature over any other challenge recovers a different (random) key, so
 * replaying an old sig against a new challenge fails the NFT check.
 *
 * Plain C so it can be unit-tested on a host (test/webauthn_binding).
 */
#ifndef WEBAUTHN_BINDING_H
#define WEBAUTHN_BINDING_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WAB_CHALLENGE_B64_LEN 43
#define WAB_MAX_AUTH_DATA 255
#define WAB_MAX_CLIENT_DATA 640

typedef enum {
    WAB_OK = 0,
    WAB_ERR_ARGS,          /* missing / oversized input */
    WAB_ERR_AUTH_DATA,     /* authenticatorData shorter than 37 bytes */
    WAB_ERR_RP_ID,         /* rpIdHash is not SHA256 of an allowed RP ID */
    WAB_ERR_FLAGS,         /* user presence + user verification not both set */
    WAB_ERR_CLIENT_DATA,   /* cdPre/cdPost not split around "challenge":"…" */
    WAB_ERR_TYPE           /* clientDataJSON is not "type":"webauthn.get" */
} wab_result;

/** base64url(keccak256(EIP-191(challenge))) into out (44 bytes incl. NUL). */
void wab_challenge_b64url(const char *challenge, size_t challengeLen, char out[WAB_CHALLENGE_B64_LEN + 1]);

/**
 * Rebuild the WebAuthn digest from the device's own challenge.
 * rpIds: allowed RP IDs (e.g. "percolate.one").
 */
wab_result wab_digest(const uint8_t *authData, size_t authDataLen,
                      const char *cdPre, size_t cdPreLen,
                      const char *cdPost, size_t cdPostLen,
                      const char *challenge, size_t challengeLen,
                      const char *const *rpIds, size_t rpIdCount,
                      uint8_t digest[32]);

const char *wab_result_name(wab_result r);

#ifdef __cplusplus
}
#endif

#endif /* WEBAUTHN_BINDING_H */
