/*
 * Pomoc Rolas - SecureVNCPlugin (UltraVNC) server-side support for LibVNCServer.
 *
 * Copyright (C) 2026 Rolas Electronics
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * Wire format mirrors UltraVNC winvnc (vncclient.cpp, AuthSecureVNCPlugin)
 * together with SecureVNCPlugin 64-bit as shipped with UltraVNC 1.8.x:
 *
 *   server -> viewer : u8 count=1, u8 0x73                    (security types)
 *   viewer -> server : u8 0x73
 *   server -> viewer : u16le len, challenge[len], u8 passphraseused
 *   viewer -> server : u16le len, response[len]
 *   ----- from here on every byte in both directions is encrypted -----
 *   viewer -> server : u16le len, passphrase[len]
 *   server -> viewer : u32be result (0 = OK, 1 = failed + u32be len + reason)
 *
 * challenge = u8 pluginId(1), u8 version(2), u32le serverIdLen, serverId,
 *             u32le flags, u16le clientAuthKeyIdLen, keyId, salt[8], iv[16],
 *             u16le encKeyLen, AES-256-OFB(PBKDF2(DEFAULT_PASSWORD, salt), iv,
 *             PKCS#1 RSAPublicKey), SHA1(salt || RSAPublicKey)
 * response  = u32le flags, u16le len, RSA-PKCS1v15(keyMaterial), u16le sigLen, sig
 * keyMaterial (rsaBytes - 12 bytes): two halves derive the server->viewer and
 * viewer->server AES-256 keys via PBKDF2-HMAC-SHA1(half, "", 4097); the last
 * 16 bytes are the OFB IV for both directions.
 */
#include "rolas_securevnc.h"

#include <errno.h>
#include <pthread.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/select.h>

#include <mbedtls/aes.h>
#include <mbedtls/asn1write.h>
#include <mbedtls/bignum.h>
#include <mbedtls/constant_time.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/rsa.h>
#include <mbedtls/sha1.h>

#define SVNC_SECTYPE              0x73
#define SVNC_PLUGIN_ID            1
#define SVNC_PLUGIN_VERSION       2
#define SVNC_CIPHER_AES           0x0001
#define SVNC_KEY_256              0x4000
#define SVNC_CIPHER_MASK          0x00FF
#define SVNC_KEY_MASK             0xFF00
#define SVNC_NEW_KEY              0x00800000
#define SVNC_CHALLENGE_FLAGS      (SVNC_CIPHER_AES | SVNC_KEY_256 | SVNC_NEW_KEY)
#define SVNC_PBKDF2_ITERATIONS    4097
#define SVNC_RSA_BITS             2048
#define SVNC_PASSPHRASE_SENT      1
#define SVNC_MAX_RESPONSE         2024
#define SVNC_MAX_PASSPHRASE       1024
#define SVNC_RBUF                 8192

static const unsigned char svncDefaultPassword[32] = {
    0x69, 0xF4, 0xA4, 0x7C, 0xF8, 0xF1, 0xA6, 0x11, 0xC1, 0x05, 0x81, 0xC4,
    0x95, 0x49, 0xAF, 0x4E, 0xB9, 0x55, 0x22, 0x69, 0x2F, 0x68, 0x32, 0xF4,
    0xD5, 0x64, 0x5D, 0xF5, 0xE2, 0x37, 0x02, 0x70
};

typedef struct {
    mbedtls_aes_context enc;          /* server -> viewer */
    unsigned char encIv[16];
    size_t encOff;
    mbedtls_aes_context dec;          /* viewer -> server */
    unsigned char decIv[16];
    size_t decOff;
    unsigned char rbuf[SVNC_RBUF];    /* already decrypted, not yet consumed */
    int rpos, rlen;
} svncStream;

static pthread_mutex_t svncLock = PTHREAD_MUTEX_INITIALIZER;
static int svncReady = 0;
static int svncRegistered = 0;
static mbedtls_entropy_context svncEntropy;
static mbedtls_ctr_drbg_context svncDrbg;
static mbedtls_rsa_context svncRsa;
static unsigned char svncPubDer[600];
static size_t svncPubDerLen = 0;
static char svncPassphrase[SVNC_MAX_PASSPHRASE + 1];

static void svncCloseExt(rfbClientPtr cl, void *data);
static void svncHandler(rfbClientPtr cl);

static rfbProtocolExtension svncExtension = {
    NULL, NULL, NULL, NULL, NULL, svncCloseExt, NULL, NULL, NULL
};

static rfbSecurityHandler svncSecurityHandler = {
    SVNC_SECTYPE, svncHandler, NULL, RFB_SECURITY_TAG_NONE
};

/* ------------------------------------------------------------------ utils */

static void putLe16(unsigned char *p, unsigned v) { p[0] = v & 0xFF; p[1] = (v >> 8) & 0xFF; }
static void putLe32(unsigned char *p, uint32_t v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }
static unsigned getLe16(const unsigned char *p) { return p[0] | (p[1] << 8); }
static uint32_t getLe32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int svncRandom(unsigned char *out, size_t len)
{
    int ret;
    pthread_mutex_lock(&svncLock);
    ret = mbedtls_ctr_drbg_random(&svncDrbg, out, len);
    pthread_mutex_unlock(&svncLock);
    return ret;
}

static int svncPbkdf2(const unsigned char *pw, size_t pwLen, const unsigned char *salt,
                      size_t saltLen, unsigned char *out, size_t outLen)
{
    static const unsigned char empty[1] = {0};
    return mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA1, pw, pwLen,
                                         saltLen ? salt : empty, saltLen,
                                         SVNC_PBKDF2_ITERATIONS, (uint32_t)outLen, out);
}

static svncStream *svncGet(rfbClientPtr cl)
{
    return (svncStream *)rfbGetExtensionClientData(cl, &svncExtension);
}

/* --------------------------------------------------------- socket hooks */

static int svncReadFromSocket(rfbClientPtr cl, char *buf, int len)
{
    svncStream *s = svncGet(cl);
    int n;
    if (!s)
        return rfbDefaultReadFromSocket(cl, buf, len);
    if (s->rpos < s->rlen) {
        n = s->rlen - s->rpos;
        if (n > len) n = len;
        memcpy(buf, s->rbuf + s->rpos, n);
        s->rpos += n;
        if (s->rpos == s->rlen) s->rpos = s->rlen = 0;
        return n;
    }
    n = rfbDefaultReadFromSocket(cl, buf, len);
    if (n > 0)
        mbedtls_aes_crypt_ofb(&s->dec, (size_t)n, &s->decOff, s->decIv,
                              (unsigned char *)buf, (unsigned char *)buf);
    return n;
}

static int svncPeekAtSocket(rfbClientPtr cl, char *buf, int len)
{
    svncStream *s = svncGet(cl);
    int avail, n;
    if (!s)
        return rfbDefaultPeekAtSocket(cl, buf, len);
    if (len > SVNC_RBUF) len = SVNC_RBUF;
    if (s->rpos > 0) {
        memmove(s->rbuf, s->rbuf + s->rpos, s->rlen - s->rpos);
        s->rlen -= s->rpos;
        s->rpos = 0;
    }
    avail = s->rlen;
    if (avail < len) {
        n = rfbDefaultReadFromSocket(cl, (char *)s->rbuf + s->rlen, len - avail);
        if (n > 0) {
            mbedtls_aes_crypt_ofb(&s->dec, (size_t)n, &s->decOff, s->decIv,
                                  s->rbuf + s->rlen, s->rbuf + s->rlen);
            s->rlen += n;
        } else if (avail == 0) {
            return n;
        }
    }
    n = s->rlen < len ? s->rlen : len;
    memcpy(buf, s->rbuf, n);
    return n;
}

static rfbBool svncHasPendingOnSocket(rfbClientPtr cl)
{
    svncStream *s = svncGet(cl);
    if (s && s->rpos < s->rlen)
        return TRUE;
    return rfbDefaultHasPendingOnSocket(cl);
}

/* Writes everything or fails: a stream cipher cannot resume a partial write. */
static int svncWriteAll(rfbClientPtr cl, const unsigned char *buf, int len)
{
    const int timeout = (cl->screen && cl->screen->maxClientWait) ? cl->screen->maxClientWait : rfbMaxClientWait;
    while (len > 0) {
        int n = rfbDefaultWriteToSocket(cl, (const char *)buf, len);
        if (n > 0) {
            buf += n;
            len -= n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            fd_set fds;
            struct timeval tv;
            if (cl->sock == RFB_INVALID_SOCKET)
                return -1;
            FD_ZERO(&fds);
            FD_SET(cl->sock, &fds);
            tv.tv_sec = timeout / 1000;
            tv.tv_usec = (timeout % 1000) * 1000;
            n = select(cl->sock + 1, NULL, &fds, NULL, &tv);
            if (n > 0 || (n < 0 && errno == EINTR))
                continue;
            errno = (n == 0) ? ETIMEDOUT : errno;
            return -1;
        }
        if (n == 0)
            errno = EPIPE;
        return -1;
    }
    return 0;
}

static int svncWriteToSocket(rfbClientPtr cl, const char *buf, int len)
{
    svncStream *s = svncGet(cl);
    unsigned char tmp[4096];
    int done = 0;
    if (!s)
        return rfbDefaultWriteToSocket(cl, buf, len);
    while (done < len) {
        int chunk = len - done;
        if (chunk > (int)sizeof(tmp)) chunk = sizeof(tmp);
        mbedtls_aes_crypt_ofb(&s->enc, (size_t)chunk, &s->encOff, s->encIv,
                              (const unsigned char *)buf + done, tmp);
        if (svncWriteAll(cl, tmp, chunk) < 0) {
            /* cipher state already advanced: never let the caller retry */
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                errno = EPIPE;
            mbedtls_platform_zeroize(tmp, sizeof(tmp));
            return -1;
        }
        done += chunk;
    }
    mbedtls_platform_zeroize(tmp, sizeof(tmp));
    return len;
}

static void svncCloseExt(rfbClientPtr cl, void *data)
{
    svncStream *s = (svncStream *)data;
    (void)cl;
    if (!s) return;
    mbedtls_aes_free(&s->enc);
    mbedtls_aes_free(&s->dec);
    mbedtls_platform_zeroize(s, sizeof(*s));
    /* libvncserver frees the extension data pointer itself only on disable;
       on close it just forgets it, so release it here. */
    free(s);
}

/* ------------------------------------------------------------ handshake */

static void svncFail(rfbClientPtr cl, const char *why)
{
    rfbErr("SecureVNC: %s\n", why);
    rfbCloseClient(cl);
}

static int svncBuildChallenge(unsigned char *out, size_t outSize, size_t *outLen)
{
    unsigned char salt[8], iv[16], ivWork[16], key[32];
    unsigned char enc[sizeof(svncPubDer)];
    unsigned char hash[20];
    mbedtls_aes_context aes;
    mbedtls_sha1_context sha;
    size_t ivOff = 0, pos = 0;
    int ret = -1;

    if (outSize < 2 + 4 + 4 + 2 + 8 + 16 + 2 + svncPubDerLen + 20)
        return -1;
    if (svncRandom(salt, sizeof(salt)) || svncRandom(iv, sizeof(iv)))
        return -1;
    if (svncPbkdf2(svncDefaultPassword, sizeof(svncDefaultPassword), salt, sizeof(salt), key, sizeof(key)))
        return -1;

    mbedtls_aes_init(&aes);
    memcpy(ivWork, iv, sizeof(iv));
    if (mbedtls_aes_setkey_enc(&aes, key, 256) == 0 &&
        mbedtls_aes_crypt_ofb(&aes, svncPubDerLen, &ivOff, ivWork, svncPubDer, enc) == 0) {
        mbedtls_sha1_init(&sha);
        if (mbedtls_sha1_starts(&sha) == 0 &&
            mbedtls_sha1_update(&sha, salt, sizeof(salt)) == 0 &&
            mbedtls_sha1_update(&sha, svncPubDer, svncPubDerLen) == 0 &&
            mbedtls_sha1_finish(&sha, hash) == 0)
            ret = 0;
        mbedtls_sha1_free(&sha);
    }
    mbedtls_aes_free(&aes);
    mbedtls_platform_zeroize(key, sizeof(key));
    if (ret)
        return -1;

    out[pos++] = SVNC_PLUGIN_ID;
    out[pos++] = SVNC_PLUGIN_VERSION;
    putLe32(out + pos, 0); pos += 4;                    /* server identification */
    putLe32(out + pos, SVNC_CHALLENGE_FLAGS); pos += 4;
    putLe16(out + pos, 0); pos += 2;                    /* client auth key id */
    memcpy(out + pos, salt, 8); pos += 8;
    memcpy(out + pos, iv, 16); pos += 16;
    putLe16(out + pos, (unsigned)svncPubDerLen); pos += 2;
    memcpy(out + pos, enc, svncPubDerLen); pos += svncPubDerLen;
    memcpy(out + pos, hash, 20); pos += 20;
    *outLen = pos;
    return 0;
}

static void svncHandler(rfbClientPtr cl)
{
    unsigned char challenge[1024], hdr[4], response[SVNC_MAX_RESPONSE];
    unsigned char keyMaterial[SVNC_RSA_BITS / 8], svKey[32], vsKey[32];
    unsigned char pass[SVNC_MAX_PASSPHRASE];
    char expected[SVNC_MAX_PASSPHRASE + 1];
    size_t challengeLen = 0, kmLen = 0, half, expectedLen;
    unsigned respLen, encLen, passLen;
    uint32_t flags, result;
    unsigned char passphraseUsed = SVNC_PASSPHRASE_SENT;
    svncStream *s;
    int ok, rc;

    if (!svncReady) {
        svncFail(cl, "not initialised");
        return;
    }

    /* 1. challenge */
    if (svncBuildChallenge(challenge, sizeof(challenge), &challengeLen) != 0) {
        svncFail(cl, "cannot build challenge");
        return;
    }
    putLe16(hdr, (unsigned)challengeLen);
    if (rfbWriteExact(cl, (char *)hdr, 2) < 0 ||
        rfbWriteExact(cl, (char *)challenge, (int)challengeLen) < 0 ||
        rfbWriteExact(cl, (char *)&passphraseUsed, 1) < 0) {
        svncFail(cl, "write challenge failed");
        return;
    }

    /* 2. response */
    if (rfbReadExact(cl, (char *)hdr, 2) <= 0) {
        svncFail(cl, "read response length failed");
        return;
    }
    respLen = getLe16(hdr);
    if (respLen < 8 || respLen > SVNC_MAX_RESPONSE) {
        svncFail(cl, "bad response length");
        return;
    }
    if (rfbReadExact(cl, (char *)response, (int)respLen) <= 0) {
        svncFail(cl, "read response failed");
        return;
    }
    flags = getLe32(response);
    encLen = getLe16(response + 4);
    if ((flags & SVNC_CIPHER_MASK) != SVNC_CIPHER_AES || (flags & SVNC_KEY_MASK) != SVNC_KEY_256) {
        svncFail(cl, "viewer selected an unsupported cipher");
        return;
    }
    if (encLen != mbedtls_rsa_get_len(&svncRsa) || 6u + encLen + 2u > respLen) {
        svncFail(cl, "bad encrypted key length");
        return;
    }
    /* client authentication signature (u16 len + data) is optional and not required here */

    pthread_mutex_lock(&svncLock);
    /* svncLock is held: use the DRBG directly (svncRandom would self-deadlock) */
    rc = mbedtls_rsa_rsaes_pkcs1_v15_decrypt(&svncRsa, mbedtls_ctr_drbg_random, &svncDrbg, &kmLen,
                                             response + 6, keyMaterial, sizeof(keyMaterial));
    pthread_mutex_unlock(&svncLock);
    if (rc != 0 || kmLen < 16 + 2) {
        svncFail(cl, "key material decryption failed");
        return;
    }

    /* 3. derive session keys (single AES, OFB) */
    half = (kmLen - 16) / 2;
    if (svncPbkdf2(keyMaterial, half, NULL, 0, svKey, sizeof(svKey)) ||
        svncPbkdf2(keyMaterial + half, half, NULL, 0, vsKey, sizeof(vsKey))) {
        mbedtls_platform_zeroize(keyMaterial, sizeof(keyMaterial));
        svncFail(cl, "key derivation failed");
        return;
    }
    s = (svncStream *)calloc(1, sizeof(*s));
    if (!s) {
        svncFail(cl, "out of memory");
        return;
    }
    mbedtls_aes_init(&s->enc);
    mbedtls_aes_init(&s->dec);
    mbedtls_aes_setkey_enc(&s->enc, svKey, 256);
    mbedtls_aes_setkey_enc(&s->dec, vsKey, 256);   /* OFB only ever encrypts the IV */
    memcpy(s->encIv, keyMaterial + kmLen - 16, 16);
    memcpy(s->decIv, keyMaterial + kmLen - 16, 16);
    mbedtls_platform_zeroize(keyMaterial, sizeof(keyMaterial));
    mbedtls_platform_zeroize(svKey, sizeof(svKey));
    mbedtls_platform_zeroize(vsKey, sizeof(vsKey));

    if (!rfbEnableExtension(cl, &svncExtension, s)) {
        svncCloseExt(cl, s);
        svncFail(cl, "cannot attach cipher");
        return;
    }
    /* 4. everything from now on is encrypted */
    cl->readFromSocket = svncReadFromSocket;
    cl->peekAtSocket = svncPeekAtSocket;
    cl->hasPendingOnSocket = svncHasPendingOnSocket;
    cl->writeToSocket = svncWriteToSocket;

    /* 5. passphrase check */
    if (rfbReadExact(cl, (char *)hdr, 2) <= 0) {
        svncFail(cl, "read passphrase length failed");
        return;
    }
    passLen = getLe16(hdr);
    if (passLen > SVNC_MAX_PASSPHRASE) {
        svncFail(cl, "passphrase too long");
        return;
    }
    if (passLen > 0 && rfbReadExact(cl, (char *)pass, (int)passLen) <= 0) {
        svncFail(cl, "read passphrase failed");
        return;
    }
    pthread_mutex_lock(&svncLock);
    memcpy(expected, svncPassphrase, sizeof(expected));
    pthread_mutex_unlock(&svncLock);
    expectedLen = strlen(expected);
    ok = expectedLen > 0 && passLen == expectedLen &&
         mbedtls_ct_memcmp(pass, expected, expectedLen) == 0;
    mbedtls_platform_zeroize(pass, sizeof(pass));
    mbedtls_platform_zeroize(expected, sizeof(expected));

    if (!ok) {
        static const char reason[] = "Nieprawidlowe haslo / wrong passphrase";
        uint32_t len = Swap32IfLE((uint32_t)(sizeof(reason) - 1));
        rfbErr("SecureVNC: wrong passphrase from viewer\n");
        sleep(2);   /* slow down guessing */
        result = Swap32IfLE(rfbVncAuthFailed);
        if (rfbWriteExact(cl, (char *)&result, 4) >= 0 &&
            rfbWriteExact(cl, (char *)&len, 4) >= 0)
            rfbWriteExact(cl, reason, (int)sizeof(reason) - 1);
        rfbCloseClient(cl);
        return;
    }

    result = Swap32IfLE(rfbVncAuthOK);
    if (rfbWriteExact(cl, (char *)&result, 4) < 0) {
        svncFail(cl, "write auth result failed");
        return;
    }
    rfbLog("SecureVNC: viewer authenticated, session encrypted (AES-256-OFB)\n");
    cl->state = RFB_INITIALISATION;
}

/* ----------------------------------------------------------------- setup */

static int svncExportPublicKey(void)
{
    mbedtls_mpi n, e;
    unsigned char *p = svncPubDer + sizeof(svncPubDer);
    size_t len = 0;
    int ret;

    mbedtls_mpi_init(&n);
    mbedtls_mpi_init(&e);
    ret = mbedtls_rsa_export(&svncRsa, &n, NULL, NULL, NULL, &e);
    if (ret == 0) {
        do {
            if ((ret = mbedtls_asn1_write_mpi(&p, svncPubDer, &e)) < 0) break;
            len += ret;
            if ((ret = mbedtls_asn1_write_mpi(&p, svncPubDer, &n)) < 0) break;
            len += ret;
            if ((ret = mbedtls_asn1_write_len(&p, svncPubDer, len)) < 0) break;
            len += ret;
            if ((ret = mbedtls_asn1_write_tag(&p, svncPubDer, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) < 0) break;
            len += ret;
            ret = 0;
        } while (0);
    }
    mbedtls_mpi_free(&n);
    mbedtls_mpi_free(&e);
    if (ret != 0)
        return -1;
    memmove(svncPubDer, p, len);
    svncPubDerLen = len;
    return 0;
}

rfbBool rolasSecureVncInit(const char *passphrase)
{
    static const char pers[] = "pomoc-rolas-securevnc";
    if (!passphrase || !*passphrase || strlen(passphrase) > SVNC_MAX_PASSPHRASE) {
        rfbErr("SecureVNC: passphrase missing or too long\n");
        return FALSE;
    }

    pthread_mutex_lock(&svncLock);
    strncpy(svncPassphrase, passphrase, SVNC_MAX_PASSPHRASE);
    svncPassphrase[SVNC_MAX_PASSPHRASE] = '\0';
    if (!svncReady) {
        int ret;
        mbedtls_entropy_init(&svncEntropy);
        mbedtls_ctr_drbg_init(&svncDrbg);
        mbedtls_rsa_init(&svncRsa);
        ret = mbedtls_ctr_drbg_seed(&svncDrbg, mbedtls_entropy_func, &svncEntropy,
                                    (const unsigned char *)pers, sizeof(pers) - 1);
        if (ret == 0)
            ret = mbedtls_rsa_set_padding(&svncRsa, MBEDTLS_RSA_PKCS_V15, MBEDTLS_MD_NONE);
        if (ret == 0)
            ret = mbedtls_rsa_gen_key(&svncRsa, mbedtls_ctr_drbg_random, &svncDrbg, SVNC_RSA_BITS, 65537);
        if (ret == 0)
            ret = svncExportPublicKey();
        if (ret != 0) {
            mbedtls_rsa_free(&svncRsa);
            mbedtls_ctr_drbg_free(&svncDrbg);
            mbedtls_entropy_free(&svncEntropy);
            pthread_mutex_unlock(&svncLock);
            rfbErr("SecureVNC: key generation failed (%d)\n", ret);
            return FALSE;
        }
        svncReady = 1;
    }
    if (!svncRegistered) {
        rfbRegisterChannelSecurityHandler(&svncSecurityHandler);
        svncRegistered = 1;
    }
    pthread_mutex_unlock(&svncLock);
    rfbLog("SecureVNC: ready (RSA-%d, AES-256-OFB)\n", SVNC_RSA_BITS);
    return TRUE;
}

void rolasSecureVncShutdown(void)
{
    pthread_mutex_lock(&svncLock);
    if (svncRegistered) {
        rfbUnregisterChannelSecurityHandler(&svncSecurityHandler);
        svncRegistered = 0;
    }
    pthread_mutex_unlock(&svncLock);
}
