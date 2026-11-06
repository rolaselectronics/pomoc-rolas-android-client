/*
 * Pomoc Rolas - SecureVNCPlugin (UltraVNC) server-side support for LibVNCServer.
 *
 * Copyright (C) 2026 Rolas Electronics
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */
#ifndef ROLAS_SECUREVNC_H
#define ROLAS_SECUREVNC_H

#include <rfb/rfb.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Generates the server RSA key and registers SecureVNCPlugin (security type
 * 0x73) as the only security type offered to viewers.  The passphrase must be
 * the same as the one configured in the UltraVNC viewers.
 *
 * Returns TRUE on success.  Safe to call more than once: later calls only
 * update the passphrase.
 */
rfbBool rolasSecureVncInit(const char *passphrase);

/* Unregisters the security handler (connections are no longer accepted). */
void rolasSecureVncShutdown(void);

#ifdef __cplusplus
}
#endif

#endif
