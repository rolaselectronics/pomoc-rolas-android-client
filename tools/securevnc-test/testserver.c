/* Test harness: libvncserver + Rolas SecureVNC. usage: testserver PASS [listenport] | PASS rep HOST PORT ID */
#include <rfb/rfb.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "rolas_securevnc.h"
int main(int argc, char **argv) {
    int w = 320, h = 200, x, y;
    rfbScreenInfoPtr s;
    if (argc < 2) return 2;
    s = rfbGetScreen(&argc, argv, w, h, 8, 3, 4);
    s->frameBuffer = malloc(w * h * 4);
    for (y = 0; y < h; y++) for (x = 0; x < w; x++) {
        unsigned char *p = (unsigned char *)s->frameBuffer + (y * w + x) * 4;
        p[0] = x; p[1] = y; p[2] = (x ^ y); p[3] = 0;
    }
    s->alwaysShared = TRUE;
    s->cursor = NULL;
    if (argc >= 6 && strcmp(argv[2], "rep") == 0) {
        s->port = -1; s->ipv6port = -1;
    } else {
        s->port = argc >= 3 ? atoi(argv[2]) : 5959; s->ipv6port = -1;
    }
    s->httpPort = -1;
    if (!rolasSecureVncInit(argv[1])) return 1;
    rfbInitServer(s);
    rfbRunEventLoop(s, -1, TRUE);
    if (argc >= 6 && strcmp(argv[2], "rep") == 0) {
        rfbClientPtr cl = rfbUltraVNCRepeaterMode2Connection(s, argv[3], atoi(argv[4]), argv[5]);
        if (!cl) { fprintf(stderr, "repeater connect failed\n"); return 3; }
        fprintf(stderr, "connected to repeater as %s\n", argv[5]);
    }
    for (;;) sleep(1);
}
