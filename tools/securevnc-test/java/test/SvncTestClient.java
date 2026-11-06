package test;

import com.iiordanov.bVNC.RfbAuthChannel;
import com.iiordanov.bVNC.SecureVNCPluginSecurity;
import com.iiordanov.bVNC.SecureVncConfig;
import com.tigervnc.rdr.InStream;
import com.tigervnc.rdr.OutStream;

import java.io.*;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/**
 * Viewer-side test using bVNC's SecureVNCPlugin implementation (tested by its
 * author against real UltraVNC servers).
 * usage: SvncTestClient host port passphrase [repeaterId]
 * exit 0 = full encrypted session verified, 2 = auth rejected, 1 = error
 */
public class SvncTestClient {
    static InStream in;
    static OutStream out;

    public static void main(String[] a) throws Exception {
        String host = a[0];
        int port = Integer.parseInt(a[1]);
        String pass = a[2];
        String rep = a.length > 3 ? a[3] : null;
        Socket sock = new Socket(host, port);
        sock.setSoTimeout(20000);
        InputStream rawIn = new BufferedInputStream(sock.getInputStream());
        OutputStream rawOut = sock.getOutputStream();
        DataInputStream din = new DataInputStream(rawIn);
        if (rep != null) {
            byte[] hello = new byte[12];
            din.readFully(hello);
            System.out.println("repeater says: " + new String(hello).trim());
            byte[] id = new byte[250];
            byte[] s = rep.getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(s, 0, id, 0, s.length);
            rawOut.write(id);
            rawOut.flush();
        }
        byte[] ver = new byte[12];
        din.readFully(ver);
        System.out.println("server version: " + new String(ver).trim());
        rawOut.write("RFB 003.008\n".getBytes(StandardCharsets.US_ASCII));
        rawOut.flush();
        int n = din.readUnsignedByte();
        if (n == 0) { System.out.println("conn failed"); System.exit(1); }
        byte[] types = new byte[n];
        din.readFully(types);
        StringBuilder sb = new StringBuilder();
        boolean has73 = false;
        for (byte t : types) { sb.append(String.format("0x%02x ", t & 0xff)); if ((t & 0xff) == 0x73) has73 = true; }
        System.out.println("security types: " + sb);
        if (!has73) { System.out.println("0x73 not offered"); System.exit(1); }
        rawOut.write(0x73);
        rawOut.flush();

        RfbAuthChannel ch = new RfbAuthChannel() {
            public InStream getInStream() { return in; }
            public OutStream getOutStream() { return out; }
            public void readSecurityResult(boolean u, String t) {}
            public void readConnFailedReason() {}
            public void authenticateVNC(String pw) {}
            public void authenticateNone() {}
            public SecureVncConfig getSecureVncConfig() { return new SecureVncConfig(true, false, null, pass); }
            public InputStream getRawInputStream() { return rawIn; }
            public OutputStream getRawOutputStream() { return rawOut; }
            public void setStreams(InStream i, OutStream o) { in = i; out = o; }
            public boolean confirmProceedWithoutEncryption() { return false; }
        };
        boolean cont;
        try {
            cont = SecureVNCPluginSecurity.authenticate(ch, pass, pass, true, false, null);
        } catch (IOException e) {
            System.out.println("AUTH REJECTED: " + e);
            System.exit(2);
            return;
        }
        System.out.println("SecureVNC handshake OK, continue=" + cont);

        // ClientInit (shared) -> ServerInit, all encrypted
        out.writeU8(1);
        out.flush();
        int w = in.readUnsignedShort(), h = in.readUnsignedShort();
        byte[] pf = new byte[16];
        in.readBytes(pf);
        int nameLen = in.readInt();
        byte[] name = new byte[nameLen];
        in.readBytes(name);
        System.out.println("ServerInit: " + w + "x" + h + " bpp=" + (pf[0] & 0xff) + " name=" + new String(name));

        // SetPixelFormat 32bpp little-endian true colour, rgb shifts 0/8/16
        out.writeU8(0); out.writeU8(0); out.writeU8(0); out.writeU8(0);
        byte[] myPf = {32, 24, 0, 1, 0, (byte) 255, 0, (byte) 255, 0, (byte) 255, 0, 8, 16, 0, 0, 0};
        out.writeBytes(myPf);
        // SetEncodings: Raw only
        out.writeU8(2); out.writeU8(0); out.writeU16(1); out.writeU32(0);
        // FramebufferUpdateRequest full
        out.writeU8(3); out.writeU8(0); out.writeU16(0); out.writeU16(0); out.writeU16(w); out.writeU16(h);
        out.flush();

        long pixels = 0, bad = 0;
        while (pixels < (long) w * h) {
            int type = in.readUnsignedByte();
            if (type != 0) { // skip anything else we don't expect
                System.out.println("unexpected msg type " + type);
                System.exit(1);
            }
            in.readUnsignedByte();
            int rects = in.readUnsignedShort();
            for (int r = 0; r < rects; r++) {
                int rx = in.readUnsignedShort(), ry = in.readUnsignedShort();
                int rw = in.readUnsignedShort(), rh = in.readUnsignedShort();
                int enc = in.readInt();
                if (enc != 0) { System.out.println("unexpected encoding " + enc); System.exit(1); }
                byte[] row = new byte[rw * 4];
                for (int y = 0; y < rh; y++) {
                    in.readBytes(row);
                    for (int x = 0; x < rw; x++) {
                        int px = rx + x, py = ry + y;
                        int R = row[x * 4] & 0xff, G = row[x * 4 + 1] & 0xff, Bl = row[x * 4 + 2] & 0xff;
                        if (R != (px & 0xff) || G != (py & 0xff) || Bl != ((px ^ py) & 0xff)) bad++;
                    }
                }
                pixels += (long) rw * rh;
            }
        }
        System.out.println("framebuffer received: " + pixels + " pixels, mismatches=" + bad);
        sock.close();
        System.exit(bad == 0 ? 0 : 1);
    }
}
