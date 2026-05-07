DLMS/PRIME dissector for Wireshark
===================================

(c) Petr Matousek, Brno University of Technology, Brno, Czech Republic
Contact: matousp@fit.vutbr.cz

(c) Circutor SA, Viladecavalls, Spain

Lua dissectors for Wireshark to analyze DLMS/COSEM and PRIME smart metering
traffic. Includes dissectors for DLMS over HDLC, DLMS over a TCP wrapper, and
PRIME over UDP.


Files
-----

- `dlms.lua` — DLMS/COSEM dissector
- `hdlc.lua` — HDLC over TCP/IP dissector
- `wrapper-dlms.lua` — DLMS wrapper over TCP/IP dissector
- `prime.lua` — PRIME over UDP dissector


Installation
------------

1. Open Wireshark → Help → About Wireshark → Folders and locate the
   **Personal Plugins** folder.
2. Copy the desired `.lua` files into that folder.
3. Restart Wireshark.

> Note: LUA support must be enabled in your Wireshark build.

