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


PRIME dissector
---------------

`prime.lua` decodes PRIME 1.3.6 and 1.4 MAC PDUs sent over UDP port 7919, as
written by the gateway sniffer (source IP 127.0.0.1 = sent by the base node,
127.0.0.2 = received) or by other sniffers on the same port. It decodes:

- generic, PNPDU and beacon PDUs, control packets (REG, CON, PRO, BSI, FRA,
  ALV, PRM...) and data packets;
- PRIME 1.4 PSH and TREF subheaders, and the ARQ subheader in both versions
  (in 1.3.6 ARQ is negotiated in the CON packet);
- the SAR header, NULL SSCS management messages (firmware upgrade, PIB
  GET/SET) and the 4-32 header; single-segment DLMS APDUs are passed to
  `dlms.lua` when it is installed;
- the CRC of each PDU (`prime.crc_ok`, expert info and "[bad CRC]" in Info).

The CRC of a generic PDU includes the subnetwork address (SNA), which is not in
the frame. The dissector uses the `SNA` preference if it is set. Otherwise it
tries the Ethernet source address (the gateway sniffer writes the SNA there)
and the BCN.SNA field of the beacons seen so far, starting with the address
that validated the previous frame. Until one of them validates a frame, the
CRC is shown as not checked.

Preferences (Edit → Preferences → Protocols → PRIME):

- `SNA`: subnetwork address for the CRC check, e.g. `02:80:e1:31:e2:93`.
- `PRIME 1.3.6 ARQ`: for 1.3.6 connections whose CON packet is not in the
  capture, guess ARQ from the frames, or force it on or off.

Example captures are in `pcap-examples/` (`PRIME.pcap`: 1.3.6, `PRIME 1.4.pcap`: 1.4).

