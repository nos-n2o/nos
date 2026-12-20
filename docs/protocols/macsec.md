# MACsec (IEEE 802.1AE) with MKA

NOS encrypts and authenticates Ethernet frames on a link with MACsec, and agrees the keys with MKA (IEEE 802.1X-2010 clause 9 and 11). `nos-macsecd` runs MKA. `nos-interfaced` owns the kernel `macsec` device and its secure associations.

## Compatibility: read this first

- **NOS to NOS only.** No interoperability with `wpa_supplicant`, a switch or any other vendor is claimed or tested. The proof is NOS to NOS in the `macsec` e2e phase, and unit vectors.
- The MKPDU layout follows hostap's `ieee802_1x_kay_i.h` (the standard itself is not free). The KDF, the AES key wrap (RFC 3394) and the ICV have reference vectors in the unit tests.
- The XPN suites (`gcm-aes-xpn-*`) go beyond the 2010 text: the salt of a SAK is derived by NOS from the SAK and its key identifier, and the SSCIs follow the order of the SCIs. Only NOS can use them.
- Not built: EAP and `mka` CAK distribution by a server, CAK rollover (one connectivity association per parent), `confidentiality-offset` other than 0 (the kernel has none), hardware offload.

## Post-quantum position

- MACsec and MKA here are symmetric only: the CAK is a pre-shared key, SAKs are AES-wrapped under a key derived from it, the data is AES-GCM. There is no public-key exchange for a quantum computer to break.
- A quantum computer halves the effective AES key size (Grover). Use a **256-bit CAK with `gcm-aes-xpn-256`** (the default) for about 128-bit post-quantum security. A 128-bit CAK is accepted, and `commit` warns about it.
- A CAK that leaks breaks the link, and there is no forward secrecy across rekeys beyond that one secret. Keep the CAK in the admin keystore and change it with care.

## Configure

```
set admin key cak1 secret <64 hex digits>
set macsec-profile m1 cak-ref cak1
set macsec-profile m1 ckn 6e6f732d6d6163736563
set macsec-profile m1 macsec-key-server true
set macsec-profile m1 key-server-priority 10
set interface eth1
set interface macsec0 macsec parent eth1
set interface macsec0 macsec profile m1
set interface macsec0 subinterface 0 address 10.88.0.1/30
```

- `macsec-profile <name>`
  - `cak-ref <label>`: the admin key that holds the CAK in hex. 32 digits for a 128-bit suite, 64 for a 256-bit one. Never shown by `show`, the CLI or the REST API.
  - `ckn <hex>`: the key name, 1 to 32 bytes. Both ends need the same CKN and CAK.
  - `cipher-suite gcm-aes-128|gcm-aes-256|gcm-aes-xpn-128|gcm-aes-xpn-256` (default `gcm-aes-xpn-256`).
  - `key-server-priority 0..255` (default 16, lower wins; a tie goes to the lower SCI) and `macsec-key-server true|false`: only systems with it on can be the key server. At least one end of a link needs it.
  - `validate strict|check|disabled` (default `strict`: untagged and failing frames are dropped, so there is no fallback to clear text), `replay-window <n>` (unset: replay protection off), `include-sci`, `confidentiality-offset 0`.
- `interface <name> macsec parent <if> profile <name>`: the interface is a MACsec link on the physical `parent`. The parent is not a bond member, a bridge port, a loopback or another MACsec link; one link per parent. Put the addresses on subinterface 0.
- The MKA frames (EtherType `0x888E`, to `01:80:C2:00:00:03`) travel on the parent, in the clear. A bridge between the two ends may drop this link-local address: use a direct link or a transparent path.

## Operate

- `show macsec [interface <name>]` and `GET /v1/macsec`: per link the parent, profile, SCI, member identifier, key server, current SAK identifier and age, rekey count, MKPDUs accepted and dropped, the peers, and the kernel's next packet number and packet count of each association.
- `nos-macsecd` follows the config every 5 s. A change of the profile restarts the link's MKA.
- Peers need an MKPDU within 6 s (hello every 2 s). A lost peer removes the keys at once.
- Rekey: the key server issues a new SAK when a peer joins or leaves, and before the packet number runs out on a non-XPN suite (it reads the kernel's counter every 5 s). The new SA is installed for receive on both ends first, transmit moves when every peer receives, and the old SA is removed when every peer transmits: no frame is lost.
- Typed events (`GET /v1/events`, milestones with `interface`): `macsec-peer-live`, `macsec-peer-lost`, `macsec-key-server`, `macsec-sak-installed`, `macsec-tx-enabled`, `macsec-sak-retired`; the SAK events carry `sak_id`.
- The host kernel needs the `macsec` module.
