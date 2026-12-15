# Security Ops OS v1.14.1 r14 — experimental live preview

**Tested in QEMU live mode only. Complete installation, dual boot and physical hardware are NOT validated.** This is an experimental preview, not an installation-ready release. Use it as live media without modifying existing disks.

The live image boots to the login screen and Sway desktop in QEMU. The build verifies Linux 7.3.5-SecurityOps, the BIOS/UEFI boot catalog and 171 embedded source files. A boot catalog check is not a physical-hardware boot test.

**Known installation failure:** an attempted installation failed while preparing Chromium after memory exhaustion. This image still includes Chromium; this notice describes the downloadable 7.3.5 preview. Full installation and Windows dual boot remain pending. Reproducibility and the complete source-validation gate have not passed.

- [Direct ISO download](https://guix.securityops.co/securityops-os-torrent/v1.14.1-live-preview1/image-v1.14.1-r14.iso)
- [Torrent](https://guix.securityops.co/securityops-os-torrent/v1.14.1-live-preview1/securityops-os-v1.14.1-live-preview1.torrent)
- [Magnet](magnet:?xt=urn:btih:8e67c209493633d114eca7c862901f60bb166de9&dn=image-v1.14.1-r14.iso&ws=https%3A%2F%2Fguix.securityops.co%2Fsecurityops-os-torrent%2Fv1.14.1-live-preview1%2Fimage-v1.14.1-r14.iso)

ISO size: 11,672,995,840 bytes.

SHA-256: `8627b6881d7ac79189c77ae46b7cbf37a7bb931b46253fa260b664ce307f8017`.

**Português:** versão experimental testada somente em modo live no QEMU. A instalação apresentou falha; instalação completa, dual boot com Windows e hardware físico ainda não foram validados. Esta imagem ainda inclui Chromium. Use como mídia live sem modificar seus discos.

### Kernel 7.3.8 candidate (not publicly downloadable)

A separate v1.14.1 r14 live image has been built with the Security Ops
7.3.8 kernel, ZAP 2.17.1, MatLivre 0.1.9 and Mullvad VPN 2026.5
(desktop, CLI and daemon). The image hash has been verified. The project
reports working Mullvad connectivity; this check confirmed the installed
components, not a new VPN connection or a complete installation test.

The direct download, torrent and magnet above are for the earlier 7.3.5
preview. The 7.3.8 build is not available on those links; redistribution
review and installation, dual-boot and hardware validation are pending.

### Candidata com kernel 7.3.8 (sem download público)

Uma imagem live separada da v1.14.1 r14 já foi gerada com kernel Security
Ops 7.3.8, ZAP 2.17.1, MatLivre 0.1.9 e Mullvad VPN 2026.5 (interface,
CLI e serviço). O hash da imagem foi conferido. O projeto relata que a
conexão via Mullvad funciona; esta checagem confirmou os componentes
incluídos, sem refazer o teste de conexão ou de instalação completa.

Os links de download direto, torrent e magnet acima são da prévia anterior,
com kernel 7.3.5. A candidata 7.3.8 não está nesses links. A revisão de
redistribuição e os testes de instalação, dual boot e hardware seguem pendentes.
