<div align="center">

# Security Ops OS

**Uma distribuição GNU/Linux endurecida e focada em privacidade, construída de forma declarativa com GNU Guix.**

*In Code We Trust.*

[Download](GET_THE_ISO.md) · [Documentação](#documentação) · [Segurança](SECURITY.md) · [Changelog](CHANGELOG.md) · [English](README.md)

`v1.14.1` · `Linux 7.3.5-SecurityOps` · `ISO live x86_64 BIOS/UEFI`

</div>

---

## Visão geral

Security Ops OS é um sistema operacional completo, definido por uma configuração
GNU Guix fixada e distribuído como ISO live híbrida BIOS/UEFI para PCs x86_64.
Inicie a partir de um pendrive, use em modo live ou instale em disco — sozinho
ou ao lado do Windows — com o instalador guiado.

- **Declarativo e fixado** — o sistema inteiro é `channels.guix`, `config.scm`,
  `securityops/settings.json` e os módulos `securityops/`. A fonte de build
  sanitizada acompanha o sistema em execução em `/etc/securityops/src`.
- **Hardening pragmático** — kernel customizado baseado no KSPP, parâmetros de
  boot e sysctls endurecidos e firewall nftables com descarte por padrão,
  ajustados para que as ferramentas ofensivas continuem funcionando.
- **Kit de segurança** — conjunto curado de reconhecimento, rede, wireless,
  engenharia reversa e forense, incluindo Burp Suite Community e Maltego.
- **Tor sob demanda** — proxy SOCKS Tor em loopback, `torsocks`, `nyx`, Tor
  Browser, i2pd e a interface Torando. O Tor é opcional, não forçado.
- **Três desktops** — Sway (padrão), XMonad sobre XLibre e KDE Plasma.
- **Substitutos binários assinados** — primeiro a buildfarm Security Ops, depois
  o CI do GNU Guix; o que faltar nos caches é compilado a partir das fontes.

> [!IMPORTANT]
> O Security Ops OS é live sem estado, **não** antiforense como o Tails, e um
> domínio único endurecido, **não** isolado por VMs como o Qubes. Leia
> [o que ele não é](SECURITY.md#what-this-is-not-honest-limitations) antes de
> confiar nele para um modelo de ameaça sério.

## Download

Imagens, checksums SHA-256, o link direto e o link magnet são publicados em
**[GET_THE_ISO.md](GET_THE_ISO.md)** e em
**[securityops.co](https://securityops.co)**. Sempre confira o checksum antes de
iniciar ou instalar.

## Início rápido

1. **Grave a ISO em um pendrive**

   ```sh
   lsblk -o NAME,SIZE,MODEL,TRAN    # identifique o pendrive, ex.: /dev/sdX
   sudo dd if=securityops-live.iso of=/dev/sdX bs=4M status=progress oflag=sync conv=fsync
   ```

   O Ventoy também funciona (escolha *Boot in normal mode*). No Windows, siga
   [Instalar a partir do Windows](docs/INSTALL-FROM-WINDOWS.pt-BR.md).

2. **Inicie e entre no sistema**

   Selecione **Security Ops (auto-detect GPU)** no GRUB; as demais entradas
   cobrem GPUs específicas e modo gráfico seguro. O usuário live é
   `securityops`. A cada inicialização uma nova senha é gerada e exibida apenas
   no console local: pressione `Ctrl+Alt+F1` para lê-la e `Ctrl+Alt+F7` para
   voltar. Na tela de login, pressione `F3` para escolher o desktop.

3. **Instale em disco (opcional)**

   ```sh
   security-ops-install
   ```

   O instalador guiado adiciona o Security Ops OS ao lado do Windows ou usa um
   disco inteiro, com ext4, Btrfs ou XFS e criptografia LUKS2 opcional. Nada é
   gravado até você digitar `INSTALL` ou `ERASE`. Consulte
   [Instalação em disco](docs/INSTALL.md) (em inglês).

## O que está incluído

| Área | Destaques |
|---|---|
| Kernel | Linux 7.3.5-SecurityOps customizado — hardening baseado no KSPP e ajustes de desempenho |
| Desktops | Sway · XMonad + XLibre · KDE Plasma · WezTerm · fish |
| Segurança | Burp Suite CE · Maltego · Nmap · Wireshark · aircrack-ng · hashcat · John · Hydra · radare2/rizin · binwalk |
| Privacidade | Tor Browser · Tor · torsocks · nyx · i2pd · LibreWolf · Torando |
| Criação | Suíte ArtCraft — 13 aplicativos para foto, vetor, vídeo, áudio, documentos e CAD |
| Sistema | `securityopsctl` · GUIX-INSTALL · guixvis · Zupt · Evelin · Esquema |

O inventário completo, com versões, está em [docs/PACKAGES.md](docs/PACKAGES.md).

## Documentação

| Guia | Conteúdo |
|---|---|
| [Instalação em disco](docs/INSTALL.md) *(inglês)* | Menu de boot, sessão live, instalador guiado, reconfiguração |
| [Instalar a partir do Windows](docs/INSTALL-FROM-WINDOWS.pt-BR.md) | Criação do pendrive, verificação prévia, dual boot |
| [Desktops](docs/DESKTOPS.pt-BR.md) | Sessões Sway, XMonad + XLibre e KDE Plasma |
| [Pacotes](docs/PACKAGES.md) *(inglês)* | Inventário completo de pacotes |
| [Ferramentas](docs/TOOLS.md) *(inglês)* | `securityopsctl`, GUIX-INSTALL, guixvis e ferramentas nativas |
| [Canal Guix](docs/CHANNEL.md) *(inglês)* | O canal `securityops` e os substitutos binários |
| [Construção](docs/BUILDING.md) *(inglês)* | Build da ISO, integridade da fonte, validação |
| [Segurança](SECURITY.md) *(inglês)* | Detalhes de hardening e limitações honestas |
| [Comparação](docs/COMPARISON.md) *(inglês)* | Security Ops OS frente a Tails, Whonix, Qubes, Kali e outros |
| [Identidade do sistema](docs/OS-IDENTITY.pt-BR.md) | Nome, `uname` e `/etc/os-release` |
| [Sanitização](docs/SANITIZATION.md) *(inglês)* | O que a imagem pública deixa de fora de propósito |
| [Licenciamento](docs/LICENSING.pt-BR.md) | Escopo de licenças do código próprio e do software incluído |

## Construir a partir da fonte

```sh
git clone https://github.com/cristiancmoises/securityops-os.git
cd securityops-os
./make-iso.sh
```

O build usa o grafo de canais fixado e confere o checksum da imagem resultante.
A fixação torna a imagem reconstruível; não é prova de reprodutibilidade.
Requisitos e opções estão em [Construção](docs/BUILDING.md).

## Segurança

Reporte vulnerabilidades de forma privada para **sac@securityops.co**. Os
detalhes de hardening e as limitações estão em [SECURITY.md](SECURITY.md).

## Licença

- **Código próprio do sistema:** AGPL-3.0-or-later ou um contrato comercial
  separado e assinado do Security Ops OS. Consulte [LICENSE](LICENSE),
  [NOTICE](NOTICE) e [docs/LICENSING.pt-BR.md](docs/LICENSING.pt-BR.md).
- **Helpers derivados do GNU Guix** (`securityops/installer/cow-system-init.scm`
  e `securityops/bootloader.scm`): somente GPL-3.0-or-later.
- **Software incluído:** cada dependência e programa empacotado mantém a própria
  licença.

Copyright © Cristian Cezar Moisés · [securityops.co](https://securityops.co) · sac@securityops.co
