<div align="center">

# Security Ops OS

**Uma distribuição GNU/Linux endurecida e focada em privacidade, construída de forma declarativa com GNU Guix.**

*In Code We Trust.*

[Download](GET_THE_ISO.md) · [Documentação](#documentação) · [Segurança](SECURITY.md) · [Changelog](CHANGELOG.md) · [English](README.md)

`v1.14.1` · `Linux 7.3.5-SecurityOps` · `ISO live x86_64 BIOS/UEFI`

</div>

---

## Visão geral

Security Ops OS é uma distribuição GNU/Linux definida por uma configuração GNU Guix fixada por revisão, com ISO live híbrida BIOS/UEFI para x86_64.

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

## Download e teste live

**A v1.14.1 r14 é uma prévia experimental, testada apenas em modo live no QEMU.**
A instalação completa, o dual boot com Windows e o hardware físico ainda não
foram validados. Não execute o instalador nem conecte discos físicos à VM.

Confira o download direto, torrent, magnet e SHA-256 da imagem publicada
(`v1.14.1-live-preview1`) em [GET_THE_ISO.md](GET_THE_ISO.md) ou
[guix.securityops.co](https://guix.securityops.co/#download). Verifique o SHA-256
antes de iniciar e use a ISO como CD-ROM virtual no QEMU.

## Avanços do desenvolvimento — 15 de dezembro de 2026

### Candidata com kernel 7.3.8 (sem download público)

Uma imagem live separada da v1.14.1 r14 já foi gerada com kernel Security
Ops 7.3.8, ZAP 2.17.1, MatLivre 0.1.9 e Mullvad VPN 2026.5 (interface,
CLI e serviço). O hash da imagem foi conferido. O projeto relata que a
conexão via Mullvad funciona; esta checagem confirmou os componentes
incluídos, sem refazer o teste de conexão ou de instalação completa.

Os links de download direto, torrent e magnet acima são da prévia anterior,
com kernel 7.3.5. A candidata 7.3.8 não está nesses links. A revisão de
redistribuição e os testes de instalação, dual boot e hardware seguem pendentes.

- A configuração candidata seleciona Torando 2.0.2, Torando GUI 1.4.2,
  MatLivre 0.1.9 e o ambiente MatLibre para Emacs 0.1.0, e remove o Google Chrome.
- Os ajustes de inicialização do Steam e Heroic preparam seus ambientes de
  contêiner antes da abertura. Os ajustes de carregamento dos desktops e o
  wallpaper da SecurityOps no KDE estão preparados para validação na nova imagem.
- As versões publicadas dos pacotes SecurityOps, incluindo Zupt, Zupt GUI,
  Evelin, Mirim e Esquema, estão em revisão para inclusão.
- A instalação completa, o ciclo Linux → Windows → Linux, a abertura dos
  aplicativos na nova sessão live e a validação em hardware físico seguem pendentes.


## Capturas de tela

![Área de trabalho com o instalador do GNU Guix](docs/screenshots/guix-installer-desktop.jpg)

![Tela de login da Mullvad VPN e página de geração de chaves do Zupt Web](docs/screenshots/mullvad-zupt-web.jpg)

As capturas mostram o desktop live com o instalador aberto na configuração
e a Mullvad VPN na tela de entrada da conta, ao lado do Zupt Web. A prévia r14
foi testada em modo live no QEMU. A instalação concluída, o dual boot com Windows
e a homologação do Guix Center seguem pendentes de validação.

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
| [Instalação em disco](docs/INSTALL.md) *(inglês)* | Referência; procedimento não validado para esta prévia |
| [Instalar a partir do Windows](docs/INSTALL-FROM-WINDOWS.pt-BR.md) | Referência; procedimento não validado para esta prévia |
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
