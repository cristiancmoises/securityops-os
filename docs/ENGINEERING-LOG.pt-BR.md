# Registro de engenharia

Notas históricas de validação do candidato de fonte v1.14, mantidas para
rastreabilidade. Cada entrada descreve o estado na sua data; nenhuma delas é,
por si só, aprovação de build, boot ou release.

Sintaxe da versão do kernel, 21/10/2026: CLI e adaptador Guile aceitam
literalmente versões iniciais `X.Y` e correções `X.Y.Z`, sem acrescentar ou
remover `.0`. A versão do sistema continua exigindo `X.Y.Z` ou `X.Y.Z-rc.N`.
Registro histórico de 21/10/2026: a prévia da CLI para Linux 7.3 chegou
ao requisito de download, mas ainda faltava Guix no ambiente de build. Aquela tentativa
manteve o pin 7.2.11 da época e os canais inalterados.
Testes do parser não autenticam a fonte nem comprovam compilação, boot ou ISO.

Atualização histórica da fonte candidata em 17/10/2026: Linux 7.2.11 foi fixado pelo
`./securityopsctl kernel set 7.2.11`, após prévia real. SHA-256 e nix-base32
Guix do arquivo oficial coincidem; a assinatura do desenvolvedor sobre o tar
descomprimido foi verificada novamente em chaveiro público isolado. Canais,
pacotes e hardening não mudaram. Isso não é compilação nem boot do kernel.
O resultado dos 29 valores abaixo pertence ao 7.2.8, não qualifica o 7.2.11;
derivação fixada, configuração/compilação, boot e ISO ainda precisam de validação.

Atualização histórica da fonte em 26/09/2026: Linux 7.2.8 foi fixado pelo
`./securityopsctl kernel set 7.2.8`, com hashes Guix/SHA-256 medidos localmente
e assinatura do desenvolvedor verificada via kernel.org. Uma derivação Guix
executou a configuração real da receita até o verificador estrito: passaram
os 29 valores exigidos, incluindo HZ=1000, IOMMU estrito e VFIO sem IOMMU
desativado. Receita de hardening e pins dos canais não mudaram. Esse diagnóstico
não compila nem inicializa o kernel, não comprova correção dos erros anteriores
do modo live e não fornece uma ISO reconstruída.

Reparo de empacotamento de 26/09/2026: as receitas isoladas do Guix Center e do
Installer 2 declaram Bash, Python e os caminhos Qt/GTK. Os comandos de construção
e de verificação dos pacotes estão em `docs/ENGINEERING-LOG.md`. O teste
`tests/check_gui_package_artifacts.py` verifica lançadores, preservação dos
arquivos-fonte e importações sem abrir aplicativos. Isso não atualiza a ISO nem
valida boot, instalação ou autenticação do grafo de canais. O Installer 2 ainda
é um planejador, com aplicação destrutiva bloqueada. A reconciliação das fontes
e os testes live/instalação continuam pendentes; os metadados históricos acima
não identificam os novos pacotes construídos.

Seleção de aplicativos (27/09/2026, atualizada em 13/11/2026): os overrides
canônicos agora selecionam Thunar 4.20.10, Guix Center 0.2.0, Installer 2
0.1.0, Heroic 2.22.1 do Nonguix, Steam 1.0.0.87 do canal SecurityOps fixado,
Tor Browser 16.0.1 do canal SecurityOps fixado e guixvis 0.10.0 (antigo
pacvis). Consulte-os com
`./securityopsctl package changes`. Eles alimentam tanto o live quanto os
sistemas gerados pelo instalador; os testes carregam as listas reais de pacotes
e verificam identidade do provedor, unicidade e saída padrão em cada desktop
suportado. Isso é integração de fontes, não execução gráfica nem uma nova ISO.
O Installer 2 continua apenas como planejador, com instalação bloqueada.
As pendências de procedência do Store, boot e instalação permanecem abertas.
A versão do Steam identifica seu lançador inicial, não o cliente que se
autoatualiza. Não houve abertura dos clientes, login, aceite de licenças ou
teste de jogos. A origem HTTP do Steam (com hash fixado) e a validação de
runpath desativada na receita do Heroic seguem como pendências de revisão
para release; consulte SECURITY.md.
O override do Tor também inclui o navegador nos sistemas gerados pelo
instalador, onde antes faltava. O seletor compartilhado escolhe explicitamente
a receita Security Ops revisada quando há nomes e versões iguais no Guix;
os testes obrigatórios exigem o objeto do pacote e rejeitam troca de provedor.
Isso não comprova abertura do navegador, anonimato
ou segurança; novos pins exigem nova validação.

Registro histórico do GUIXVIS 0.8.0: a receita com origens no commit
`017b9e3aa09bbafca341dfba7c91ca96211e8020` passou 121 testes Rust, com dois
testes live/cache ignorados pelo upstream. Esse resultado pertence à versão
antiga. O candidato atualizado seleciona 0.10.0 do canal fixado e exige nova
validação do pacote, das interfaces e da ISO.

Validação de fontes restaurada em 26/09/2026: execute
`./tools/validation/securityops-validate quick` para o gate independente A/B, ou
`./tools/validation/securityops-validate full` para incluir as simulações do grafo
fixado. O avaliador usa o mesmo seletor de fontes de `config.scm` e guarda
recibos privados em `.dsh/state/`, ignorado pelo Git. Os 50 testes focados
passaram em dois contextos independentes; isso não aprova o projeto inteiro.
A sintaxe Bash agora é verificada separadamente para cada um dos cinco scripts
em cada rodada: um único `bash -n` com vários nomes só analisa o primeiro.
ShellCheck continua recebendo a lista completa. As verificações Bash agrupadas
anteriores não comprovam cobertura dos outros quatro scripts. Esta correção
não qualifica a compilação nem a ISO.
Se ShellCheck não estiver nos perfis-base admitidos, ambos os modos aceitam
`--check-tools-profile /gnu/store/...-profile` somente para um perfil imutável
validado contendo apenas ShellCheck, não como extensão arbitrária de PATH.
Um perfil descartável criado com o pacote já existente no Store passou nessa
admissão, sem mudar o perfil do host ou suas chaves.
Quando o Guix pessoal divergir dos canais do repositório, use
`./tools/validation/securityops-validate quick --pinned-guix` (ou `full`), acrescentando
`--check-tools-profile /gnu/store/...-profile` se necessário. A opção resolve
`channels.guix` uma vez para o avaliador, compara nomes, URLs, branches, commits
e introduções com o perfil imutável resultante e usa esse perfil junto ao perfil
do sistema em todas as etapas A/B e full, sem fallback para o perfil pessoal.
Guix de bootstrap e ferramentas selecionadas são registrados separadamente.
A resolução pode buscar código dos canais e gravar no Store; não atualiza
perfis do host, pins ou chaves, nem constrói ISO. O limite existente de 20 GiB
livres vale tanto para o disco do worktree quanto para `/gnu/store`: usar outro
SSD não muda a localização do Store. O modo full ainda executa as simulações
fixadas da própria CLI. Igualdade dos metadados não autentica o publicador;
os avisos de confiança dos canais continuam limitando as conclusões de release.
Sem a opção, o comportamento anterior é preservado. Antes da primeira validação
em um checkout novo, execute `./securityopsctl prepare-validation`: o comando
apenas cria/verifica `out/.iso-build.lock`, sem chamar Guix, alterar settings ou
iniciar build. A CLI e os dois wrappers compartilham a abertura sem seguir links
simbólicos e sem espera por locks ocupados. Locks existentes precisam ser
arquivos regulares do usuário, com um único link e modo `0600`; repositório e
`out/` devem pertencer ao usuário e não permitir escrita de grupo/outros.
Locks inseguros são recusados, nunca corrigidos, apagados ou substituídos
automaticamente. O avaliador continua exigindo lock preexistente e mantém
todas as verificações de fontes e ferramentas. O worktree isolado de reparo
agora rastreia as 34 entradas revisadas da GUI/verificador de pacotes.
Isso não autentica publicadores nem fornece um runtime compilado. O filho órfão
do teste histórico foi corrigido com prontidão e EOF do pipe, permitindo ao mesmo
supervisor `flock` recolher o filho. Três regressões cobrem retorno normal, falha
de asserção e `KeyboardInterrupt` Python injetado; não simulam sinais reais nem
queda de energia.

Hardening restaurado em 26/09/2026: os módulos ausentes foram encontrados no
mesmo checkout histórico da Fase 48 usado pelo avaliador. A política compartilhada
agora alimenta o live e as configurações geradas pelo instalador; a receita do
kernel declara a verificação estrita de Kconfig antes e depois da compilação.
HZ=1000, IOMMU estrito e VFIO sem IOMMU desativado são políticas solicitadas,
não comprovação em hardware. No checkpoint de restauração, o quick passou nas 22 verificações, incluindo
189 testes em cada contexto A/B, sem falhas, erros ou skips. Os testes também
constroem o fechamento Guix dos módulos importados pelo helper e verificam
entradas sintéticas nesse builder. Isso não compila o kernel nem executa suas
fases completas. Naquele checkpoint, o full passou nas suítes A/B de fontes,
mas falhou em `full-a`; `full-b` não foi executado. Grafo fixado, live e instalação
continuam pendentes.
O reparo não altera pins, versão do kernel, configuração do host ou aprovação
de produção.
Não substitua pré-requisitos nem ignore verificações para obter PASS.
Nenhuma nova ISO foi construída.

Reparo da descoberta na validação completa, 2026-09-26: `securityopsctl validate --full`
executa os três dry runs fixos por uma entrada Scheme interna no mesmo
`guix time-machine` fixado. A enumeração local fica restrita a
`securityops/packages`; imports explícitos e assets relativos mantêm o checkout.
Isso evita descobrir recursivamente `out/cache` e scripts de testes. Canais,
ordem dos substitutos, fallback e lock são preservados. Argumentos inesperados,
caminhos não canônicos, `GUIX_PACKAGE_PATH` não vazio e qualquer
`GUIX_EXTENSIONS_PATH` herdado são recusados. Caminhos Guile de módulos, módulos
compilados e extensões devem resolver sob itens Store de root não graváveis,
preservando os caminhos do avaliador. Isso verifica localização, não admite código
nem comprova as permissões de todos os descendentes. Variáveis Guile presentes
mas vazias são recusadas; ausentes mantêm o padrão upstream. Configurações não
são descartadas silenciosamente. O caminho do instalador gerado é dinâmico
e deve identificar um arquivo privado regular com um único link. Isso
não é sandbox Scheme, autenticação de canais, build de kernel/ISO nem aprovação
de live/instalação.

Validação deste reparo: os dez testes focados passam no Guix atual e no fixado.
O quick/full oficial agora para nas fontes A (199 testes, uma falha, sem erros
ou skips), pois o perfil Guix atual do usuário deixou de fornecer
`(nongnu packages linux)`. Este reparo não alterou o perfil do host. Um diagnóstico
separado em cópia nova, usando o perfil imutável anterior, passa nos 199 testes;
seu diagnóstico da CLI completa os três dry runs fixados em 880 segundos.
Isso não substitui a aprovação A/B oficial nem autentica canais. O timeout
anterior de 300 segundos foi preservado. Nenhuma nova ISO foi construída.

Reparo da descoberta no build normal, 2026-09-27: os dois caminhos de `build.sh`
usam `securityops/build-image.scm` para limitar a descoberta local de pacotes a
`securityops/packages`, preservando o checkout para imports. A entrada aceita
apenas a raiz canônica e argumentos positivos `--max-jobs=N` / `--cores=N`,
mantendo ordem e repetições. Tipo de imagem, label, configuração, ordem dos
substitutos e fallback são fixos internamente; time-machine externo e lock não
mudam. Entradas inesperadas de descoberta são recusadas. Ao contrário do
validador completo, essa entrada constrói de verdade quando invocada normalmente:
seus testes de regressão encerram antes de retornar um sistema e usam um socket
de daemon inexistente. Eles não comprovam build de ISO nem boot. O validador
completo continua separado, inalterado e exclusivo para dry runs.
O reparo não cria sandbox Scheme nem adiciona ao build normal a proteção de
ambiente do validador completo; use um ambiente de build controlado.
