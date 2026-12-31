# NetAdmin RB Pro (v5.1.0) — Console de Gerenciamento MikroTik RouterOS (VPN, Provisionamento Offline, Monetização WiFi e Filtro de Conteúdo)

Plataforma local, modular e 100% funcional em produção para **Engenharia de Redes, Provisionamento Padronizado, Gerenciamento Declarativo de Estado, Aplicação Incremental/Seletiva e Automação de Infraestrutura MikroTik RouterOS (v6 & v7)**. Desenvolvida em Node.js puro e JavaScript modular (zero dependências externas / sem `node_modules` e sem arquivos `.bat`), operando exclusivamente contra **equipamentos MikroTik RouterBoard físicos reais** via **API Binária Nativa (TCP 8728 / TLS 8729)**, **REST API (v7)** e protocolos de **Camada 2 MNDP (UDP 5678) + MAC-Telnet EC-SRP5 (UDP 20561)** para equipamentos resetados sem endereço IP (`0.0.0.0`).

---

## 1. Visão Geral e Evolução Completa do Projeto (Desde o Início)

O projeto nasceu a partir das especificações corporativas contidas na pasta de referência intocada `inicio_arquivos/` ([inicio.md](file:///d:/Projetos/1%20-%20Scripts/RBM/inicio_arquivos/inicio.md), [passo_a_passo_config_rb.md](file:///d:/Projetos/1%20-%20Scripts/RBM/inicio_arquivos/passo_a_passo_config_rb.md) e [modelo_painel_de_gerenciamento_de_rb.html](file:///d:/Projetos/1%20-%20Scripts/RBM/inicio_arquivos/modelo_painel_de_gerenciamento_de_rb.html)) e evoluiu em 8 fases de engenharia até atingir operação 100% real, resiliente e declarativa em campo:

### Fase 1 — Fundação Arquitetural, Persistência ACID e Padrão Corporativo de 8 Etapas
- **Interface Dark Mode de Engenharia**: Inspirada no modelo original, dividida em abas operacionais (**Dashboard**, **Gerenciamento de RB**, **Automação (Comandos & Rotinas)**, **Auditoria (Compare & Sync)**, **Logs & Execuções** e **Banco Local & Cofre TXT**).
- **Persistência Transacional ACID Multi-Camada**:
  - No Backend ([backend/db_storage.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/db_storage.js)): Banco **SQLite nativo** (`node:sqlite` em `data/rbm.sqlite`) com tabelas dedicadas (`kv_store`, `credentials_vault`, `execution_logs`), escrita atômica em snapshot JSON (`data/rbm_db.json`) e exportação física dos scripts `.rsc` em `data/scripts/`.
  - No Frontend ([js/database.js](file:///d:/Projetos/1%20-%20Scripts/RBM/js/database.js)): Controle de transações com *commit/rollback*, `IndexedDB` e `LocalStorage` sincronizados com o servidor local.
- **Regra Crítica de Segurança Pré-Provisionamento (Cofre de Senhas)**:
  - Conforme exigido na Linha 1 de [passo_a_passo_config_rb.md](file:///d:/Projetos/1%20-%20Scripts/RBM/inicio_arquivos/passo_a_passo_config_rb.md), as senhas dinâmicas geradas para os usuários `admin` e `Lansoft` na Etapa 1 são **obrigatoriamente gravadas em `data/senhas_provisionadas.txt`, na tabela `credentials_vault` do SQLite e exibidas no Log estruturado ANTES de qualquer comando de alteração ser enviado para a RouterBoard**.
- **UX de Risco (Equipamento Novo vs. Equipamento em Produção)**:
  - **RB Nova (`isNew: true`)**: Modal específico solicitando IP atual de acesso (ou `0.0.0.0` se resetada), senha atual, IP desejado da `Bridge_LAN` e IP/Máscara da `vlan20-CLIENTE (ID 30)`.
  - **RB em Produção (`isNew: false`)**: Modal de Alerta Crítico com aviso de presença física local (MAC-WinBox/Ethernet) e trava lógica por *checkbox* obrigatório (`"Estou ciente do risco, assumo a responsabilidade..."`) que só libera o botão de execução após confirmação explícita.

### Fase 2 — Execução 100% em Hardware Real via API Binária `8728` e Eliminação de Simulações
- **Remoção Integral de Simulações**: Foram eliminados todos os modos de homologação virtual, equipamentos fictícios de demonstração e *fallbacks* simulados. Toda operação conversa exclusivamente com a RouterBoard física.
- **Execução Direta por Comandos Nativos da API Binária ([backend/routeros_provisioner.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_provisioner.js))**:
  - Durante a depuração em equipamento real (`RB3011UiAS`, `RouterOS 6.48.6`), identificamos que scripts temporários (`/system/script`) encapsulados em `:do { ... } on-error={}` com quebras de linha `\n` ou senhas contendo `$` falhavam silenciosamente no parser do RouterOS v6.
  - O provisionador foi reescrito para executar todas as **8 Etapas através de sentenças binárias nativas diretas (`client.sendCommand(['/system/identity/set', ...])`)**, removendo o caractere `$` do gerador de senhas, tratando conflitos com a bridge padrão de fábrica (`defconf`), fixando o `admin-mac` da `Bridge_LAN` para evitar perda de ARP no Windows e lendo o estado de volta da RB ao final de cada etapa.
- **Abertura Direta do WinBox Nativo (Sem Arquivos `.BAT`)**:
  - O módulo [backend/routeros_ssh_winbox.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_ssh_winbox.js) localiza e invoca diretamente `winbox64.exe` ou `winbox.exe` via processo nativo (`child_process.execFile`) passando IP ou Endereço MAC (MAC-WinBox Camada 2), usuário e senha.

### Fase 3 — Reconhecimento e Bootstrap de MikroTik Resetada Sem IP (`0.0.0.0`) via MAC Address
- **Problema de Campo Resolvido**: Quando uma RouterBoard é resetada sem configuração padrão (`no-defaults=yes`), todas as interfaces ficam com IP `0.0.0.0`, sem bridge e sem servidor DHCP (fazendo a placa Ethernet do Windows assumir um IP APIPA `169.254.x.x/16`), impossibilitando conexões TCP convencionais na porta `8728`.
- **Solução Implementada em [backend/routeros_mactelnet_mndp.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_mactelnet_mndp.js)**:
  1. **Descoberta Camada 2 MNDP (`UDP 5678`) Multi-Interface**: Emite pacotes broadcast MNDP vinculados individualmente a cada placa de rede física (priorizando `Ethernet` sobre `Wi-Fi`) e decodifica os TLVs binários da RB (`MAC`, `Identity`, `Version`, `Board-Name`, `Interface-Name` onde o cabo está plugado — ex: `ether9` — e `IPv4`).
  2. **Reconhecimento da Família de MACs da Mesma RB (`isSameRouterBoardMac`)**: Reconhece automaticamente que o MAC da etiqueta/`ether1` (ex: `48:A9:8A:31:CA:25`) e o MAC da porta física conectada (ex: `ether9` = `48:A9:8A:31:CA:2D`) pertencem ao mesmo equipamento físico.
  3. **Cliente Nativo MikroTik MAC-Telnet (`UDP 20561`) com Criptografia EC-SRP5 (`mtwei` / Weierstrass Curve25519)**:
     - Implementa a curva elíptica Weierstrass 25519 ($p = 2^{255}-19$) nativamente com `BigInt` para autenticar no `mac-server` do RouterOS 6.43+ (`6.48.6`) e RouterOS v7 (além de suportar MD5 legado para RouterOS < 6.43).
     - Utiliza o sufixo de console `admin+ct200w` no pacote `CPTYPE_USERNAME` para desativar cores ANSI e inibir a sondagem de terminal VT100 (`\x1BZ`) que travaria o prompt.
     - Trata a inversão de `ClientType (0x0015)` e `SessionId` nos bytes `14..17` dos pacotes Servidor → Cliente e utiliza par de sockets (`0.0.0.0` para recepção de broadcasts de `0.0.0.0` + IP da placa `Ethernet` para transmissão).
  4. **Bootstrap Automático Camada 2 → Camada 3**: Atribui automaticamente na porta conectada da RB tanto o IP solicitado quanto um IP de link compatível com a sub-rede atual da placa Ethernet do Windows (ex: `169.254.x.1/16`), habilita `/ip service set api disabled=no port=8728` e abre imediatamente a conexão via API Binária `8728`.

### Fase 4 — Central de Automação (Base de Comandos, Etapas, Rotinas com Inputs, Posição de Firewall e Garantia na RB)
- **Menu Dedicado "Automação (Comandos & Rotinas)" ([backend/routeros_automation_engine.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_automation_engine.js))**:
  - **Base de Comandos & Etapas Parametrizáveis**: Permite cadastrar, editar e excluir comandos RouterOS usando variáveis dinâmicas `{{variavel}}` (ex: `/interface vlan add name={{vlan_name}} vlan-id={{vlan_id}} interface={{parent_interface}}`).
  - **Construtor de Rotinas Personalizadas**: Permite encadear múltiplos comandos da base em uma rotina ordenada (ex: **"Criar VLAN Completa"**: 1. Criar VLAN → 2. Atribuir IP → 3. Criar Pool DHCP → 4. Configurar Rede DHCP e DNS → 5. Ativar Servidor DHCP), marcando cada passo como **"Necessário Input"** para preenchimento dinâmico na hora da execução.
  - **Posicionamento Exato de Regras de Firewall (`1, 2, 3...`, `TOP / Topo`, `BOTTOM / Fim`)**: Para regras de `/ip/firewall/filter`, `/ip/firewall/nat` e `/ip/firewall/mangle`, permite escolher a posição exata da regra na tabela. O motor cria/atualiza a regra e executa `/ip/firewall/.../move` para posicioná-la exatamente na linha solicitada.
  - **Garantia Real Pós-Execução (`Read-After-Write Verification`)**: Após cada comando executado, o motor faz uma leitura `/print` na tabela correspondente da RouterBoard real para comprovar que o registro existe, extrair seu `.id=*XX` real, validar todos os atributos gravados e confirmar a posição numérica da regra no Firewall.

### Fase 5 — Construtor Dinâmico de Interfaces (`networkInterfaces` — Bridges & VLANs Flexíveis Sem Obrigatoriedade)
- **Redesign da Seção 2 do Cadastro/Edição de Equipamento ([index.html](file:///d:/Projetos/1%20-%20Scripts/RBM/index.html) e [js/ui_components.js](file:///d:/Projetos/1%20-%20Scripts/RBM/js/ui_components.js))**:
  - **Adição Livre de Interfaces (`+ Nova Bridge` e `+ Nova VLAN`)**:
    - **Tipo Bridge**: Permite informar o nome da Bridge (ex: `Bridge_LAN`), **IP da Interface** (ex: `192.168.1.1/24`), **Pool DHCP** (ex: `100-250`, `100 ao 250`, `6-199` ou `-` para não criar servidor DHCP) e **Portas Físicas Associadas** (ex: `3,4,5` mapeadas automaticamente para `ether3-LAN, ether4-LAN, ether5-LAN`).
    - **Tipo VLAN**: Permite informar o **ID da VLAN** (ex: `15`), nome da interface (ex: `vlan15`), **IP da Interface** (ex: `10.0.10.1/23`), **Pool DHCP** (ex: `100-250` ou `-` para VLAN sem DHCP) e **Por onde ela sai (Bridge / Porta)** (`parentInterface`), permitindo selecionar `Bridge_LAN` ou digitar/escolher qualquer porta ou interface física (`ether3-LAN`, `ether4`, `sfp1`, etc.).
  - **Predefinições Rápidas Opcionais (Sem Obrigatoriedade)**:
    - Os antigos checkboxes obrigatórios (`[Obrigatória]`) foram substituídos por botões de preenchimento rápido (**`+ Bridge_LAN`**, **`+ VLAN 10 ADM`**, **`+ VLAN ID 30 CLIENTES`**, **`+ VLAN 50 CÂMERAS`**, **`+ VLAN 20 IoT`** e **`+ VLAN 17 EQUIPAMENTOS`**). Ao clicar em uma predefinição, ela preenche os campos recomendados na lista, permitindo editar livremente ou remover qualquer interface sem obrigatoriedade.
  - **Adaptação Integral em Todos os Motores da Aplicação**:
    - **Provisionador Real ([backend/routeros_provisioner.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_provisioner.js)) e Gerador CLI ([js/routeros_generator.js](file:///d:/Projetos/1%20-%20Scripts/RBM/js/routeros_generator.js))**: As Etapas 3, 4, 6 e 7 processam dinamicamente todas as Bridges e VLANs do array `networkInterfaces`, respeitando as portas de cada Bridge (`3,4,5`), a interface/porta de saída de cada VLAN (`Bridge_LAN` ou porta dedicada) e a configuração de Pool DHCP (criando Pool + Rede + DHCP Server apenas quando o pool não for `-`).
    - **Auditor Real & Compare/Sync ([backend/routeros_auditor.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_auditor.js) e [js/audit_engine.js](file:///d:/Projetos/1%20-%20Scripts/RBM/js/audit_engine.js))**: Extrai da RB real todas as Bridges (com suas portas, IP e faixa de Pool DHCP ou `-`) e todas as VLANs (com ID, IP, Pool ou `-` e interface/porta de saída), comparando e sincronizando diretamente no formato `networkInterfaces`.
    - **Central de Automação ([js/database.js](file:///d:/Projetos/1%20-%20Scripts/RBM/js/database.js))**: Novos comandos (`CMD-BRIDGE-CREATE`, `CMD-BRIDGE-PORT`) e novas rotinas pré-configuradas (**`ROT-CRIAR-BRIDGE`** e **`ROT-CRIAR-VLAN-SEM-DHCP`**) alinhadas ao novo formato.

### Fase 6 — Perfil Declarativo Completo do Estado da RB (Seção 4 de Firewall/NAT/Rotinas, Seção 5 das Demais Etapas e Captura/Restauração de Estado)
- **Seção 4 no Cadastro/Edição da RB (`4. Firewall (Filter, NAT, Mangle), Posição na Tabela e Rotinas Vinculadas`)**:
  - **Construtor Dinâmico de Regras de Firewall (`firewallRules`)**: Permite cadastrar, editar ou remover quantas regras de Firewall desejar nas tabelas `filter`, `nat` e `mangle`, definindo `chain` (`input`, `forward`, `srcnat`, `dstnat`), `action` (`accept`, `drop`, `reject`, `masquerade`, `dst-nat`, `src-nat`), `protocol`, `dstPort`, `srcAddress`, `dstAddress`, `inInterface`/`outInterface` (com suporte a listas `LIST:WAN` e `LIST:LAN`), `toAddresses`/`toPorts` (para Port Forward NAT) e **Posição Exata na Tabela (`1, 2, 3...`, `TOP` ou `BOTTOM`)**.
  - **Predefinições Rápidas de Firewall Sem Obrigatoriedade**: Botões de 1 clique (**`+ NAT Masquerade`**, **`+ Anti-DNS Amplification`**, **`+ Liberar Gerência WinBox/API`**, **`+ Isolar VLAN Clientes da VLAN ADM`**, **`+ Isolar VLAN Câmeras/IoT da LAN`**, **`+ Port Forward Completo NAT + Filter`**) que preenchem as regras na lista para edição livre de portas, IPs e posições.
  - **Vinculação de Rotinas da Central de Automação ao Equipamento (`attachedRoutines`)**: Permite anexar qualquer rotina cadastrada na Central de Automação diretamente à ficha da RB, preenchendo seus inputs dinâmicos (`{{variavel}}`) para que sejam aplicadas e mantidas junto com o estado do equipamento.
- **Seção 5 no Cadastro/Edição da RB (`5. Parâmetros das Demais Etapas — DNS, Rotas Estáticas, Failover Netwatch, VPN & Portas Físicas`)**:
  - Permite configurar e guardar na ficha da RB os **Servidores DNS** (Etapa 5), **Tempo de Lease DHCP** (Etapa 7), **Failover Netwatch** (ativação, host monitorado, intervalo e timeout — Etapa 8), **VPN Corporativa Lansoft** (OpenVPN com certificado ou WireGuard, com servidor/endpoint livre para IP ou DNS — Etapa 8), **Nomenclatura das Portas Físicas `ether1..ether5`** (Etapa 2) e **Rotas Estáticas Adicionais (`/ip route`)**.
- **Captura e Restauração Integral de RBs Já Configuradas (`Importar Estado Atual da RB Física`)**:
  - Adicionado no topo do modal de Cadastro/Edição o botão **"Importar Estado Atual da RB Física"**, além da sincronização completa no módulo **Auditoria (Compare & Sync)**: conecta em qualquer RouterBoard já configurada em produção, extrai todas as Bridges, VLANs, Links WAN, todas as Regras de Firewall (NAT, Filter, Mangle com suas posições), Rotas Estáticas, DNS, Lease DHCP, Netwatch, VPN e Nomes das Portas, guardando o estado completo no banco para restaurá-lo na RB a qualquer momento sem perder nenhuma configuração.

### Fase 7 — Arquitetura dos 3 Cenários Reais de Operação e Motor Incremental / Delta (`v4.4.0`)
- **Substituição do antigo seletor técnico ("Método de Aplicação") pelos 3 Cenários Operacionais Reais de Campo**:
  1. **Cenário 1 — RB Zerada para Implantar (`CASE_1_FRESH_DEPLOY`)**:
     - Para uma RouterBoard recém-resetada (`0.0.0.0`) ou de fábrica (`192.168.88.1`): realiza o Bootstrap Camada 2 via MAC-Telnet EC-SRP5 se estiver sem IP, gera e salva as senhas de `admin` e `Lansoft` no cofre antes do envio e aplica todas as configurações do cadastro (Etapas 1 a 8).
  2. **Cenário 2 — Trocando de RB ou Reconfigurando Completa (`CASE_2_REPLACE_OR_RECONFIG`)**:
     - Para substituição física de equipamento defeituoso ou reconfiguração total: aplica 100% do estado salvo no cadastro local sobre a RouterBoard alvo.
  3. **Cenário 3 — Adicionar/Alterar Apenas Configuração Específica (`CASE_3_INCREMENTAL_ONLY`)**:
     - Quando a RB já está em produção e o cliente trocou de provedor WAN, ou é necessário adicionar apenas uma nova regra de Firewall, um novo NAT, uma nova VLAN/Bridge, uma nova rota estática ou uma VPN:
     - O endpoint `/api/routeros/provision-delta-preview` ([backend/routeros_provisioner.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_provisioner.js)) lê a RB física em tempo real, compara com o cadastro local e marca automaticamente **apenas os itens novos ou alterados** (`NOVO / ALTERADO` vs `JÁ EXISTE IGUAL NA RB`).
     - O endpoint `/api/routeros/provision-selective` executa via `RouterOSAutomationEngine.executeAndVerifySingleCommand` **exclusivamente os itens marcados**, sem alterar as senhas atuais da RB e sem refazer ou tocar nas configurações que já existem em produção.

### Fase 8 — Resiliência de Conexão L2/L3 (Auto-Retry em Convergência de Bridge/RSTP e Botão Interativo "Validar Etapa na RB e Prosseguir" — `v4.5.0`)
- **Problema de Campo Resolvido (`Cliente RouterOS API não está conectado` durante a Etapa 3)**:
  - Quando a porta física onde o cabo Ethernet do técnico está plugado (ex: `ether9` em uma `RB3011`) é adicionada à `Bridge_LAN` na Etapa 3 (`/interface bridge port add`), o protocolo RSTP e a migração de endereço IP da porta física para a interface `Bridge_LAN` causam uma oscilação momentânea de 1 a 2 segundos na Camada 2, derrubando o socket TCP `8728` aberto antes da criação das VLANs.
- **Solução em 3 Níveis de Resiliência Implementada**:
  1. **Ordenação Inteligente de Portas da Bridge + Auto-Reconexão Transparente por Comando ([backend/routeros_provisioner.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_provisioner.js))**:
     - Na Etapa 3, a porta física ativa (`running === 'true'`) é sempre adicionada por último ao `/interface/bridge/port`.
     - O cliente interno `client.sendCommand` possui um *wrapper* de auto-reconexão de até **4 tentativas automáticas com backoff (1.5s a 4.5s)**: se o socket cair no meio de uma etapa, ele reconecta silenciosamente na RB e continua exatamente do comando onde parou.
  2. **Tentativas Automáticas por Etapa (`STAGE_RETRY` — 3 Tentativas Automáticas) ([js/connection_engine.js](file:///d:/Projetos/1%20-%20Scripts/RBM/js/connection_engine.js))**:
     - Caso uma etapa inteira reporte falha de comunicação, o `ConnectionEngine` executa automaticamente **3 tentativas com intervalo de convergência de 2.2s**, exibindo o progresso de reconexão no terminal em tempo real.
  3. **Pausa de Segurança com Botão `"Validar Etapa na RB e Prosseguir"` ([index.html](file:///d:/Projetos/1%20-%20Scripts/RBM/index.html) e [js/ui_components.js](file:///d:/Projetos/1%20-%20Scripts/RBM/js/ui_components.js))**:
     - Se após as tentativas automáticas a conexão ainda estiver aguardando convergência, o processo **não aborta**: ele entra em **Pausa de Segurança** e exibe os botões **"Validar Etapa na RB e Prosseguir"** e **"Tentar Etapa Novamente"**.
     - Ao clicar em **"Validar Etapa na RB e Prosseguir"**, o endpoint `/api/routeros/verify-stage` conecta na RB, verifica se a etapa anterior já foi aplicada com sucesso (ou completa idempotentemente os comandos restantes daquela etapa) e dá continuidade imediata às etapas seguintes até a Etapa 8.

### Fase 9 — Fluxo de Cadastro Orientado a Ações e Atualização Incremental Otimizada (`v4.6.0`)
- **Cadastro com 3 caminhos claros** (rodapé do modal de equipamento):
  - **"Baixar Configs da RB Física e Salvar"**: salva o cadastro e já baixa tudo o que está configurado na RB real (Interfaces, Links WAN, Firewall/NAT com posição, Rotas, DNS, Netwatch, VPN) — ideal para RBs já em produção. A RB passa a ser tratada como *Produção*.
  - **"Apenas Salvar Cadastro"**: grava no banco sem tocar na RB.
  - **"Salvar e Aplicar na RB Agora"**: salva e abre direto a aplicação (RB nova ⇒ implantação completa; RB em produção ⇒ atualização incremental).
- **Botão "Baixar configurações" (nuvem ↓) na lista de equipamentos**: baixa o estado real da RB a qualquer momento e atualiza o cadastro.
- **Atualização de RB em Produção mais intuitiva**:
  - O modal abre por padrão no modo **Incremental** e mostra **somente os itens novos/alterados** (os que já existem na RB ficam ocultos; botão *"Mostrar itens que já existem na RB"*). Se tudo estiver igual, informa "RB 100% em conformidade".
  - No modo incremental **não há checkbox de risco**: o botão verde **"Aplicar Apenas Itens Selecionados na RB"** executa em 1 clique, sem alterar senhas nem o que já funciona. O termo de risco só aparece na **Reconfiguração Completa (8 Etapas)**.
- **Correção do erro `Unexpected non-whitespace character after JSON`**: as ações de comparação (`DELTA_PREVIEW`), aplicação seletiva (`SELECTIVE_APPLY`) e validação (`VERIFY_STAGE`) agora trafegam pelo endpoint já existente `/api/routeros/provision-stage` (via `subAction`), funcionando mesmo se o servidor antigo ainda estiver em memória; respostas inesperadas geram mensagem amigável pedindo para reiniciar `node server.js`.

### Fase 10 — Provisionamento Offline com Exportação de Script `.rsc` + Instruções (`v4.7.0`)
- **Nova opção "Provisionar Offline"** disponível no botão de ação de cada equipamento, na ficha técnica e no rodapé do cadastro (**"Salvar e Provisionar Offline (.RSC + Instruções)"**):
  - O cadastro continua sendo a única fonte de verdade: o gerador [js/routeros_generator.js](file:///d:/Projetos/1%20-%20Scripts/RBM/js/routeros_generator.js) compila as 8 Etapas Oficiais em um arquivo `.rsc` pronto para `/import` manual na RouterBoard, sem necessidade de conexão API/MAC no momento da aplicação.
  - **Fidelidade ao padrão online:** o script gerado respeita o mapa de renomeação de portas (`portRenaming`), Bridges/VLANs flexíveis, `parentInterface`, pools DHCP (`-` sem DHCP), modo de cada link WAN (PPPoE/DHCP/IP fixo), DNS, rotas estáticas, regras de Firewall/NAT/Mangle com **posição final exata** (`TOP`, `1..N`, `BOTTOM`), rotinas vinculadas com interpolação de inputs e VPN/Netwatch/backup.
  - **Reset fora do script:** o comando `/system reset-configuration no-defaults=yes skip-backup=yes` é exibido nas instruções e no cabeçalho como pré-requisito obrigatório, mas **não** é incluído como comando ativo no `.rsc` (para não reiniciar a RB e interromper a importação).
  - **Instruções passo a passo:** gera também `instrucoes_provisionamento_<alias>.md` com credenciais, resumo do que será replicado, backup preventivo, reset, conexão MAC no WinBox, envio do arquivo via Files, `/import file-name=...`, comandos de validação e solução de problemas.
  - **Cofre preservado:** antes da exportação, as senhas de `admin` e `Lansoft` são geradas/registradas em `data/senhas_provisionadas.txt`, no SQLite e no log; ao abrir novamente o modal do equipamento, as credenciais offline já registradas são reutilizadas para manter a consistência.
  - **Cópia persistida:** o novo endpoint `POST /api/offline/export` grava o `.rsc` e as instruções também em `data/scripts/`, e o modal oferece botões para copiar script/instruções/comando de reset e baixar os arquivos separadamente ou em conjunto.
  - **Escapamento seguro:** strings CLI RouterOS são escapadas (`"`, `\`, `$`) para evitar interpolação acidental e falhas de sintaxe no RouterOS v6/v7.

### Fase 11 — Responsividade Mobile, Operação 100% Offline e Consistência de Provisionamento (`v4.8.0`)
- **Layout responsivo para celular/tablet:**
  - Navegação lateral no desktop vira **barra horizontal rolável** em telas menores, sem consumir a altura da tela.
  - Cabeçalho compacto com botões/badges adaptados, títulos e ações redimensionados, grids de 2 colunas nos indicadores do dashboard e formulários com campos empilhados no mobile.
  - Tabelas de **Inventário de RBs**, **Base de Comandos** e **Relatório de Auditoria** viram **cartões empilhados** abaixo de `768px` (atributo `data-label`), eliminando rolagem horizontal desconfortável.
  - Modais com altura máxima/rolagem interna, rodapés com quebra de linha e previews com altura adaptada ao viewport.
- **Aplicação 100% offline em campo:** removidas dependências de CDN externo para Tailwind CSS, FontAwesome e fontes; os assets foram versionados localmente em `assets/vendor/` e o servidor agora entrega `.css` e fontes com MIME correto e cache para assets de vendor.
- **Consistência entre provisionamento online e offline:**
  - O provisionador online agora também respeita `portRenaming` e a porta escolhida em cada link WAN (`link.port`) nas Etapas 3, 5 e 6, em vez de assumir `ether1-WAN1`/`ether2-WAN2` fixos.
  - WAN 2 (backup) no fluxo online passou a suportar **DHCP, PPPoE e IP Fixo**, alinhada ao gerador offline e ao cadastro.
  - Netwatch online agora envia o campo `timeout` configurado no equipamento, igual ao script offline.
- **Robustez e limpeza:** `server.js` com MIME completo, proteção de path traversal por `path.resolve`, cache para assets locais e remoção de carregamento duplicado de módulos no endpoint de descoberta; toasts agora diferenciam visualmente sucesso/erro/aviso/info.

### Fase 12 — VPN Corporativa Lansoft com OpenVPN (Certificado) e WireGuard (`v4.9.0`)
- **Dois tipos de VPN Corporativa Lansoft** na Seção 5 do cadastro (Etapa 8):
  - **OpenVPN (com certificado):** campos conforme padrão do print — `Connect To` (padrão `187.49.176.134`, livre para alterar para IP ou DNS `vpn.lansoft.com.br`), porta `1195`, modo `ip`, usuário `ary`, profile `default`, `Certificate` (`fbclientes-cert`), `Verify Server Certificate` desmarcado, `Auth` `sha1`, `Cipher` `aes256`, `Use Peer DNS` sim e `Add Default Route` não.
  - **WireGuard (RouterOS v7):** interface com chave privada/porta de escuta, endereço IP CIDR, peer com chave pública, preshared key opcional, endpoint IP/DNS, porta, allowed-address e persistent-keepalive.
- **Anexo e armazenamento de certificado:** o arquivo é enviado pelo cadastro e gravado em **`data/certificados/<EMPRESA/ALIAS>/<arquivo>`** (fora do Git por `.gitignore`). O backend oferece `POST /api/vpn/certificates/upload` e `GET /api/vpn/certificates/file` para download.
- **Provisionamento online (`backend/routeros_vpn_helper.js`):** para OpenVPN, envia o certificado PEM/CRT para `Files` da RB via API, executa `/certificate import`, garante o nome configurado (`fbclientes-cert`) e cria/atualiza `/interface/ovpn-client` com todos os parâmetros; para WireGuard, cria/atualiza `/interface/wireguard`, `/ip address` e `/interface/wireguard/peers`.
- **Provisionamento offline:** o script `.rsc` inclui `/certificate import` e `/interface ovpn-client` (ou comandos WireGuard), e as instruções orientam enviar o arquivo de certificado para `Files` junto com o `.rsc`; o modal offline disponibiliza botão para baixar o certificado anexado.
- **Auditoria e incremental:** o auditor extrai `/interface/ovpn-client`, `/interface/wireguard`, `/interface/wireguard/peers` e `/certificate`; o delta incremental e a aplicação seletiva contemplam `VPN_CONFIG` para ambos os tipos, preservando o certificado local ao sincronizar.
- **Migração suave:** cadastros antigos sem `type` que usavam o DNS padrão antigo passam a abrir com o IP `187.49.176.134`; usuários/valores já personalizados são preservados.

### Fase 13 — Redesign do Console inspirado no MKController, Visão Geral do Dispositivo e Eficiência Operacional (`v5.0.0`)
- **Análise do MKController (console público, screenshot oficial e Knowledge Center):** o MKController é um controlador em nuvem onde o equipamento abre um túnel VPN de saída para a nuvem; oferece console claro com menu lateral de dispositivo, cards de resumo (Internet Usage, Content Filter, Real-time Traffic, Connected Devices, CPU, Memory, Storage, Uptime, Ports, Latency, Map/Location, Attributes, Observations), backups automáticos, histórico de alterações, disponibilidade/SLA, NATCloud, atualizações em lote, além de módulos UniFi/Starlink/Voucher/ISP Manager.
- **Validação para o nosso cenário:** no NetAdmin RB Pro a VPN é **do cliente final para a empresa de TI** (OpenVPN com certificado ou WireGuard já implementados na Etapa 8), mantendo o mesmo princípio de túnel de saída sem exposição de portas inbound. Não foi criado túnel para nuvem externa nem relay NATCloud, pois nossa arquitetura é local + VPN corporativa do cliente para a TI.
- **Layout adaptado ao padrão MKController:** tema claro com fundo `#f3f6fb`, superfícies brancas, cartões arredondados com sombra suave, azul como cor primária, sidebar branca com ícone + rótulo, topbar slim com marca e status, tipografia/contraste escuros e escala de cinza invertida no Tailwind para manter todos os componentes existentes coerentes (inclusive modais e tabelas responsivas).
- **Visão Geral do Dispositivo (Device Overview):** modal ampliado com submenu lateral (`General information`, `Interfaces / IP`, `Internet Link`, `VPN Corporativa`, `Firewall & Serviços`, `Backups / Offline`, `Histórico`), cabeçalho com ações rápidas (`Access Device`, `WinBox`, `Offline .RSC`, `Provisionar/Reconfigurar`), cards de resumo (Links WAN, VPN, Interfaces/DHCP), cards de telemetria (CPU, Memória, Storage, Uptime), detalhes de VPN, firewall, rotinas, credenciais, backups offline e histórico recente do equipamento.
- **Telemetria real persistida:** `diagnoseRealEquipment` agora extrai também `cpu-load`, `cpu-count`, `cpu-frequency`, `total-memory`, `free-memory`, `total-hdd-space`, `free-hdd-space`; o último diagnóstico fica salvo em `equipment.lastDiagnostic` e alimenta os cards de CPU/Memória/Storage/Uptime.
- **Gestão de frota eficiente:** busca por empresa/alias/IP/MAC e filtro por status (`Novos`, `Em produção`, `Com VPN`) no inventário; painel **Pendências & Alertas da Frota** no dashboard sinalizando equipamentos novos, VPN OpenVPN sem certificado, WireGuard incompleto e ausência de pacote offline/backup.
- **Itens do MKController não aplicáveis agora (registrados para roadmap futuro):** NATCloud/WebFig proxy via nuvem, UniFi/Starlink, Voucher WiFi/ISP billing, SSO multi-tenant e backups binários automáticos na nuvem. A persistência local SQLite/JSON permanece; a migração para PostgreSQL ou banco mais eficiente fica planejada para o próximo ciclo.

### Fase 14 — Menus Organizados, Monetização WiFi (Hotspot/Vouchers) e Filtro de Conteúdo Open Source (`v5.1.0`) — Branch `feature/wifi-monetization-content-filter`
- **Menu reorganizado no modelo MKController (agrupado por domínio):**
  - **Dispositivos → MikroTik / Automação RouterOS / Auditoria:** tudo relacionado a RouterBoards, provisionamento, VPN, offline, comandos e auditoria fica agrupado em “Dispositivos”.
  - **Serviços → Monetização WiFi / Filtro de Conteúdo:** novos módulos de receita e proteção DNS.
  - **Sistema → Logs & Execuções / Banco Local & Cofre TXT:** operação e persistência.
  - No mobile os grupos continuam em barra horizontal rolável; no desktop aparecem com títulos de seção (Dispositivos, Serviços, Sistema).
- **Monetização WiFi (Hotspot / Vouchers):**
  - Cadastro de **Planos WiFi** com duração (minutos), `rate-limit` (RX/TX), limite de dados (MB, 0 = ilimitado), usuários simultâneos, preço e descrição.
  - Geração de **lotes de vouchers** (até 500 por lote) com código único, senha aleatória, prefixo opcional, snapshot do plano e vínculo com a RouterBoard alvo.
  - **Controle de vendas e receita:** marcar/desmarcar voucher como vendido, receita registrada por lote e total no painel.
  - **Impressão de cartões de voucher** pronta para papel (código, senha, plano, duração, velocidade, dados, preço).
  - **Aplicação no RouterOS:** gera script `.rsc` com `/ip hotspot user profile` (rate-limit/shared-users) e `/ip hotspot user` (password, profile, `limit-uptime`, `limit-bytes-total`), com opção de configuração básica de Hotspot na Bridge principal; pode ser baixado ou aplicado online via API (reutilizando o executor CLI da RB).
  - **Observação:** cobrança automática por PIX/cartão fica fora desta entrega local; o controle de vendas é registrado no painel (pagamento externo/balcão/WhatsApp).
- **Filtro de Conteúdo (DNS Firewall com listas open-source):**
  - Fontes open-source sincronizadas e cacheadas localmente em `data/content_filter/` (ignorado no Git):
    - **StevenBlack Unified** (Ads + Malware + Tracking — MIT) — `StevenBlack/hosts`
    - **AdAway Official Hosts** (CC BY-NC-SA conforme projeto) — `adaway.org/hosts.txt`
    - **AdGuard DNS Filter** (CC BY-NC-SA 4.0) — `AdguardTeam/AdGuardSDNSFilter`
    - **OISD Small** (licença gratuita pessoal/não comercial conforme OISD) — `small.oisd.nl/domainswild`
  - Backend [backend/content_filter.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/content_filter.js): `GET /api/content-filter/sources`, `POST /api/content-filter/sync`, `POST /api/content-filter/export`, `POST /api/content-filter/apply`.
  - **Por RouterBoard:** checkbox “Usar filtro nesta RB” salva `equipment.contentFilter`; botões **Aplicar Online** (remove entradas antigas `RBM_CF`, garante `allow-remote-requests=yes` e cria `/ip dns static name=<dominio> address=0.0.0.0 comment=RBM_CF` até o limite escolhido: 250/500/1000/2000/5000 domínios), **Remover** e **Baixar .RSC** (script também salvo em `data/scripts/filtro_conteudo_<alias>.rsc`).
  - O script `.rsc` gerado remove filtros antigos com `:do { /ip dns static remove [find comment~"RBM_CF"] } on-error={}` e adiciona os domínios selecionados; clientes devem usar a RB como DNS (via DHCP).
- **Persistência local:** `wifiPlans` e `voucherBatches` adicionados ao estado ACID (SQLite/JSON); `equipment.contentFilter` preservado no cadastro.

---

## 2. Estrutura Completa de Arquivos do Projeto

```text
d:\Projetos\1 - Scripts\RBM\
├── index.html                        # Interface Principal (Dashboard, Inventário, Automação, Auditoria, Logs, Cofre)
├── server.js                         # Servidor HTTP Local & Gateway de Endpoints RouterOS (Hot-Reload de Backend)
├── backend/                          # Módulos Node.js de Comunicação com Hardware Real e Persistência
│   ├── db_storage.js                 # Módulo Backend 1: SQLite Nativo (node:sqlite), JSON Atômico e Cofre TXT
│   ├── routeros_api_client.js        # Módulo Backend 2: Protocolo Binário RouterOS API (8728/8729) + Fallback MAC
│   ├── routeros_rest_client.js       # Módulo Backend 3: Cliente HTTP/HTTPS para RouterOS v7 REST API (/rest/*)
│   ├── routeros_ssh_winbox.js        # Módulo Backend 4: Scanner MNDP/ARP, Diagnóstico Real e Launcher WinBox
│   ├── routeros_auditor.js           # Módulo Backend 5: Extrator de 17 Tabelas da RB Física (Compare & Sync)
│   ├── routeros_provisioner.js       # Módulo Backend 6: Provisionador Nativo das 8 Etapas via API Binária 8728
│   ├── routeros_mactelnet_mndp.js    # Módulo Backend 7: MNDP (UDP 5678) + MAC-Telnet EC-SRP5 (UDP 20561) p/ RB 0.0.0.0
│   ├── routeros_automation_engine.js # Módulo Backend 8: Motor de Rotinas, Inputs, Posição Firewall e Garantia na RB
│   ├── routeros_vpn_helper.js        # Módulo Backend 9: Provisionamento VPN Corporativa (OpenVPN c/ certificado e WireGuard)
│   ├── vpn_cert_store.js             # Módulo Backend 10: Armazenamento local de certificados por empresa/equipamento
│   └── content_filter.js             # Módulo Backend 11: Sincronização de blocklists open-source, script .rsc e DNS Firewall na RB
├── assets/vendor/                    # Assets locais versionados (Tailwind, FontAwesome) para operação offline
├── js/                               # Módulos Frontend (Arquitetura Limpa no Browser)
│   ├── database.js                   # Módulo Frontend 1: Estado ACID, Cofre Pré-RB, Catálogo de Automação, Planos/Lotes WiFi e Logs
│   ├── routeros_generator.js         # Módulo Frontend 2: Compilador Determinístico RouterOS CLI (8 Etapas)
│   ├── wifi_monetization.js          # Módulo Frontend 2.1: Planos/Vouchers WiFi, script Hotspot RouterOS e cartões imprimíveis
│   ├── connection_engine.js          # Módulo Frontend 3: Ponte de Conectividade API/MAC, Provisionamento e Rotinas
│   ├── audit_engine.js               # Módulo Frontend 4: Motor Compare & Sync (Base Local vs. RB Real)
│   └── ui_components.js              # Módulo Frontend 5: Controlador de Interface, Modais de Risco e Automation Studio
├── data/                             # Diretório de Persistência Local (Gerado Automaticamente)
│   ├── rbm.sqlite                    # Banco de dados relacional SQLite embarcado
│   ├── rbm_db.json                   # Snapshot JSON transacional completo (equipamentos, comandos, rotinas, logs)
│   ├── senhas_provisionadas.txt      # Cofre físico de senhas (admin e Lansoft) gravado ANTES do envio à RB
│   ├── certificados/                 # Certificados VPN OpenVPN por empresa/equipamento (ignorado no Git)
│   ├── content_filter/               # Cache local das blocklists open-source sincronizadas (ignorado no Git)
│   └── scripts/                      # Cópias físicas dos scripts .rsc gerados por equipamento
├── README.md                         # Documentação geral, histórico completo de evolução e guia de uso
├── GUIA_AGENTES_IA.md                # Guia Mestre de Engenharia e Regras de Governança para Agentes de IA
├── ARCHITECTURE.md                   # Documentação de arquitetura de software, diagramas e decisões técnicas
├── API_ROUTEROS.md                   # Especificação dos protocolos 8728, MNDP 5678, MAC-Telnet EC-SRP5 e 8 Etapas
├── inicio/                           # Diretório de Planejamento Ativo, Governança e Insumos do Usuário
│   ├── ROADMAP_FUTURAS_ALTERACOES.md # Matriz de 12 itens planejados com campos de aprovação e status
│   └── img/                          # Diretório de Mockups Visuais da Nova Interface (Gatilho do Item 9)
│       └── README.md                 # Instruções de upload de mockups de interface
└── inicio_arquivos/                  # Diretório original de especificações (SOMENTE LEITURA / INTOCADO)
    ├── inicio.md
    ├── modelo_painel_de_gerenciamento_de_rb.html
    └── passo_a_passo_config_rb.md
```

---

## 3. Guia Completo de Uso em Equipamentos MikroTik Reais

### 3.1. Inicialização do Servidor Local
No terminal PowerShell, dentro de `d:\Projetos\1 - Scripts\RBM`, execute:
```powershell
node server.js
```
Acesse no navegador:
```text
http://localhost:3000
```

### 3.2. Cenário A — RouterBoard Resetada Sem IP (`0.0.0.0`) ou com IP Desconhecido
1. Conecte o cabo Ethernet entre o seu computador e qualquer porta LAN da RB (ex: `ether3` a `ether10`). Não é necessário alterar manualmente o IP do Windows (funciona mesmo com IP APIPA `169.254.x.x`).
2. No topo do painel, clique em **"Descobrir RBs na Rede (ARP/8728)"**.
3. O scanner executará a descoberta Camada 2 **MNDP (`UDP 5678`)** e exibirá a RB mesmo que ela esteja com IP **`0.0.0.0 (RB Resetada / Sem IP)`**, mostrando o MAC exato, modelo (`RB3011UiAS`, `hEX`, etc.), versão do RouterOS e a porta física onde o cabo está conectado.
4. Você pode clicar em **"Atribuir IP via MAC"** diretamente no modal de descoberta ou clicar em **"Cadastrar RB"** (mantendo o IP `0.0.0.0` e o MAC da RB). Quando você clicar em **Testar RB**, **Provisionar** ou **Executar Rotina**, o sistema fará o Bootstrap Camada 2 via **MAC-Telnet EC-SRP5 (`UDP 20561`)** automaticamente.

### 3.3. Cenário B — Provisionamento Oficial de 8 Etapas (RB Nova ou em Produção)
1. Na aba **Gerenciamento de RB**, localize o equipamento e clique no botão âmbar **Provisionar** (<i class="fa-solid fa-wand-magic-sparkles"></i>).
2. Confirme os parâmetros no modal (para RB em Produção, marque o termo de responsabilidade após garantir acesso físico local).
3. O sistema:
   - Valida a conexão real com a RB (por IP ou via Bootstrap MAC-Telnet).
   - Gera as senhas seguras de `admin` e `Lansoft` e grava em [data/senhas_provisionadas.txt](file:///d:/Projetos/1%20-%20Scripts/RBM/data/senhas_provisionadas.txt) e no SQLite **antes** de enviá-las à RB.
   - Executa sequencialmente as **Etapas 1 a 8** via comandos binários nativos na porta `8728`, confirmando a gravação de cada etapa diretamente no hardware.

### 3.4. Cenário C — Provisionamento Offline (Exportar `.rsc` + Instruções para Execução Manual)
1. Cadastre ou edite o equipamento normalmente na aba **Gerenciamento de RB** (Interfaces, Links WAN, Firewall/NAT com posição, DNS, Rotas, Netwatch, VPN e rotinas vinculadas).
2. Clique em **"Salvar e Provisionar Offline (.RSC + Instruções)"** no rodapé do cadastro, ou no botão de ícone de arquivo (`Provisionamento Offline`) na linha do equipamento / ficha técnica.
3. O sistema gera/registra as senhas no cofre e abre o modal **Provisionamento Offline** com:
   - Instruções completas (reset, backup preventivo, WinBox MAC, upload via Files, `/import`, validação e troubleshooting);
   - Preview do script `.rsc` e botões **Baixar Script (.RSC)**, **Baixar Instruções (.MD)** e **Baixar Script + Instruções**.
4. Execute manualmente na RB: reset com `/system reset-configuration no-defaults=yes skip-backup=yes`, envie o `.rsc` via WinBox > Files e rode `/import file-name=provisionamento_<alias>.rsc`.
5. Uma cópia fica salva em `data/scripts/` com os nomes `provisionamento_<alias>.rsc` e `instrucoes_provisionamento_<alias>.md`.

### 3.5. Cenário D — Uso da Central de Automação (Comandos, Etapas e Rotinas com Garantia)
1. Acesse o menu lateral **"Automação (Comandos & Rotinas)"**.
2. **Para cadastrar um novo Comando/Etapa**:
   - Clique em **"+ Novo Comando / Etapa"**.
   - Digite o comando RouterOS usando `{{nome_da_variavel}}` nos campos que devem ser preenchidos ao rodar (ex: `/interface vlan add name={{vlan_name}} vlan-id={{vlan_id}} interface={{parent_interface}}`).
   - Se for regra de Firewall (`/ip firewall filter` ou `/ip firewall nat`), informe a posição padrão (`1` / `TOP` para o topo, `2`, `3`... para posição específica, ou `BOTTOM` para o fim).
3. **Para criar ou editar uma Rotina**:
   - Clique em **"+ Criar Nova Rotina"**, escolha os comandos da base para compor os passos, ordene-os (`↑` / `↓`) e marque **"Necessário Input"** nos passos que devem solicitar preenchimento.
4. **Para executar uma Rotina com Garantia na RB**:
   - Clique em **"Executar Rotina na RB"** no card da rotina desejada (ex: *"Criar VLAN Completa"* ou *"Inserir Regra de Firewall Filter com Posição Exata"*).
   - Selecione a RB alvo, preencha os inputs exibidos (com preview em tempo real dos comandos) e clique em **"Executar e Validar na RB Real"**.
   - O sistema aplicará cada passo e fará a leitura `/print` de confirmação na RB, exibindo o selo `[GARANTIDO NA RB • .id=*XX | Posição Firewall Confirmada: #N]`.

---

## 4. Governança, Futuras Alterações e Continuidade por Agentes de IA

### 4.1. A Distinção Obrigatória entre Pastas: `inicio_arquivos/` vs `inicio/`
- **[`inicio_arquivos/`](file:///d:/Projetos/1%20-%20Scripts/RBM/inicio_arquivos/) (SOMENTE LEITURA / INTOCADA)**: Contém as especificações corporativas que originaram o projeto ([inicio.md](file:///d:/Projetos/1%20-%20Scripts/RBM/inicio_arquivos/inicio.md), [passo_a_passo_config_rb.md](file:///d:/Projetos/1%20-%20Scripts/RBM/inicio_arquivos/passo_a_passo_config_rb.md) e [modelo_painel_de_gerenciamento_de_rb.html](file:///d:/Projetos/1%20-%20Scripts/RBM/inicio_arquivos/modelo_painel_de_gerenciamento_de_rb.html)). **Nenhum agente ou desenvolvedor deve alterar ou criar arquivos nesta pasta**.
- **[`inicio/`](file:///d:/Projetos/1%20-%20Scripts/RBM/inicio/) (PASTA DE PLANEJAMENTO ATIVO)**: Pasta oficial de governança que abriga o documento de roadmap e a pasta de imagens:
  - **[ROADMAP_FUTURAS_ALTERACOES.md](file:///d:/Projetos/1%20-%20Scripts/RBM/inicio/ROADMAP_FUTURAS_ALTERACOES.md)**: Matriz com os **12 itens planejados**, trazendo a sugestão técnica detalhada do especialista e os três campos de controle para cada item (Aprovação da Sugestão, Status de Implementação e Flag de Execução no Próximo Ciclo).
  - **[`inicio/img/`](file:///d:/Projetos/1%20-%20Scripts/RBM/inicio/img/) (Mockups de Interface UX/UI)**: Diretório reservado para imagens que o usuário disponibilizará. **A reformulação de interface (Item 9) está estritamente bloqueada até que existam imagens de referência neste diretório**.

### 4.2. Guia Mestre para Agentes e Modelos de IA
Para que qualquer IA autônoma possa entender todo o contexto, respeitar as premissas de engenharia e dar continuidade ao projeto com total fidelidade:
- Consulte o documento completo: 👉 **[GUIA_AGENTES_IA.md](file:///d:/Projetos/1%20-%20Scripts/RBM/GUIA_AGENTES_IA.md)**.
- O guia detalha os 9 marcos históricos anteriores, as causas-raiz dos bugs em tratamento, a regra de ouro das pastas e a obrigação de testar a sintaxe (`node --check`) e sincronizar as documentações a cada entrega.
