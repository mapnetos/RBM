Atue como um Arquiteto de Software Sênior e Engenheiro de Redes Especialista em Automação de Infraestrutura MikroTik RouterOS. Sua missão é projetar e construir uma ferramenta de gerenciamento e provisionamento de RouterBoards (RB) modular, robusta, profissional e orientada a arquitetura limpa.
A ferramenta deve rodar de forma local, leve, sem dependências complexas de instalação (utilizando banco de dados local leve embarcado em arquivo, como SQLite via WebAssembly/sql.js ou IndexedDB/JSON estruturado com transações ACID), separando a aplicação em módulos claros (ex: Core/State, Módulo de Inventário/Clientes, Módulo de Conectividade/API RouterOS Direta, Módulo de Geração de Scripts RouterOS CLI, Módulo de Auditoria/Leitura, e Módulo de Logs e Execução por Etapas).
Abaixo estão os requisitos de arquitetura, fluxo de negócios e engenharia de redes que DEVEM ser seguidos rigorosamente:
1. MODELAGEM DE DADOS E BANCO LOCAL
• Armazenamento: Banco local leve (ex: SQLite embarcado ou JSON estructurado com suporte a transações). Nenhuma instalação externa pesada de SGBD.
• Campos do Cliente / Equipamento (expansíveis):
• Identificação: ID único, Nome da Empresa, Alias da Empresa.
• Acesso Base: Endereço IP (atual de acesso), Endereço MAC, Usuário Padrão (admin ou outro), Senha Padrão (pode vir vazia ou da etiqueta).
• Status do Equipamento: Flag indicando se é "Equipamento Novo / Provisionamento do Zero" (true/false). Se for novo, a RB inicialmente possui apenas o IP de fábrica/etiqueta e senha vazia/padrão.
• Redes e VLANs (Checkboxes dinâmicos): vlan10-ADM (id 10), vlan20-CLIENTE (id 30), iot (id 20), cameras (id 50), equipamentos (17), VPN Lansoft.
• Configuração de IP da Bridge LAN (ex: 192.168.1.1/24) e Máscara/Rede da VLAN Cliente (ex: 172.16.0.1/22).
• Múltiplos Links de Internet (Estrutura de Array de Provedores):
• Nome do Provedor (ex: Claro, Vivo, Starlink).
• Largura de Banda.
• Se tem IP Fixo (Qual o IP/Máscara).
• Porta Física associada (ether1, ether2, ether3, etc.).
• Modo de Conexão: DHCP Cliente, PPPoE (com campos de usuário e senha) ou IP Estático.
• Definição explícita de qual link é o Principal (para rotas e failover).
2. ARQUITETURA MODULAR (PADRÃO PROFISSIONAL)
A aplicação não deve ser um arquivo monolítico bagunçado. Estruture o código em módulos lógicos:
1. database.js / db_manager: Camada de persistência local, CRUD de equipamentos e gravação detalhada de logs.
2. routeros_generator.js: Motor que traduz o cadastro do cliente em Scripts CLI RouterOS oficiais e otimizados, seguindo rigorosamente a ordem de etapas descrita na seção 4.
3. connection_engine.js: Módulo de comunicação com a RB. Atenção: Os comandos de conexão e execução devem ser disparados diretamente via API/SSH nativa da interface web, sem a necessidade de baixar arquivos .bat ou atalhos externos.
4. audit_engine.js: Módulo responsável por varrer a RB conectada, comparar o estado real com o cadastro local e apontar divergências.
5. ui_components.js: Interface limpa, responsiva, com visual moderno (estilo Tailwind CSS ou equivalente profissional), separando Dashboard, Cadastro, Detalhes, Auditoria e Logs em Abas/Modais dedicadas.
3. FLUXO DE CONEXÃO DIRETA (SEM .BAT)
• O botão "Conectar / WinBox" ou "Acesso Direto" deve acionar uma rotina de conexão direta (via API RouterOS porta 8728/8729 ou WebSocket/SSH bridge embutido na aplicação) enviando os comandos de forma transparente e exibindo o console interativo na tela, sem exigir o download de arquivos em lote.
4. RIGOR TÉCNICO: SCRIPT DE PROVISIONAMENTO ROUTEROS CLI
Quando acionado o processo de reconfiguração/provisionamento, o motor de scripts deve gerar e executar os comandos obedecendo estritamente à seguinte sequência de etapas (com logs salvos em banco a cada etapa concluída):
1. Limpeza e Identidade (Preparação Inicial):
• Reset de fábrica rigoroso: /system reset-configuration no-defaults=yes skip-backup=yes.
• Identidade e Segurança: Alterar system identity para o "Alias" do cliente. Gerar e definir a senha segura do usuário admin padrão e exibi-la claramente no log e no banco antes de aplicá-la na RB. Criar o usuário adicional Lansoft com senha segura gerada, registrando no banco/log.
2. Nomenclatura Física das Interfaces:
• ether1 -> ether1-WAN1 (Comentário: Link Principal).
• ether2 -> ether2-WAN2 (Comentário: Link Backup ou Reserva).
• ether3, ether4, ether5 -> Adicionar sufixo -LAN (Ex: ether3-LAN) com comentário Rede Local.
3. Camada 2: Bridge e VLANs:
• Criar Bridge chamada Bridge_LAN. Adicionar as portas ether3-LAN, ether4-LAN e ether5-LAN à bridge.
• Criar VLANs obrigatoriamente associadas à Bridge_LAN:
• vlan10-ADM (ID 10)
• vlan20-CLIENTE (ID 30) (ou outras configuradas no cadastro).
4. Camada 3: Endereçamento IP:
• Atribuir IP na Bridge_LAN (obtido do campo cadastrado, ex: 192.168.1.1/24).
• Atribuir IP na vlan10-ADM (10.10.10.1/24).
• Atribuir IP na vlan20-CLIENTE com a máscara informada no cadastro (ex: 172.16.0.1/22).
5. Links de Internet (WAN) e Rotas:
• WAN 1 (Principal): Configurar PPPoE Client na ether1-WAN1 (pppoe-wan1), adicionando rota padrão com distância 1 e comentário LinkPrincipal.
• WAN 2 (Backup): Configurar DHCP Client na ether2-WAN2 com rota padrão distância 2. (Ou IPs estáticos conforme cadastro).
6. Interface Lists e Firewall:
• Criar listas WAN e LAN.
• Adicionar pppoe-wan1 e ether2-WAN2 à lista WAN. Adicionar Bridge_LAN à lista LAN.
• Criar regra de masquerade (srcnat) para a lista WAN.
• Filtro de Segurança: Regra de bloqueio (drop) na chain=input para protocolo udp porta 53 vinda da lista WAN (Prevenção DNS Amplification).
7. DHCP Server:
• Servidores DHCP para Bridge_LAN, vlan10-ADM e vlan20-CLIENTE.
• Pool dinâmico da Bridge_LAN restrito entre .6 e .199, reservando .1 a .5 para infra e .200 a .254 para servidores estáticos.
8. Failover (Netwatch) e Backup:
• Netwatch monitorando 8.8.8.8 a cada 10s.
• Evento Down: /ip route disable [find comment="LinkPrincipal"]
• Evento Up: /ip route enable [find comment="LinkPrincipal"]
• Rotina Final: Comando /system backup save name=provisionamento_concluido.
5. REGRAS DE SEGURANÇA PARA RBs NOVAS E EXISTENTES (UX DE RISCO)
1. RB Nova (Marcada como "Não existe / Novo do Zero"):
• Ao clicar em "Configurar / Provisionar", a interface deve abrir obrigatoriamente um Popup de Entrada solicitando o IP atual de acesso e a senha atual da RB (que pode estar em branco ou ser a padrão da etiqueta).
2. RB Existente (Já cadastrada e em produção):
• Se o técnico clicar em "Reset e Configuração" em uma RB que NÃO está marcada como nova, a ferramenta deve exibir um Modal de Alerta Crítico (Termo de Risco) contendo duas opções obrigatórias:
• Checkbox: "Estou ciente do risco, assumo a responsabilidade e desejo reconfigurar esta RB em produção conforme este cadastro."
• Botão de Execução (que só é habilitado após marcar o checkbox).
6. FUNÇÃO DE AUDITORIA E LEITURA DA RB (COMPARE & SYNC)
• Implementar um botão "Ler RB (Auditoria)" que acessa o equipamento em tempo real e extrai as configurações atuais (identidade, IPs, rotas, VLANs, links e usuários).
• Comparativo Inteligente: A ferramenta deve cruzar o que está rodando na RB com o que está salvo na base de dados local.
• Se houver divergências (ex: IP diferente, VLAN ausente, senha alterada, link modificado):
• Exibir um relatório detalhado listando campo a campo o que difere (Local vs. Real).
• Perguntar ao usuário:
1. "Deseja atualizar a base local com os dados atuais da RB?" OU
2. "Deseja executar a reconfiguração para forçar a RB a seguir rigorosamente o padrão da base local?"
• Aviso Crítico de Segurança: Sempre que o processo de reconfiguração remota/local for iniciado, a interface deve exibir um alerta destacado informando: "Certifique-se de que o técnico está fisicamente no mesmo local da RB (conectado na porta local). Isso garante que, caso ocorra perda de rota WAN, o acesso local via MAC-Winbox/Ethernet esteja garantido até o fim do processo."
7. SISTEMA DE LOGS E TRANSAÇÕES
• Cada etapa do script executada na RB deve gerar um registro de log estruturado (TIMESTAMP, EQUIPAMENTO_ID, TIPO: [INFO/SUCCESS/WARNING/ERROR], ETAPA, MENSAGEM_DETALHADA).
• Os logs devem ser salvos persistentemente no banco local e exibidos em tempo real num componente de terminal interativo com cores diferenciadas.
Gere a estrutura completa da aplicação pronta para execução.
Edite diretamente ou com o Gemini
Clique onde quiser para digitar e editar o texto, ou selecione uma parte dele e peça ao Gemini para fazer modificações. 
8. EXIGÊNCIA OBRIGATÓRIA DE DOCUMENTAÇÃO E PADRÕES (.MD)
• Documentação Completa: O Antigravity não deve apenas gerar código; ele deve criar e manter uma documentação técnica impecável utilizando arquivos Markdown (.md).
• Padrões e Boas Práticas: Cada módulo construído deve seguir diretrizes claras de legibilidade, tipagem robusta, tratamento de exceções, separação de responsabilidades (SoC) e versionamento de estado.
• Arquivos .md Obrigatórios a serem gerados:
3. README.md: Visão geral do projeto, instruções de instalação, arquitetura de módulos e como executar.
4. ARCHITECTURE.md: Documentação detalhada do fluxo de dados, banco local, motor de scripts RouterOS e camadas de segurança.
5. API_ROUTEROS.md: Guia técnico dos comandos CLI gerados, tratamento de falhas e matriz de compatibilidade com o RouterOS.
