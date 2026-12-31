Atenção: ASENHA DO CRIADO DEVE SER SALVO NO ARQUIVO/banco E EXIBIDO NO LOG ANTESMESMO DE SER INSERIDO NA RB
1. Limpeza e Identidade (Preparação Inicial)
    • Reset: Aplique o comando para resetar o equipamento garantindo que venha sem as configurações de fábrica (no-defaults=yes) e sem gerar backup (skip-backup=yes).
    • Identidade e Segurança: Altere a identidade do sistema (System Identity) para uma variável estática representando o "Identity". Defina a senha do usuário admin padrão use a regra de geração de senha padrão e guarde no txt. Crie o usuário Lansoft e use a mesma regra de criação de senha e guarde no txt
2. Nomenclatura Físca das Interfaces
Renomeie as interfaces físicas e adicione seus respectivos comentários documentais:
    • ether1 passa a ser ether1-WAN1 (Comentário: Link Principal).
    • ether2 passa a ser ether2-WAN2 (Comentário: Link Backup ou Reserva).
    • ether3, ether4 e ether5 passam a ter o sufixo -LAN (Ex: ether3-LAN) (Comentário: Rede Local).
3. Camada 2: Bridge e VLANs
    • Bridge: Crie uma bridge chamada Bridge_LAN. Adicione as portas ether3-LAN, ether4-LAN e ether5-LAN a esta bridge.
    • VLANs: Crie duas VLANs obrigatoriamente associadas à interface Bridge_LAN:
        ○ VLAN 10: Nome vlan10-ADM, ID 10.
        ○ VLAN 20: Nome vlan20-CLIENTE, ID 30.
        ○ O restante segue mesmo padrão
4. Camada 3: Endereçamento IP
Associe os seguintes IPs às respectivas interfaces lógicas (Nunca nas portas físicas da LAN):
    • Bridge_LAN: 192.168.1.1/24. (deverá ser solicitado antes das configurações 
    • vlan10-ADM: 10.10.10.1/24.
    • vlan20-CLIENTE: 172.16.0.1/22. ( a mascará deverá ser solicitada antes das configurações)
5. Links de Internet (WAN) e Rotas
    • WAN 1 (Principal): Configure um PPPoE Client na interface ether1-WAN1 com nome pppoe-wan1. Marque a opção para adicionar rota padrão (Add Default Route) com distância 1. Adicione o comentário LinkPrincipal a esta rota padrão para uso futuro em scripts de failover.
    • WAN 2 (Backup): Configure um DHCP Client na interface ether2-WAN2. Marque a adição da rota padrão com distância 2.
6. Interface Lists e Firewall
    • Listas: Crie as listas de interface WAN e LAN.
    • Membros: Adicione pppoe-wan1 e ether2-WAN2 à lista WAN. Adicione Bridge_LAN à lista LAN.
    • NAT: Crie uma regra de masquerade (srcnat) onde a interface de saída seja a lista WAN.
    • Filtro de Segurança: Crie uma regra de bloqueio (drop) na chain input para o protocolo udp na porta 53 vindo da lista de interfaces WAN (Prevenção de ataques de DNS Amplification).
7. DHCP Server
    • Configure os servidores DHCP para as interfaces Bridge_LAN, vlan10-ADM e vlan20-CLIENTE.
    • Modifique o pool de IPs da Bridge_LAN para distribuir apenas a faixa dinâmica entre 192.168.1.6 e 192.168.1.199, reservando os demais IPs para infraestrutura (.1 ao .5) e servidores (.200 ao .254).
8. Failover (Netwatch) e Backup
    • Netwatch: Crie uma regra monitorando o host 8.8.8.8 com intervalo de 10 segundos.
        ○ No evento Down: execute o comando para desativar a rota que contém o comentário LinkPrincipal (/ip route disable [find comment="LinkPrincipal"]).
        ○ No evento Up: execute o comando para reativá-la (/ip route enable [find comment="LinkPrincipal"]).
    • Rotina Final: Inclua o comando para gerar o arquivo .backup ao final da execução do script.
Gere o código completo usando a sintaxe CLI mais recente e compatível do MikroTik RouterOS para implementar estas etapas sequencialmente. Nenhuma explicação adicional é necessária além de blocos de comentários integrados ao código.