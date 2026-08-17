#!/usr/bin/env python3
###############################
# Script Checagem Automatizada SNMP
# Autor: Luiz Ferreira
#
# O QUE FAZ O SCRIPT
# Testa conectividade com a internet, coleta uma lista de IPs, executa PING
# em cada host (informativo) e testa acesso SNMP (snmpwalk) em TODOS os hosts,
# independente do resultado do PING — SNMP usa UDP e pode responder mesmo com
# ICMP bloqueado por firewall. Para os hosts que falharem no SNMP, executa um
# scan NMAP (-sU -Pn) na porta UDP informada para ajudar a diagnosticar se é
# problema de community/porta ou de firewall.
#
# PERMISSÃO DE EXECUÇÃO (dar uma vez só, depois de copiar o arquivo)
# chmod +x check_snmp.py
#
# COMO EXECUTAR
# ./check_snmp.py              (se já estiver logado como root)
# sudo ./check_snmp.py         (se estiver com usuário comum)
# Alternativa sem dar chmod:
# python3 check_snmp.py        (como root)
# sudo python3 check_snmp.py   (usuário comum)
#
# REQUISITOS
# - Precisa ser root ou usuário com privilégio sudo, necessário para o scan UDP do nmap funcionar corretamente
# - Pacotes: snmp (snmpwalk) e nmap instalados
#   sudo apt install snmp nmap
###############################

import subprocess
import sys
import shlex
import ipaddress


def ip_valido(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def porta_valida(p):
    try:
        n = int(p)
        return 1 <= n <= 65535
    except ValueError:
        return False


def checar_binario(nome):
    """Confere se o binário existe no PATH antes de tentar usá-lo."""
    from shutil import which
    return which(nome) is not None


def testar_internet():
    print("\nTestando conectividade com a internet......")
    ips_teste = ["8.8.8.8", "8.8.4.4"]

    for ip in ips_teste:
        try:
            teste = subprocess.run(
                ["ping", "-c", "1", "-W", "2", ip],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            if teste.returncode == 0:
                print("Conexão com a internet confirmada (ping OK para DNS Google).")
                return True
        except subprocess.TimeoutExpired:
            continue
        except FileNotFoundError:
            print("Comando 'ping' não encontrado no sistema. Instale iputils-ping.")
            sys.exit(1)

    print("Sem conexão com a internet, verifique suas configurações de rede e tente novamente!")
    return False


def coletar_ips():
    ips = []
    cont = 0
    tentativas = 0

    print("\n\nAgora informe os IPS dos hosts que iremos checar")

    while True:
        try:
            tmpIp = input(
                f"Digite o {cont + 1}º IP: (Para seguir tecle Enter sem digitar nenhum IP)\n"
            ).strip()
        except (EOFError, KeyboardInterrupt):
            print("\nEntrada interrompida pelo usuário.")
            sys.exit(1)

        if tmpIp == "":
            break

        if not ip_valido(tmpIp):
            print("Formato inválido, verifique e tente novamente!\n")
            tentativas += 1
            if tentativas == 3:
                print("Muitas tentativas inválidas.")
                break
            continue

        if tmpIp in ips:
            print(f"IP {tmpIp} já informado, ignorando duplicata.\n")
            continue

        tentativas = 0
        ips.append(tmpIp)
        cont += 1

    if cont == 0:
        print("Você não informou nenhum IP válido, encerrando programa! Até mais!")
        sys.exit()

    print(f"\nOk, você informou {cont} IP(S), segue lista para verificação:")
    for ip in ips:
        print(ip)

    input("\nPressione ENTER para continuar para a próxima etapa...")
    return ips


def testar_ping(ips):
    resultados = []
    for ip in ips:
        print(f"Testando PING para o IP {ip} ...", end=" ", flush=True)
        try:
            tmp = subprocess.run(
                ["ping", "-c", "1", "-W", "2", ip],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            resultados.append(tmp.returncode)
        except (subprocess.TimeoutExpired, FileNotFoundError):
            resultados.append(1)
        print()
    return resultados


def coletar_community_porta(ips):
    community, porta = [], []

    for ip in ips:
        while True:
            comm = input(f"Digite a community para o Host {ip}: ").strip()
            if comm == "":
                print("Community não pode ser vazia.")
                continue
            community.append(shlex.quote(comm))
            break

    for ip in ips:
        while True:
            p = input(
                f"Digite a porta snmp para o Host {ip}: (ENTER para porta padrão 161)"
            ).strip()
            if p == "":
                porta.append("161")
                break
            if porta_valida(p):
                porta.append(p)
                break
            print("Porta inválida, informe um número entre 1 e 65535.")

    return community, porta


def testar_snmp(ips, community, porta):
    resultados = []
    snmp_disponivel = checar_binario("snmpwalk")

    if not snmp_disponivel:
        print("Aviso: 'snmpwalk' não encontrado (pacote snmp). Testes SNMP serão pulados.")

    for i, ip in enumerate(ips):
        if not snmp_disponivel:
            resultados.append(None)
            continue

        print(f"Iniciando SNMPWALK no Host {ip}")
        comando = ["snmpwalk", "-v2c", "-c", community[i], f"{ip}:{porta[i]}", "sysName"]
        try:
            teste = subprocess.run(
                comando, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10
            )
            resultados.append(teste.returncode)
        except subprocess.TimeoutExpired:
            resultados.append(1)

    return resultados


def testar_nmap(ips, snmp_status, porta):
    """
    Roda NMAP nos hosts com falha no SNMP, para checar se a porta UDP
    configurada está aberta/filtrada. Usa -Pn para não depender de ICMP
    (host pode ter ping bloqueado e ainda assim responder na porta UDP).
    Scan UDP (-sU) exige privilégios de root/sudo para funcionar corretamente.
    """
    resultados = {}
    nmap_disponivel = checar_binario("nmap")

    if not nmap_disponivel:
        print("Aviso: 'nmap' não encontrado. Instale o pacote nmap para essa etapa.")
        return resultados

    alvos = [i for i, ip in enumerate(ips) if snmp_status[i] not in (0, None)]

    if not alvos:
        return resultados

    print("\nExecutando NMAP nos hosts com falha SNMP (porta UDP)...")
    for i in alvos:
        ip = ips[i]
        p = porta[i]
        print(f"Escaneando {ip}:{p}/udp ...", end=" ", flush=True)
        comando = ["nmap", "-sU", "-Pn", "-p", p, ip]
        try:
            saida = subprocess.run(
                comando, capture_output=True, text=True, timeout=30
            )
            texto = saida.stdout.lower()
            if "open|filtered" in texto:
                status = "aberta|filtrada"
            elif "open" in texto:
                status = "porta aberta"
            elif "filtered" in texto:
                status = "porta filtrada (possível firewall)"
            elif "closed" in texto:
                status = "porta fechada"
            else:
                status = "resultado indefinido"
            resultados[i] = status
            print(status)
        except subprocess.TimeoutExpired:
            resultados[i] = "timeout no scan"
            print("timeout")
        except PermissionError:
            resultados[i] = "sem permissão (rode com sudo)"
            print("sem permissão")

    return resultados


def imprimir_resultados(ips, ping, community, porta, snmp_status, nmap_status):
    print("\n" + "=" * 60)
    print("              RESULTADOS DA VERIFICAÇÃO")
    print("=" * 60)

    for i, ip in enumerate(ips):
        comm_limpa = community[i].replace("'", "")
        print(f"\nHost: {ip} - community: {comm_limpa} - porta snmp: {porta[i]}")

        print("PING OK" if ping[i] == 0 else "SEM PING PARA O HOST VERIFIQUE CONECTIVIDADE")

        if snmp_status[i] == 0:
            print("SNMP OK")
            if ping[i] != 0:
                print("Obs: PING falhou mas SNMP respondeu — provável bloqueio de ICMP no firewall")
        elif snmp_status[i] is None:
            print("SNMP NÃO EXECUTADO (SNMPWALK AUSENTE NO SISTEMA)")
        else:
            print("Timeout SNMP (VERIFIQUE COMMUNITY OU PORTA)")
            if i in nmap_status:
                print(f"NMAP: {nmap_status[i]}")

    total = len(ips)
    snmp_ok = sum(1 for s in snmp_status if s == 0)
    snmp_falhou = sum(1 for s in snmp_status if s not in (0, None))
    sem_ping = sum(1 for p in ping if p != 0)

    print("\n" + "=" * 60)
    print(f"Resumo: Total: {total} | SNMP OK: {snmp_ok} | SNMP falhou: {snmp_falhou} | Sem ping: {sem_ping}")
    print("=" * 60)
    print("Fim do script.")


def iniciar_script():
    print("\nOlá, vamos iniciar a checagem SNMP")

    if not testar_internet():
        sys.exit()

    ips = coletar_ips()
    ping = testar_ping(ips)
    community, porta = coletar_community_porta(ips)

    input("\nOk, irei realizar o teste SNMP em todos os hosts (Pressione ENTER para seguir)")
    snmp_status = testar_snmp(ips, community, porta)

    nmap_status = testar_nmap(ips, snmp_status, porta)

    input("\n\nTodos os testes foram realizados (PRESSIONE ENTER PARA OS RESULTADOS)")
    imprimir_resultados(ips, ping, community, porta, snmp_status, nmap_status)


if __name__ == "__main__":
    try:
        iniciar_script()
    except KeyboardInterrupt:
        print("\n\nScript interrompido pelo usuário.")
        sys.exit(1)
