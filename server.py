import subprocess
import socket
import ipaddress
import platform
import random
import re
import shutil
from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

# Etichette di sicurezza allineate al comportamento reale di ogni strumento.
# LETTURA_RETE = parla con la rete fuori dal PC senza lanciare comandi;
# LETTURA_LOCALE = lavora solo sul PC senza lanciare comandi;
# COMANDI_RETE / COMANDI_LOCALE = lanciano un comando di sistema in sola lettura
# (ping, nslookup, arp, netstat, tracert, ipconfig): non modificano nulla,
# ma eseguono un programma, quindi readOnlyHint resta False.
LETTURA_RETE = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True
)
LETTURA_LOCALE = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)
COMANDI_RETE = ToolAnnotations(
    readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=True
)
COMANDI_LOCALE = ToolAnnotations(
    readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False
)

# Inizializza il Server MCP completo a 10 Tool per CompTIA Network+
mcp = MCPServer("NetworkPlus-Troubleshooter")

# Database ufficiale delle principali porte e protocolli CompTIA Network+
PORTS_DB = [
    {"port": "20/21", "name": "FTP", "transport": "TCP", "secure": False, "desc": "File Transfer Protocol (20 dati, 21 controllo). Trasferimento file in chiaro."},
    {"port": "22", "name": "SSH / SFTP / SCP", "transport": "TCP", "secure": True, "desc": "Secure Shell. Accesso remoto cifrato e trasferimento file sicuro."},
    {"port": "23", "name": "Telnet", "transport": "TCP", "secure": False, "desc": "Terminale remoto non cifrato (in chiaro). Sostituito da SSH."},
    {"port": "25", "name": "SMTP", "transport": "TCP", "secure": False, "desc": "Simple Mail Transfer Protocol. Invio email tra server (587 con STARTTLS)."},
    {"port": "53", "name": "DNS", "transport": "UDP e TCP", "secure": False, "desc": "Domain Name System. UDP per query standard, TCP per zone transfer e risposte >512 byte."},
    {"port": "67/68", "name": "DHCP", "transport": "UDP", "secure": False, "desc": "Dynamic Host Configuration Protocol (67 server, 68 client). Assegnazione IP dinamica."},
    {"port": "69", "name": "TFTP", "transport": "UDP", "secure": False, "desc": "Trivial FTP. Trasferimento file leggero senza autenticazione (es. boot PXE, firmware)."},
    {"port": "80", "name": "HTTP", "transport": "TCP", "secure": False, "desc": "Hypertext Transfer Protocol. Navigazione web non cifrata."},
    {"port": "110", "name": "POP3", "transport": "TCP", "secure": False, "desc": "Post Office Protocol v3. Scaricamento email sul client (995 con SSL/TLS)."},
    {"port": "123", "name": "NTP", "transport": "UDP", "secure": False, "desc": "Network Time Protocol. Sincronizzazione dell'orologio di rete."},
    {"port": "143", "name": "IMAP", "transport": "TCP", "secure": False, "desc": "Internet Message Access Protocol. Gestione email su server (993 con SSL/TLS)."},
    {"port": "161/162", "name": "SNMP", "transport": "UDP", "secure": False, "desc": "Simple Network Management Protocol (161 polling, 162 trap). Monitoraggio rete."},
    {"port": "389", "name": "LDAP", "transport": "TCP e UDP", "secure": False, "desc": "Lightweight Directory Access Protocol. Interrogazione directory (es. Active Directory)."},
    {"port": "443", "name": "HTTPS", "transport": "TCP (e UDP/QUIC)", "secure": True, "desc": "HTTP Secure (TLS/SSL). Navigazione web cifrata."},
    {"port": "445", "name": "SMB / CIFS", "transport": "TCP", "secure": False, "desc": "Server Message Block. Condivisione file e stampanti su reti Windows."},
    {"port": "514", "name": "Syslog", "transport": "UDP", "secure": False, "desc": "Invio centralizzato dei log di sistema dai dispositivi di rete."},
    {"port": "636", "name": "LDAPS", "transport": "TCP", "secure": True, "desc": "LDAP Secure. Versione cifrata di LDAP su SSL/TLS."},
    {"port": "3389", "name": "RDP", "transport": "TCP e UDP", "secure": True, "desc": "Remote Desktop Protocol. Controllo desktop remoto grafico di Windows."},
]

def is_valid_target(target: str) -> bool:
    """Controlla che il target sia un IP o dominio valido (previene command injection)."""
    return bool(re.match(r"^[a-zA-Z0-9.-]+$", target))


def _system_name(system: str | None = None) -> str:
    return (system or platform.system() or "").lower()


def _is_windows(system: str | None = None) -> bool:
    return _system_name(system).startswith("win")


def _is_macos(system: str | None = None) -> bool:
    return _system_name(system) == "darwin"


def _run_command(commands: list[list[str]], purpose: str, timeout: int = 20) -> str:
    """Esegue il primo comando disponibile e restituisce sempre testo leggibile.

    I comandi sono solo di lettura/diagnostica. Se lo strumento di sistema manca
    (per esempio in una sandbox Linux minima), l'utente riceve un messaggio
    chiaro in italiano invece di un'eccezione.
    """
    encoding = "cp850" if _is_windows() else "utf-8"
    tried = []
    for command in commands:
        program = command[0]
        tried.append(program)
        if shutil.which(program) is None:
            continue
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding=encoding,
                errors="replace",
                timeout=timeout,
            )
        except FileNotFoundError:
            continue
        except subprocess.TimeoutExpired:
            return (
                f"Il comando {program} ha superato il tempo massimo di {timeout} secondi "
                f"durante: {purpose}. Riprova con una destinazione più vicina o con meno tentativi."
            )
        output = "\n".join(part.strip() for part in (result.stdout, result.stderr) if part and part.strip())
        if output:
            return output
        return f"Il comando {program} è terminato senza output (codice {result.returncode}) durante: {purpose}."

    names = ", ".join(dict.fromkeys(tried))
    return (
        f"Comando non disponibile su questo sistema: non ho trovato {names}. "
        f"Serve per: {purpose}. Installa lo strumento di rete del sistema operativo "
        "oppure esegui il server su un sistema dove è presente."
    )


def _ping_commands(target: str, count: int, system: str | None = None) -> list[list[str]]:
    if _is_windows(system):
        return [["ping", "-n", str(count), target]]
    return [["ping", "-c", str(count), target]]


def _dns_commands(domain: str, system: str | None = None) -> list[list[str]]:
    return [["nslookup", domain], ["dig", "+short", domain], ["host", domain]]


def _arp_commands(system: str | None = None) -> list[list[str]]:
    if _is_windows(system) or _is_macos(system):
        return [["arp", "-a"]]
    return [["arp", "-a"], ["ip", "neigh", "show"]]


def _connections_commands(system: str | None = None) -> list[list[str]]:
    if _is_windows(system):
        return [["netstat", "-ano"]]
    if _is_macos(system):
        return [["netstat", "-an", "-p", "tcp"]]
    return [["ss", "-tanp"], ["netstat", "-ano"], ["netstat", "-tulpn"]]


def _trace_commands(target: str, max_hops: int, system: str | None = None) -> list[list[str]]:
    if _is_windows(system):
        return [["tracert", "-d", "-h", str(max_hops), "-w", "1000", target]]
    return [["traceroute", "-n", "-m", str(max_hops), "-w", "1", target], ["tracepath", target]]


def _network_config_commands(system: str | None = None) -> list[list[str]]:
    if _is_windows(system):
        return [["ipconfig", "/all"]]
    if _is_macos(system):
        return [["ifconfig", "-a"]]
    return [["ip", "addr", "show"], ["ifconfig", "-a"]]


def _state_matches(line: str, filtro: str) -> bool:
    upper = line.upper()
    if filtro == "LISTENING":
        return "LISTENING" in upper or " LISTEN " in f" {upper} " or upper.rstrip().endswith("LISTEN")
    if filtro == "ESTABLISHED":
        return "ESTABLISHED" in upper or "ESTAB" in upper
    return filtro in upper

@mcp.tool(annotations=COMANDI_RETE)
def ping_host(target: str, count: int = 4) -> str:
    """[1/10 - Livello 3 OSI ICMP] Verifica connettività, latenza e perdita pacchetti verso un host."""
    if not is_valid_target(target):
        return "Errore: formato target non valido."
    safe_count = max(1, min(count, 10))
    return _run_command(_ping_commands(target, safe_count), "verifica di raggiungibilità ICMP (ping)", timeout=30)

@mcp.tool(annotations=COMANDI_RETE)
def dns_lookup(domain: str) -> str:
    """[2/10 - Livello 7 OSI DNS] Risolve un nome di dominio in IP tramite nslookup."""
    if not is_valid_target(domain):
        return "Errore: nome di dominio non valido."
    return _run_command(_dns_commands(domain), "risoluzione DNS del nome di dominio", timeout=20)

@mcp.tool(annotations=COMANDI_LOCALE)
def check_arp_table() -> str:
    """[3/10 - Livello 2/3 OSI ARP] Legge la cache ARP/neighbor locale con associazioni IP-MAC."""
    return _run_command(_arp_commands(), "lettura della cache ARP/neighbor locale", timeout=20)

@mcp.tool(annotations=LETTURA_RETE)
def check_tcp_port(host: str, port: int) -> str:
    """[4/10 - Livello 4 OSI TCP] Verifica se una porta TCP specifica su un host è aperta (SYN-ACK)."""
    if not is_valid_target(host):
        return "Errore: host non valido."
    if not (1 <= port <= 65535):
        return "Errore: la porta deve essere compresa tra 1 e 65535."

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(3.0)
        status = sock.connect_ex((host, port))
        if status == 0:
            return f"APERTA: La porta TCP {port} su {host} accetta connessioni (SYN-ACK ricevuto)."
        else:
            return f"CHIUSA o FILTRATA: La porta TCP {port} su {host} non risponde o è bloccata."

@mcp.tool(annotations=LETTURA_LOCALE)
def subnet_calculator(cidr_ip: str) -> str:
    """[5/10 - Livello 3 OSI Subnetting] Calcola Network ID, Broadcast, Subnet Mask, Wildcard e Host utilizzabili."""
    try:
        network = ipaddress.ip_network(cidr_ip.strip(), strict=False)
        hosts = list(network.hosts())
        first_host = str(hosts[0]) if hosts else "N/A (/31 o /32)"
        last_host = str(hosts[-1]) if hosts else "N/A (/31 o /32)"
        return (
            f"--- Risultati Subnetting per {cidr_ip} ---\n"
            f"Network ID: {network.network_address}\n"
            f"Broadcast Address: {network.broadcast_address}\n"
            f"Subnet Mask: {network.netmask} (/{network.prefixlen})\n"
            f"Wildcard Mask: {network.hostmask}\n"
            f"Primo Host Utilizzabile: {first_host}\n"
            f"Ultimo Host Utilizzabile: {last_host}\n"
            f"Totale Host Utilizzabili: {len(hosts)}\n"
            f"Rete Privata (RFC 1918): {'Sì' if network.is_private else 'No (Pubblica)'}"
        )
    except ValueError as e:
        return f"Errore nel formato IP/CIDR (es. 192.168.1.0/24): {e}"

@mcp.tool(annotations=COMANDI_LOCALE)
def check_active_connections(state_filter: str = "ALL") -> str:
    """[6/10 - Livello 4/5 OSI Netstat] Mostra connessioni attive e porte in ascolto (ALL, LISTENING, ESTABLISHED)."""
    output = _run_command(_connections_commands(), "lettura delle connessioni di rete attive", timeout=20)
    if output.startswith("Comando non disponibile") or output.startswith("Il comando "):
        return output
    lines = output.splitlines()
    filtro = state_filter.upper().strip()
    if filtro in ("LISTENING", "ESTABLISHED"):
        filtered = [l for l in lines if _state_matches(l, filtro)]
        return "\n".join(filtered[:40]) if filtered else f"Nessuna connessione in stato {filtro}."
    return "\n".join(lines[:45])

@mcp.tool(annotations=COMANDI_RETE)
def trace_route(target: str, max_hops: int = 15) -> str:
    """[7/10 - Livello 3 OSI Routing] Traccia tutti i router (hop) attraversati fino a una destinazione."""
    if not is_valid_target(target):
        return "Errore: destinazione non valida."
    safe_hops = max(1, min(max_hops, 30))
    return _run_command(_trace_commands(target, safe_hops), "tracciamento del percorso verso la destinazione", timeout=60)

@mcp.tool(annotations=COMANDI_LOCALE)
def get_network_config() -> str:
    """[8/10 - Configurazione IP/DHCP/DNS] Mostra la configurazione delle interfacce di rete del sistema."""
    return _run_command(_network_config_commands(), "lettura della configurazione delle interfacce di rete", timeout=20)

@mcp.tool(annotations=LETTURA_LOCALE)
def lookup_port_or_protocol(query: str) -> str:
    """
    [9/10 - Dizionario Porte TCP/UDP Network+] Cerca una porta (es. '53', '443', '3389') o un protocollo
    (es. 'DNS', 'DHCP', 'SSH', 'SNMP') e restituisce porta, protocollo di trasporto (TCP/UDP), sicurezza e funzione.
    """
    q = query.strip().lower()
    if q == "all":
        matches = PORTS_DB
    else:
        matches = [
            item for item in PORTS_DB
            if q in item["port"].lower() or q in item["name"].lower() or q in item["desc"].lower()
        ]
    if not matches:
        return f"Nessun protocollo trovato per '{query}'. Prova con 'all' per vedere l'intero elenco."

    output = []
    for m in matches:
        sicurezza = "Cifrato / Sicuro" if m["secure"] else "Non cifrato (in chiaro)"
        output.append(
            f"• {m['name']} — Porta: {m['port']} | Trasporto: {m['transport']} | Sicurezza: {sicurezza}\n"
            f"  Descrizione: {m['desc']}"
        )
    return "\n\n".join(output)

@mcp.tool(annotations=LETTURA_LOCALE)
def quiz_network_ports() -> str:
    """
    [10/10 - Allenatore Esame Network+] Estrae un protocollo o una porta casuale dal database Network+
    per generare una domanda di verifica su numero di porta, protocollo TCP/UDP e utilizzo.
    """
    item = random.choice(PORTS_DB)
    return (
        f"DATI ESTRATTI PER IL QUIZ (usa questi dati per porre una domanda all'utente senza svelare subito la risposta):\n"
        f"Protocollo: {item['name']} | Porta: {item['port']} | Trasporto: {item['transport']} | "
        f"Sicuro: {'Sì' if item['secure'] else 'No'} | Funzione: {item['desc']}"
    )

def main() -> None:
    """Entrypoint console: avvia il server MCP su stdio."""
    mcp.run()


if __name__ == "__main__":
    main()
