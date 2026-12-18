"""Prove automatiche per network-plus-mcp.

Si lanciano dal PC di Luigi, nella cartella del progetto:
    python -m unittest test_server -v

Ogni strumento ha almeno una prova che lo chiama per nome.
Gli strumenti che lanciano comandi di sistema (ping_host, dns_lookup,
check_arp_table, check_active_connections, trace_route, get_network_config)
e quello che apre connessioni (check_tcp_port) sono provati con risposte
simulate, così le prove girano ovunque senza rete e senza comandi veri.
"""
import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from server import (
    _arp_commands,
    _connections_commands,
    _network_config_commands,
    _ping_commands,
    _trace_commands,
    check_active_connections,
    check_arp_table,
    check_tcp_port,
    dns_lookup,
    get_network_config,
    is_valid_target,
    lookup_port_or_protocol,
    ping_host,
    quiz_network_ports,
    subnet_calculator,
    trace_route,
)


def _risposta_comando(testo):
    return SimpleNamespace(stdout=testo, stderr="", returncode=0)


def _comando_presente(*args, **kwargs):
    return "/usr/bin/comando"


class TestSubnet(unittest.TestCase):
    def test_rete_24(self):
        risultato = subnet_calculator("192.168.1.0/24")
        self.assertIn("192.168.1.0", risultato)      # Network ID
        self.assertIn("192.168.1.255", risultato)    # Broadcast
        self.assertIn("254", risultato)              # host utilizzabili

    def test_formato_sbagliato(self):
        risultato = subnet_calculator("non-un-ip")
        self.assertIn("Errore", risultato)


class TestDizionarioPorte(unittest.TestCase):
    def test_dns(self):
        risultato = lookup_port_or_protocol("53")
        self.assertIn("DNS", risultato)

    def test_https(self):
        risultato = lookup_port_or_protocol("443")
        self.assertIn("HTTPS", risultato)

    def test_non_trovato(self):
        risultato = lookup_port_or_protocol("protocollo-inesistente-xyz")
        self.assertIn("Nessun protocollo trovato", risultato)


class TestNomiValidi(unittest.TestCase):
    def test_dominio_valido(self):
        self.assertTrue(is_valid_target("esempio.it"))

    def test_iniezione_bloccata(self):
        self.assertFalse(is_valid_target("8.8.8.8; del /q C:"))


class TestQuiz(unittest.TestCase):
    def test_quiz_risponde(self):
        risultato = quiz_network_ports()
        self.assertIsInstance(risultato, str)
        self.assertGreater(len(risultato), 0)


class TestComandiSimulati(unittest.TestCase):
    """Prove per gli strumenti che lanciano comandi, con risposte simulate."""

    def test_ping_host(self):
        with patch("server.shutil.which", side_effect=_comando_presente), patch(
            "server.subprocess.run", return_value=_risposta_comando("Risposta da 8.8.8.8")
        ):
            self.assertIn("8.8.8.8", ping_host("8.8.8.8", 2))

    def test_ping_host_target_non_valido(self):
        self.assertIn("Errore", ping_host("8.8.8.8; del /q C:"))

    def test_dns_lookup(self):
        with patch("server.shutil.which", side_effect=_comando_presente), patch(
            "server.subprocess.run", return_value=_risposta_comando("Address: 93.184.216.34")
        ):
            self.assertIn("93.184.216.34", dns_lookup("esempio.it"))

    def test_check_arp_table(self):
        with patch("server.shutil.which", side_effect=_comando_presente), patch(
            "server.subprocess.run", return_value=_risposta_comando("192.168.1.1  aa-bb-cc-dd-ee-ff")
        ):
            self.assertIn("192.168.1.1", check_arp_table())

    def test_check_active_connections(self):
        uscita = "TCP  0.0.0.0:80  LISTENING\nTCP  192.168.1.5:443  ESTABLISHED"
        with patch("server.shutil.which", side_effect=_comando_presente), patch(
            "server.subprocess.run", return_value=_risposta_comando(uscita)
        ):
            self.assertIn("LISTENING", check_active_connections("LISTENING"))
            self.assertNotIn("ESTABLISHED", check_active_connections("LISTENING"))

    def test_trace_route(self):
        with patch("server.shutil.which", side_effect=_comando_presente), patch(
            "server.subprocess.run", return_value=_risposta_comando("1  192.168.1.1")
        ):
            self.assertIn("192.168.1.1", trace_route("8.8.8.8", 5))

    def test_get_network_config(self):
        with patch("server.shutil.which", side_effect=_comando_presente), patch(
            "server.subprocess.run", return_value=_risposta_comando("Indirizzo IPv4: 192.168.1.5")
        ):
            self.assertIn("192.168.1.5", get_network_config())


class TestSceltaComandiPerSistema(unittest.TestCase):
    def test_ping_windows_usa_n_linux_usa_c(self):
        self.assertEqual(_ping_commands("8.8.8.8", 2, "Windows"), [["ping", "-n", "2", "8.8.8.8"]])
        self.assertEqual(_ping_commands("8.8.8.8", 2, "Linux"), [["ping", "-c", "2", "8.8.8.8"]])

    def test_trace_windows_tracert_linux_traceroute(self):
        self.assertEqual(_trace_commands("8.8.8.8", 5, "Windows")[0][0], "tracert")
        self.assertEqual(_trace_commands("8.8.8.8", 5, "Linux")[0][0], "traceroute")

    def test_configurazione_rete_per_sistema(self):
        self.assertEqual(_network_config_commands("Windows"), [["ipconfig", "/all"]])
        self.assertEqual(_network_config_commands("Linux")[0], ["ip", "addr", "show"])
        self.assertEqual(_network_config_commands("Darwin"), [["ifconfig", "-a"]])

    def test_connessioni_e_arp_per_sistema(self):
        self.assertEqual(_connections_commands("Windows"), [["netstat", "-ano"]])
        self.assertEqual(_connections_commands("Linux")[0], ["ss", "-tanp"])
        self.assertIn(["ip", "neigh", "show"], _arp_commands("Linux"))


class TestComandiMancantiETimeout(unittest.TestCase):
    def test_comando_mancante_messaggio_leggibile(self):
        with patch("server.shutil.which", return_value=None):
            risultato = ping_host("8.8.8.8", 2)
        self.assertIn("Comando non disponibile su questo sistema", risultato)
        self.assertIn("ping", risultato)

    def test_timeout_messaggio_leggibile(self):
        with patch("server.shutil.which", side_effect=_comando_presente), patch(
            "server.subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="ping", timeout=30)
        ):
            risultato = ping_host("8.8.8.8", 2)
        self.assertIn("tempo massimo", risultato)

    def test_connessioni_linux_stati_ss(self):
        uscita = "tcp LISTEN 0 4096 0.0.0.0:80 0.0.0.0:*\ntcp ESTAB 0 0 192.168.1.5:443 93.184.216.34:443"
        with patch("server.platform.system", return_value="Linux"), patch(
            "server.shutil.which", side_effect=_comando_presente
        ), patch("server.subprocess.run", return_value=_risposta_comando(uscita)):
            risultato = check_active_connections("LISTENING")
        self.assertIn("LISTEN", risultato)
        self.assertNotIn("ESTAB", risultato)


class TestPortaTcp(unittest.TestCase):
    def test_porta_aperta(self):
        socket_simulato = MagicMock()
        socket_simulato.__enter__.return_value.connect_ex.return_value = 0
        with patch("server.socket.socket", return_value=socket_simulato):
            self.assertIn("APERTA", check_tcp_port("esempio.it", 443))

    def test_porta_non_valida(self):
        self.assertIn("Errore", check_tcp_port("esempio.it", 70000))


if __name__ == "__main__":
    unittest.main()
