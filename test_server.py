"""Prove automatiche per network-plus-mcp.

Si lanciano dal PC di Luigi, nella cartella del progetto:
    python -m unittest test_server -v

Ogni strumento ha almeno una prova che lo chiama per nome.
Gli strumenti che lanciano comandi di sistema (ping_host, dns_lookup,
check_arp_table, check_active_connections, trace_route, get_network_config)
e quello che apre connessioni (check_tcp_port) sono provati con risposte
simulate, così le prove girano ovunque senza rete e senza comandi veri.
"""
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from server import (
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
    return SimpleNamespace(stdout=testo)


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
        with patch("server.subprocess.run", return_value=_risposta_comando("Risposta da 8.8.8.8")):
            self.assertIn("8.8.8.8", ping_host("8.8.8.8", 2))

    def test_ping_host_target_non_valido(self):
        self.assertIn("Errore", ping_host("8.8.8.8; del /q C:"))

    def test_dns_lookup(self):
        with patch("server.subprocess.run", return_value=_risposta_comando("Address: 93.184.216.34")):
            self.assertIn("93.184.216.34", dns_lookup("esempio.it"))

    def test_check_arp_table(self):
        with patch("server.subprocess.run", return_value=_risposta_comando("192.168.1.1  aa-bb-cc-dd-ee-ff")):
            self.assertIn("192.168.1.1", check_arp_table())

    def test_check_active_connections(self):
        uscita = "TCP  0.0.0.0:80  LISTENING\nTCP  192.168.1.5:443  ESTABLISHED"
        with patch("server.subprocess.run", return_value=_risposta_comando(uscita)):
            self.assertIn("LISTENING", check_active_connections("LISTENING"))
            self.assertNotIn("ESTABLISHED", check_active_connections("LISTENING"))

    def test_trace_route(self):
        with patch("server.subprocess.run", return_value=_risposta_comando("1  192.168.1.1")):
            self.assertIn("192.168.1.1", trace_route("8.8.8.8", 5))

    def test_get_network_config(self):
        with patch("server.subprocess.run", return_value=_risposta_comando("Indirizzo IPv4: 192.168.1.5")):
            self.assertIn("192.168.1.5", get_network_config())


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
