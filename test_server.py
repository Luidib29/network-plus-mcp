"""Prove automatiche per network-plus-mcp.

Si lanciano dal PC di Luigi, nella cartella del progetto:
    python -m unittest test_server -v

Provano le parti che non hanno bisogno della rete:
calcolatore subnet, dizionario porte, controllo nomi validi, quiz.
"""
import unittest

from server import (
    is_valid_target,
    lookup_port_or_protocol,
    quiz_network_ports,
    subnet_calculator,
)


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


if __name__ == "__main__":
    unittest.main()
