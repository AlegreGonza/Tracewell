"""Los rangos de documentación no son equipos de la red local."""
import pytest

from backend.domain.analysis.analytics import _is_local
from backend.domain.analysis.hosts import classify
from backend.domain.rules.extra_detectors import _is_external
from backend.domain.rules.threat_detectors import _is_internal

DOCUMENTATION = ["192.0.2.1", "198.51.100.7", "203.0.113.254", "2001:db8::1", "2001:db8:ffff::1"]


@pytest.mark.parametrize("ip", DOCUMENTATION)
def test_classify_ip_de_documentacion_no_es_interna(ip):
    assert classify(ip) == "publica"


@pytest.mark.parametrize("ip", DOCUMENTATION)
def test_predicados_ip_de_documentacion_la_tratan_como_externa(ip):
    assert (_is_external(ip), _is_internal(ip), _is_local(ip)) == (True, False, False)


@pytest.mark.parametrize("ip", ["10.0.0.1", "172.16.0.1", "192.168.1.1", "fd00::1", "fe80::1%eth0"])
def test_classify_ip_privada_sigue_siendo_interna(ip):
    assert classify(ip) == "interna"
