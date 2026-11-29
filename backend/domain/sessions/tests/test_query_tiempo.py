"""Filtro por tiempo de filter_sessions: solapamiento con [since, until)."""
import pytest

from backend.domain.sessions.grouper import Session
from backend.domain.sessions.query import InvalidFilter, filter_sessions


def sesion(first, last, protocol="TCP"):
    return Session(protocol, "10.0.0.1", 40000, "10.0.0.2", 80, first_ts=first, last_ts=last)


@pytest.mark.parametrize("first,last,entra", [
    (0.0, 9.9, False),    # termina antes
    (0.0, 10.0, True),    # termina justo en since (inclusivo)
    (12.0, 13.0, True),   # adentro
    (0.0, 100.0, True),   # cubre todo el tramo
    (19.9, 30.0, True),   # empieza antes de until
    (20.0, 30.0, False),  # empieza justo en until (exclusivo)
    (10.0, 10.0, True),   # un solo paquete en el borde inferior
    (20.0, 20.0, False),  # un solo paquete en el borde superior
])
def test_filtro_tiempo_tramo_de_10_a_20_incluye_por_solapamiento(first, last, entra):
    s = sesion(first, last)

    found = filter_sessions([s], since=10.0, until=20.0)

    assert (found == [s]) is entra


def test_filtro_tiempo_con_un_solo_borde_deja_el_otro_lado_abierto():
    vieja, nueva = sesion(0.0, 5.0), sesion(50.0, 60.0)

    solo_since = filter_sessions([vieja, nueva], since=6)
    solo_until = filter_sessions([vieja, nueva], until=50)

    assert (solo_since, solo_until) == ([nueva], [vieja])


def test_filtro_tiempo_se_combina_con_protocolo():
    tcp, udp = sesion(10.0, 11.0), sesion(10.0, 11.0, "UDP")

    found = filter_sessions([tcp, udp], protocol="udp", since=10, until=12)

    assert found == [udp]


@pytest.mark.parametrize("since,until", [
    (float("nan"), None), (None, float("inf")), (float("-inf"), None), (10.0, 10.0), (11.0, 10.0),
    ("10", None), (None, True),
])
def test_filtro_tiempo_invalido_falla_fuerte(since, until):
    with pytest.raises(InvalidFilter):
        filter_sessions([], since=since, until=until)
