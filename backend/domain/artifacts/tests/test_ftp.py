"""FTP: asociación control/datos y hash fiel."""
import hashlib

import pytest

from backend.domain.artifacts.extract import extract_artifacts
from backend.domain.artifacts.tests.helpers import (
    C, DATA_PORT, FIN, S, SYN, Conn, comma, ftp_download, only, pasv, say)

BODY = b"MZ" + bytes(range(256)) * 12


def test_ftp_descarga_pasiva_completa_da_sha256():
    a = only(ftp_download(BODY, size=len(BODY)))
    assert (a.protocol, a.direction, a.name, a.safe_name) == ("FTP", "descarga", "tool.exe", "tool.exe")
    assert (a.size, a.expected_size, a.complete, a.issues) == (len(BODY), len(BODY), True, ())
    assert a.sha256 == hashlib.sha256(BODY).hexdigest() and a.content == BODY
    assert a.risky and (a.client_ip, a.server_ip, a.server_port) == (C, S, DATA_PORT)


def _transfer(mode, command, sender):
    """Sesión con la negociación `mode` (PORT, EPRT o EPSV) y una transferencia."""
    ctl = Conn(40000, 21)
    pk = ctl.syn() + say(ctl, "c", "TYPE I")
    if mode == "EPSV":
        pk += say(ctl, "c", "EPSV") + say(ctl, "s", f"229 Extended (|||{DATA_PORT}|)")
        data, server_side = Conn(41000, DATA_PORT), "s"
    else:
        line = f"PORT {comma(C, 40001)}" if mode == "PORT" else f"EPRT |1|{C}|40001|"
        pk += say(ctl, "c", line) + say(ctl, "s", "200 ok")
        data, server_side = Conn(20, 40001, client=S, server=C), "c"  # activo: conecta el servidor
    other = "c" if server_side == "s" else "s"
    who = server_side if sender == "server" else other
    pk += say(ctl, "c", command) + data.syn() + [data.send(who, BODY), data.fin(who)]
    return pk + say(ctl, "s", "150 ok", "226 ok")


@pytest.mark.parametrize("mode", ["PORT", "EPRT", "EPSV"])
@pytest.mark.parametrize("command, sender, direction", [
    ("RETR a.bin", "server", "descarga"), ("STOR a.bin", "client", "subida")])
def test_ftp_cada_modo_asocia_el_canal_de_datos(mode, command, sender, direction):
    a = only(_transfer(mode, command, sender))
    assert (a.direction, a.complete, a.sha256) == (direction, True, hashlib.sha256(BODY).hexdigest())
    assert (a.client_ip, a.server_ip) == (C, S)


def test_ftp_listado_no_es_un_artefacto():
    assert extract_artifacts(_transfer("EPSV", "LIST", "server")).artifacts == []


def test_ftp_segmentos_desordenados_y_repetidos_dan_el_mismo_hash():
    pk = ftp_download(BODY)
    first = next(i for i, p in enumerate(pk) if BODY[:1000] in p.data)
    pk[first], pk[first + 1] = pk[first + 1], pk[first]
    pk.insert(first + 2, pk[first])
    assert only(pk).sha256 == hashlib.sha256(BODY).hexdigest()


def _incomplete(packets, issue):
    a = only(packets)
    assert not a.complete and a.sha256 is None and a.content is None
    assert issue in a.issues, a.issues
    return a


def test_ftp_segmento_perdido_marca_huecos():
    body = b"a" * 1000 + b"b" * 1000 + b"c" * 1000
    packets = [p for p in ftp_download(body) if b"b" * 1000 not in p.data]
    assert _incomplete(packets, "huecos").size == 2000


def test_ftp_sin_fin_no_afirma_que_termino():
    _incomplete([p for p in ftp_download(BODY) if p.data[47] != FIN], "sin_fin")


def test_ftp_segmento_recortado_por_snaplen_con_fin_no_da_hash():
    ctl, data = Conn(40000, 21), Conn(41000, DATA_PORT)
    pk = ctl.syn() + say(ctl, "c", "TYPE I") + pasv(ctl) + data.syn() + say(ctl, "c", "RETR a")
    pk += [data.raw("s", data.seq["s"], BODY, FIN, cut=100)] + say(ctl, "s", "226 ok")
    _incomplete(pk, "huecos")


def test_ftp_sin_syn_de_datos_no_sabe_donde_empieza():
    port = DATA_PORT.to_bytes(2, "big")
    packets = [p for p in ftp_download(BODY) if not (p.data[47] & SYN and port in p.data[34:38])]
    _incomplete(packets, "sin_syn")


def test_ftp_retransmision_con_otro_contenido_es_inconsistencia():
    ctl, data = Conn(40000, 21), Conn(41000, DATA_PORT)
    pk = ctl.syn() + say(ctl, "c", "TYPE I") + pasv(ctl) + data.syn() + say(ctl, "c", "RETR a")
    start = data.seq["s"]
    pk += [data.send("s", b"A" * 100), data.raw("s", start, b"B" * 100), data.fin("s")]
    _incomplete(pk + say(ctl, "s", "226 ok"), "solape_distinto")


@pytest.mark.parametrize("kw, issue", [
    ({"binary": False}, "modo_no_binario"),
    ({"reply": "426 Aborted"}, "error_ftp"),
    ({"reply": "200 otra cosa"}, "sin_confirmacion"),
    ({"size": len(BODY) + 1}, "tamano_inconsistente"),
])
def test_ftp_senales_del_control_invalidan_el_hash(kw, issue):
    _incomplete(ftp_download(BODY, **kw), issue)


@pytest.mark.parametrize("commands, who, issue", [
    (("REST 500", "RETR a"), "s", "reanudada"), (("APPE a",), "c", "anexado")])
def test_ftp_transferencia_parcial_por_diseno_no_da_hash(commands, who, issue):
    ctl, data = Conn(40000, 21), Conn(41000, DATA_PORT)
    pk = ctl.syn() + say(ctl, "c", "TYPE I") + pasv(ctl) + data.syn() + say(ctl, "c", *commands)
    _incomplete(pk + [data.send(who, BODY), data.fin(who)] + say(ctl, "s", "226 ok"), issue)


def test_ftp_hueco_en_el_control_invalida_la_transferencia():
    pk = ftp_download(BODY)
    del pk[next(i for i, p in enumerate(pk) if b"150 Opening" in p.data)]
    _incomplete(pk, "hueco_en_control")


def test_ftp_archivo_inexistente_no_crea_artefacto():
    ctl = Conn(40000, 21)
    pk = ctl.syn() + pasv(ctl) + say(ctl, "c", "RETR nada") + say(ctl, "s", "550 No such file")
    assert extract_artifacts(pk).artifacts == []


def test_ftp_sin_canal_de_datos_se_informa_incompleto():
    ctl = Conn(40000, 21)
    pk = ctl.syn() + say(ctl, "c", "TYPE I") + pasv(ctl) + say(ctl, "c", "RETR a")
    _incomplete(pk + say(ctl, "s", "150 ok", "226 ok"), "sin_canal_de_datos")


def test_ftp_dos_conexiones_al_puerto_pasivo_son_ambiguas():
    pk = ftp_download(BODY)
    i = next(i for i, p in enumerate(pk) if b"226" in p.data)
    pk[i:i] = [Conn(41999, DATA_PORT).raw("c", 7, flags=SYN)]
    _incomplete(pk, "conexiones_multiples")


def test_ftp_port_hacia_un_tercero_no_asocia_trafico_ajeno():
    ctl, other = Conn(40000, 21), Conn(20, 80, client=S, server="10.9.9.9")
    pk = ctl.syn() + say(ctl, "c", f"PORT {comma('10.9.9.9', 80)}", "RETR a")
    a = only(pk + other.syn() + [other.send("s", b"ajeno"), other.fin("s")] + say(ctl, "s", "226 ok"))
    assert a.size == 0 and "sin_canal_de_datos" in a.issues


def test_ftp_pasv_con_ip_distinta_por_nat_se_asocia_al_servidor_de_control():
    ctl, data = Conn(40000, 21), Conn(41000, DATA_PORT)
    pk = ctl.syn() + say(ctl, "c", "TYPE I") + pasv(ctl, ip="192.168.9.9") + data.syn() + say(ctl, "c", "RETR a")
    assert only(pk + [data.send("s", BODY), data.fin("s")] + say(ctl, "s", "226 ok")).complete


def test_ftp_nombre_hostil_queda_solo_como_texto():
    a = only(ftp_download(BODY, name="..\\..\\evil‮gpj.exe\x00\x1b"))
    assert not any(ch in a.name for ch in "\x00\x1b‮")
    assert "/" not in a.safe_name and "\\" not in a.safe_name


def test_ftp_auth_tls_se_declara_no_soportado():
    ctl = Conn(40000, 21)
    r = extract_artifacts(ctl.syn() + say(ctl, "c", "AUTH TLS") + say(ctl, "s", "234 ok"))
    assert r.artifacts == [] and r.unsupported == {"ftps": 1}


def test_ftp_archivo_vacio_completo():
    a = only(ftp_download(b""))
    assert a.complete and a.sha256 == hashlib.sha256(b"").hexdigest()
